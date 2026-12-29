// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// GENERATED from models/api/ (#1390, #444) by models/lib/rust_lib.mjs.
// Do not edit: change the model and run
// tests/tools/regenerate-model-docs.sh. tests/model_domain.js fails when
// this differs.

/// Everything this service is still holding for one identity, across every
/// protocol family
pub mod get_live_sessions {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/logout";
    pub const OPERATION_ID: &str = "getLiveSessions";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryDeliveryState {
        #[serde(rename = "pending")]
        Pending,
        #[serde(rename = "sent")]
        Sent,
        #[serde(rename = "dead")]
        Dead,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub family: Option<String>,
        #[serde(rename = "deliveryState", default, skip_serializing_if = "Option::is_none")]
        pub delivery_state: Option<QueryDeliveryState>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub deliveryq: Option<String>,
        #[serde(rename = "backchannelDeliveriesPage", default, skip_serializing_if = "Option::is_none")]
        pub backchannel_deliveries_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200FamiliesItemRowsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub family: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub handle: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detail: Option<String>,
        #[serde(rename = "startedAt", default, skip_serializing_if = "Option::is_none")]
        pub started_at: Option<f64>,
        #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
        pub expires_at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub terminable: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
        #[serde(rename = "sessionId", default, skip_serializing_if = "Option::is_none")]
        pub session_id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200FamiliesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<Vec<Answer200FamiliesItemRowsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub held: Option<f64>,
        #[serde(rename = "notListed", default, skip_serializing_if = "Option::is_none")]
        pub not_listed: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub failure: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub spec: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub terminable: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RowsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        #[serde(rename = "familyLabel", default, skip_serializing_if = "Option::is_none")]
        pub family_label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub family: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub handle: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detail: Option<String>,
        #[serde(rename = "startedAt", default, skip_serializing_if = "Option::is_none")]
        pub started_at: Option<f64>,
        #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
        pub expires_at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub terminable: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
        #[serde(rename = "sessionId", default, skip_serializing_if = "Option::is_none")]
        pub session_id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200BackchannelDeliveriesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none")]
        pub client_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub uri: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub generation: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attempts: Option<f64>,
        #[serde(rename = "inFlight", default, skip_serializing_if = "Option::is_none")]
        pub in_flight: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub holder: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub status: Option<Option<f64>>,
        #[serde(rename = "errorCode", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub error_code: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub why: Option<Option<String>>,
        #[serde(rename = "queuedAt", default, skip_serializing_if = "Option::is_none")]
        pub queued_at: Option<String>,
        #[serde(rename = "nextAttemptAt", default, skip_serializing_if = "Option::is_none")]
        pub next_attempt_at: Option<String>,
        #[serde(rename = "lastAttemptAt", default, skip_serializing_if = "Option::is_none")]
        pub last_attempt_at: Option<String>,
        #[serde(rename = "finishedAt", default, skip_serializing_if = "Option::is_none")]
        pub finished_at: Option<String>,
        #[serde(rename = "sessionId", default, skip_serializing_if = "Option::is_none")]
        pub session_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub iss: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sub: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sid: Option<String>,
        #[serde(rename = "sessionRequired", default, skip_serializing_if = "Option::is_none")]
        pub session_required: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub via: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub trigger: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub encrypted: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub known: Option<bool>,
        #[serde(rename = "canWrite", default, skip_serializing_if = "Option::is_none")]
        pub can_write: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub error: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sessions: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub listed: Option<f64>,
        #[serde(rename = "notListed", default, skip_serializing_if = "Option::is_none")]
        pub not_listed: Option<f64>,
        #[serde(rename = "maxRows", default, skip_serializing_if = "Option::is_none")]
        pub max_rows: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub families: Option<Vec<Answer200FamiliesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<Vec<Answer200RowsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub family: Option<String>,
        #[serde(rename = "backchannelDeliveries", default, skip_serializing_if = "Option::is_none")]
        pub backchannel_deliveries: Option<Vec<Answer200BackchannelDeliveriesItem>>,
        #[serde(rename = "backchannelDeliveriesPaging", default, skip_serializing_if = "Option::is_none")]
        pub backchannel_deliveries_paging: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(rename = "backchannelCounts", default, skip_serializing_if = "Option::is_none")]
        pub backchannel_counts: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "deliveryState", default, skip_serializing_if = "Option::is_none")]
        pub delivery_state: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub deliveryq: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsValue>,
        #[serde(rename = "hasReader", default, skip_serializing_if = "Option::is_none")]
        pub has_reader: Option<bool>,
        #[serde(rename = "kerberosRealm", default, skip_serializing_if = "Option::is_none")]
        pub kerberos_realm: Option<String>,
        #[serde(rename = "opensTestControls", default, skip_serializing_if = "Option::is_none")]
        pub opens_test_controls: Option<bool>,
    }
}

/// End named items and nothing else
pub mod end_live_sessions {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/logout/end";
    pub const OPERATION_ID: &str = "endLiveSessions";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The identity to act on.
        pub user: String,
        /// Row ids from `GET /admin-api/logout?user=`. At least one that is not
        /// empty.
        pub select: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors54;
}

/// End everything this service holds for one identity
pub mod global_logout {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/logout/global";
    pub const OPERATION_ID: &str = "globalLogout";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The identity to sign out, as typed. Normalised the way the GET
        /// normalises one.
        pub user: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors54;
}

/// NON-SPEC: clear the Kerberos sign-out instant
pub mod clear_kerberos_sign_out {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/logout/restore-kerberos";
    pub const OPERATION_ID: &str = "clearKerberosSignOut";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The identity whose principal to clear.
        pub user: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
    }
}

/// NON-SPEC: un-revoke a token a logout revoked
pub mod restore_logged_out_token {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/logout/restore-token";
    pub const OPERATION_ID: &str = "restoreLoggedOutToken";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The identity, for the audit row.
        pub user: String,
        /// The token to restore.
        pub jti: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub jti: Option<String>,
    }
}

/// Send a dead back-channel Logout Token delivery again
pub mod retry_backchannel_delivery {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/logout/retry-backchannel";
    pub const OPERATION_ID: &str = "retryBackchannelDelivery";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The delivery's `id`, from `backchannelDeliveries`.
        pub delivery: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors55;
}

/// Every trust realm, its endpoints and what it sets
pub mod get_realms {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/realms";
    pub const OPERATION_ID: &str = "getRealms";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RealmsItemRetiring {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub since: Option<f64>,
        #[serde(rename = "sinceIso", default, skip_serializing_if = "Option::is_none")]
        pub since_iso: Option<String>,
        #[serde(rename = "inProgress", default, skip_serializing_if = "Option::is_none")]
        pub in_progress: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub interrupted: Option<bool>,
        #[serde(rename = "finishesBy", default, skip_serializing_if = "Option::is_none")]
        pub finishes_by: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refusing: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub finish: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RealmsItemListenersItemHereCertificate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<String>,
        #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
        pub not_before: Option<String>,
        #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
        pub not_after: Option<String>,
        #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
        pub serial_hex: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RealmsItemListenersItemHere {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub owner: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<i64>,
        #[serde(rename = "publicBaseUrl", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub public_base_url: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub hostnames: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub why: Option<Option<String>>,
        #[serde(rename = "boundAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub bound_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub certificate: Option<Answer200RealmsItemListenersItemHereCertificate>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RealmsItemListenersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<i64>,
        #[serde(rename = "publicBaseUrl", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub public_base_url: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub hostnames: Option<Vec<String>>,
        #[serde(rename = "clientAuth", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub client_auth: Option<Option<String>>,
        #[serde(rename = "certificateSource", default, skip_serializing_if = "Option::is_none")]
        pub certificate_source: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub here: Option<Answer200RealmsItemListenersItemHere>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RealmsItemSettingsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub group: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RealmsItemEndpoints {
        #[serde(rename = "openidConfiguration", default, skip_serializing_if = "Option::is_none")]
        pub openid_configuration: Option<String>,
        #[serde(rename = "authorizationServerMetadata", default, skip_serializing_if = "Option::is_none")]
        pub authorization_server_metadata: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub jwks: Option<String>,
        #[serde(rename = "samlMetadata", default, skip_serializing_if = "Option::is_none")]
        pub saml_metadata: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RealmsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub description: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub domain: Option<String>,
        #[serde(rename = "baseDn", default, skip_serializing_if = "Option::is_none")]
        pub base_dn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub builtin: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub retiring: Option<Answer200RealmsItemRetiring>,
        #[serde(rename = "pathPrefix", default, skip_serializing_if = "Option::is_none")]
        pub path_prefix: Option<String>,
        #[serde(rename = "baseUrl", default, skip_serializing_if = "Option::is_none")]
        pub base_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub listeners: Option<Vec<Answer200RealmsItemListenersItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub kid: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<Vec<Answer200RealmsItemSettingsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub endpoints: Option<Answer200RealmsItemEndpoints>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SupportItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub family: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub by: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cards: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub note: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Persistence {
        #[serde(rename = "persistsRealms", default, skip_serializing_if = "Option::is_none")]
        pub persists_realms: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub active: Option<bool>,
        #[serde(rename = "pathSegment", default, skip_serializing_if = "Option::is_none")]
        pub path_segment: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub current: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reserved: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realms: Option<Vec<Answer200RealmsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub support: Option<Vec<Answer200SupportItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsPageDrawsDescribedSame>,
        #[serde(rename = "defaultDomain", default, skip_serializing_if = "Option::is_none")]
        pub default_domain: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub count: Option<i64>,
        #[serde(rename = "currentName", default, skip_serializing_if = "Option::is_none")]
        pub current_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub persistence: Option<Answer200Persistence>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_2::PagingValue>,
    }
}

/// Define a trust realm
pub mod create_realm {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/realms/create";
    pub const OPERATION_ID: &str = "createRealm";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Lower-case letters, digits and hyphens. It is the path segment.
        pub id: String,
        /// What a person calls it. Free text; defaults to the id.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        /// The realm's DNS domain, at least two labels. Fixed once the realm
        /// exists; defaults to `<id>.<global.domain>`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub domain: Option<String>,
        /// Settings to set on the realm, named by the dot paths GET
        /// /admin-api/config lists. They win over the seeded names. Every
        /// `realms.*` key is refused on a realm: one of them decides whether realms
        /// exist and where they are found, and a realm carrying it would be
        /// changing how it was reached half way through the request that found it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub overrides: Option<serde_json::Map<String, serde_json::Value>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors66;
}

/// Remove a realm, and everything it holds
pub mod remove_realm {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/realms/remove";
    pub const OPERATION_ID: &str = "removeRealm";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors66;

    pub type Answer202 = sts_model_management_components_2::DualControlHeld;
}

/// Set one setting on one realm
pub mod set_realm_setting {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/realms/set";
    pub const OPERATION_ID: &str = "setRealmSetting";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub id: String,
        pub key: String,
        pub value: serde_json::Value,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors66;

    pub type Answer202 = sts_model_management_components_2::DualControlHeld;
}

/// Drop one setting from one realm
pub mod unset_realm_setting {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/realms/unset";
    pub const OPERATION_ID: &str = "unsetRealmSetting";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub id: String,
        pub key: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors66;

    pub type Answer202 = sts_model_management_components_2::DualControlHeld;
}

/// Rename a realm, or describe it
pub mod update_realm {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/realms/update";
    pub const OPERATION_ID: &str = "updateRealm";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub domain: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors66;
}

/// Every service account and the state of its rotation
pub mod get_service_accounts {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/service-accounts";
    pub const OPERATION_ID: &str = "getServiceAccounts";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub failing: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub account: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Policy {
        #[serde(rename = "rotationEnabled", default, skip_serializing_if = "Option::is_none")]
        pub rotation_enabled: Option<bool>,
        #[serde(rename = "intervalDays", default, skip_serializing_if = "Option::is_none")]
        pub interval_days: Option<f64>,
        #[serde(rename = "overlapMinutes", default, skip_serializing_if = "Option::is_none")]
        pub overlap_minutes: Option<f64>,
        #[serde(rename = "alarmFailures", default, skip_serializing_if = "Option::is_none")]
        pub alarm_failures: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub from: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Totals {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub accounts: Option<f64>,
        #[serde(rename = "withDestination", default, skip_serializing_if = "Option::is_none")]
        pub with_destination: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rotating: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub failing: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub alarms: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Filter {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub failing: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AccountsItemOwnersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub present: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AccountsItemOwnership {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub marked: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protected: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reasons: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AccountsItemRotation {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rotates: Option<bool>,
        #[serde(rename = "nextDueAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub next_due_at: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub failures: Option<f64>,
        #[serde(rename = "lastError", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_error: Option<Option<String>>,
        #[serde(rename = "lastAttemptAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_attempt_at: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub alarm: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AccountsItemPolicy {
        #[serde(rename = "exemptFromSecondFactor", default, skip_serializing_if = "Option::is_none")]
        pub exempt_from_second_factor: Option<bool>,
        #[serde(rename = "allowBrowserSignIn", default, skip_serializing_if = "Option::is_none")]
        pub allow_browser_sign_in: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub doors: Option<Vec<String>>,
        #[serde(rename = "requiresOwner", default, skip_serializing_if = "Option::is_none")]
        pub requires_owner: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub from: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub name: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AccountsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub owners: Option<Vec<Answer200AccountsItemOwnersItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ownership: Option<Answer200AccountsItemOwnership>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub destination: Option<Option<String>>,
        #[serde(rename = "secretName", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub secret_name: Option<Option<String>>,
        #[serde(rename = "rotatedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub rotated_at: Option<Option<String>>,
        #[serde(rename = "previousPasswordUntil", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub previous_password_until: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rotation: Option<Answer200AccountsItemRotation>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<Answer200AccountsItemPolicy>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<Answer200Policy>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub totals: Option<Answer200Totals>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub filter: Option<Answer200Filter>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub accounts: Option<Vec<Answer200AccountsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub found: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub account: Option<sts_model_management_components_3::ServiceAccountView>,
    }
}

/// The TLS certificate's own settings
pub mod get_tls_settings {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/tls";
    pub const OPERATION_ID: &str = "getTlsSettings";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithPageTitleWhat2;
}

/// What this service saw of THIS request: its TLS connection, its client
/// certificate and its forwarding headers
pub mod get_tls_connection {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/tls-connection";
    pub const OPERATION_ID: &str = "getTlsConnection";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ConnectionKeyExchange {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub group: Option<String>,
        #[serde(rename = "codePoint", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub code_point: Option<Option<i64>>,
        #[serde(rename = "postQuantum", default, skip_serializing_if = "Option::is_none")]
        pub post_quantum: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub hybrid: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub protocol: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Connection {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub https: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub encrypted: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub protocol: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub cipher: Option<Option<String>>,
        #[serde(rename = "keyExchange", default, skip_serializing_if = "Option::is_none")]
        pub key_exchange: Option<Answer200ConnectionKeyExchange>,
        #[serde(rename = "peerAddress", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub peer_address: Option<Option<String>>,
        #[serde(rename = "clientAddress", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub client_address: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClientCertificateCertificate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub depth: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub subject: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub issuer: Option<Option<String>>,
        #[serde(rename = "serialNumber", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub serial_number: Option<Option<String>>,
        #[serde(rename = "validFrom", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub valid_from: Option<Option<String>>,
        #[serde(rename = "validTo", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub valid_to: Option<Option<String>>,
        #[serde(rename = "subjectAltName", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub subject_alt_name: Option<Option<String>>,
        #[serde(rename = "extendedKeyUsage", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub extended_key_usage: Option<Option<Vec<serde_json::Value>>>,
        #[serde(rename = "keySize", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub key_size: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub curve: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub fingerprint256: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub pem: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClientCertificateIdentity {
        #[serde(rename = "issuedHere", default, skip_serializing_if = "Option::is_none")]
        pub issued_here: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub accepted: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub kind: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub username: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub realm: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub why: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClientCertificateRevocationRevoked {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub depth: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub subject: Option<Option<String>>,
        #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub serial_hex: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub reason: Option<Option<String>>,
        #[serde(rename = "reasonCode", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub reason_code: Option<Option<f64>>,
        #[serde(rename = "revokedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub revoked_at: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<String>,
        #[serde(rename = "answeredBy", default, skip_serializing_if = "Option::is_none")]
        pub answered_by: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClientCertificateRevocationUnknownItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub depth: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub subject: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refusable: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub invalid: Option<bool>,
        #[serde(rename = "notDialled", default, skip_serializing_if = "Option::is_none")]
        pub not_dialled: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClientCertificateRevocationLinksItemAuthority {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub scope: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub ca: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClientCertificateRevocationLinksItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub depth: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub subject: Option<Option<String>>,
        #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub serial_hex: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub issuer: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authority: Option<Answer200ClientCertificateRevocationLinksItemAuthority>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub reason: Option<Option<String>>,
        #[serde(rename = "reasonCode", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub reason_code: Option<Option<f64>>,
        #[serde(rename = "revokedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub revoked_at: Option<Option<String>>,
        #[serde(rename = "unknownKind", default, skip_serializing_if = "Option::is_none")]
        pub unknown_kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refusable: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub invalid: Option<bool>,
        #[serde(rename = "noRevAvail", default, skip_serializing_if = "Option::is_none")]
        pub no_rev_avail: Option<bool>,
        #[serde(rename = "notDialled", default, skip_serializing_if = "Option::is_none")]
        pub not_dialled: Option<Vec<String>>,
        #[serde(rename = "distributionPoints", default, skip_serializing_if = "Option::is_none")]
        pub distribution_points: Option<Vec<String>>,
        #[serde(rename = "ocspOrder", default, skip_serializing_if = "Option::is_none")]
        pub ocsp_order: Option<String>,
        #[serde(rename = "answeredBy", default, skip_serializing_if = "Option::is_none")]
        pub answered_by: Option<String>,
        #[serde(rename = "crlUrl", default, skip_serializing_if = "Option::is_none")]
        pub crl_url: Option<String>,
        #[serde(rename = "crlNextUpdate", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub crl_next_update: Option<Option<String>>,
        #[serde(rename = "crlFromCache", default, skip_serializing_if = "Option::is_none")]
        pub crl_from_cache: Option<bool>,
        #[serde(rename = "deltaUrl", default, skip_serializing_if = "Option::is_none")]
        pub delta_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub indirect: Option<bool>,
        #[serde(rename = "ocspUrl", default, skip_serializing_if = "Option::is_none")]
        pub ocsp_url: Option<String>,
        #[serde(rename = "ocspFromCache", default, skip_serializing_if = "Option::is_none")]
        pub ocsp_from_cache: Option<bool>,
        #[serde(rename = "ocspResponder", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub ocsp_responder: Option<Option<String>>,
        #[serde(rename = "ocspNonce", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub ocsp_nonce: Option<Option<sts_model_base::unions::BoolOrString>>,
        #[serde(rename = "ocspNextUpdate", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub ocsp_next_update: Option<Option<String>>,
        #[serde(rename = "ocspResponderStatus", default, skip_serializing_if = "Option::is_none")]
        pub ocsp_responder_status: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClientCertificateRevocation {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub checked: Option<bool>,
        #[serde(rename = "notDialled", default, skip_serializing_if = "Option::is_none")]
        pub not_dialled: Option<Vec<String>>,
        #[serde(rename = "noRevAvail", default, skip_serializing_if = "Option::is_none")]
        pub no_rev_avail: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revoked: Option<Answer200ClientCertificateRevocationRevoked>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unknown: Option<Vec<Answer200ClientCertificateRevocationUnknownItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub links: Option<Vec<Answer200ClientCertificateRevocationLinksItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<String>,
        #[serde(rename = "policyConfigured", default, skip_serializing_if = "Option::is_none")]
        pub policy_configured: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refused: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClientCertificateRevocationStatus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refused: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub checked: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClientCertificate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub presented: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub verified: Option<bool>,
        #[serde(rename = "handshakeVerified", default, skip_serializing_if = "Option::is_none")]
        pub handshake_verified: Option<bool>,
        #[serde(rename = "authorizationError", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub authorization_error: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub certificate: Option<Answer200ClientCertificateCertificate>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub thumbprint: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identity: Option<Answer200ClientCertificateIdentity>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revocation: Option<Answer200ClientCertificateRevocation>,
        #[serde(rename = "revocationStatus", default, skip_serializing_if = "Option::is_none")]
        pub revocation_status: Option<Answer200ClientCertificateRevocationStatus>,
        #[serde(rename = "signIn", default, skip_serializing_if = "Option::is_none")]
        pub sign_in: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub note: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ForwardedSocket {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scheme: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub encrypted: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ForwardedForwardingItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub header: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub present: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub value: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ForwardedClientCertificateHeadersHeadersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub header: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub present: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub value: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ForwardedClientCertificateHeaders {
        #[serde(rename = "readByThisService", default, skip_serializing_if = "Option::is_none")]
        pub read_by_this_service: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub seen: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub note: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub headers: Option<Vec<Answer200ForwardedClientCertificateHeadersHeadersItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Forwarded {
        #[serde(rename = "trustProxy", default, skip_serializing_if = "Option::is_none")]
        pub trust_proxy: Option<bool>,
        #[serde(rename = "trustedProxies", default, skip_serializing_if = "Option::is_none")]
        pub trusted_proxies: Option<Vec<String>>,
        #[serde(rename = "rangesConfigured", default, skip_serializing_if = "Option::is_none")]
        pub ranges_configured: Option<f64>,
        #[serde(rename = "rangesUsable", default, skip_serializing_if = "Option::is_none")]
        pub ranges_usable: Option<f64>,
        #[serde(rename = "peerIsTrustedProxy", default, skip_serializing_if = "Option::is_none")]
        pub peer_is_trusted_proxy: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub believed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub socket: Option<Answer200ForwardedSocket>,
        #[serde(rename = "effectiveBaseUrl", default, skip_serializing_if = "Option::is_none")]
        pub effective_base_url: Option<String>,
        #[serde(rename = "whatItMeans", default, skip_serializing_if = "Option::is_none")]
        pub what_it_means: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub forwarding: Option<Vec<Answer200ForwardedForwardingItem>>,
        #[serde(rename = "clientCertificateHeaders", default, skip_serializing_if = "Option::is_none")]
        pub client_certificate_headers: Option<Answer200ForwardedClientCertificateHeaders>,
        #[serde(rename = "proxyMustSanitize", default, skip_serializing_if = "Option::is_none")]
        pub proxy_must_sanitize: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(rename = "generatedAt", default, skip_serializing_if = "Option::is_none")]
        pub generated_at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub connection: Option<Answer200Connection>,
        #[serde(rename = "clientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub client_certificate: Option<Answer200ClientCertificate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub forwarded: Option<Answer200Forwarded>,
    }
}

/// Which key exchange the TLS connections to this node negotiated, and how many
/// were post-quantum
pub mod get_tls_key_exchange {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/tls/key-exchange";
    pub const OPERATION_ID: &str = "getTlsKeyExchange";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ListenersItemGroupsItem {
        pub group: String,
        #[serde(rename = "codePoint")]
        pub code_point: Option<f64>,
        #[serde(rename = "postQuantum")]
        pub post_quantum: bool,
        pub hybrid: bool,
        pub connections: i64,
        #[serde(rename = "lastAt")]
        pub last_at: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ListenersItem {
        pub listener: String,
        pub label: String,
        pub connections: i64,
        #[serde(rename = "postQuantum")]
        pub post_quantum: i64,
        pub groups: Vec<Answer200ListenersItemGroupsItem>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub since: String,
        pub connections: i64,
        #[serde(rename = "postQuantum")]
        pub post_quantum: i64,
        pub classical: i64,
        pub unknown: i64,
        pub listeners: Vec<Answer200ListenersItem>,
        #[serde(rename = "droppedListeners")]
        pub dropped_listeners: i64,
        pub note: String,
    }
}

/// Every client-certificate trust anchor, and where each came from
pub mod get_truststore {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/tls/trust";
    pub const OPERATION_ID: &str = "getTruststore";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Doors {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub console: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub api: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Notes {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub persisted: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub effect: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revocation: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub installed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub anchors: Option<sts_model_management_components_4::WithOkMessageErrors126>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<i64>,
        #[serde(rename = "fromFile", default, skip_serializing_if = "Option::is_none")]
        pub from_file: Option<i64>,
        #[serde(rename = "atRuntime", default, skip_serializing_if = "Option::is_none")]
        pub at_runtime: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub max: Option<i64>,
        #[serde(rename = "anchorsFile", default, skip_serializing_if = "Option::is_none")]
        pub anchors_file: Option<String>,
        #[serde(rename = "loadedFromFile", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub loaded_from_file: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub persisted: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actions: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub doors: Option<Answer200Doors>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub notes: Option<Answer200Notes>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub note: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pages: Option<i64>,
        #[serde(rename = "perPage", default, skip_serializing_if = "Option::is_none")]
        pub per_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_4::WithPagePagesPerPage2>,
    }
}

/// Trust client certificates issued by one or more CAs
pub mod add_trust_anchors {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/tls/trust/add";
    pub const OPERATION_ID: &str = "addTrustAnchors";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// One or more PEM certificates, concatenated. An array of PEM strings is
        /// accepted too.
        pub certificates: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors127;

    pub type Answer202 = sts_model_management_components_2::DualControlHeld;
}

/// Stop trusting one anchor, named by its fingerprint
pub mod remove_trust_anchor {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/tls/trust/remove";
    pub const OPERATION_ID: &str = "removeTrustAnchor";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The anchor's SHA-256 fingerprint, as `GET /admin-api/tls/trust` lists it
        /// in `fingerprint256`.
        pub fingerprint: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors128;

    pub type Answer202 = sts_model_management_components_2::DualControlHeld;
}

/// How long tokens issued here are good for
pub mod get_token_lifetimes {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/token-lifetimes";
    pub const OPERATION_ID: &str = "getTokenLifetimes";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_3::TokenLifetimes;
}

/// Put the six back
pub mod reset_token_lifetimes {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/token-lifetimes/defaults";
    pub const OPERATION_ID: &str = "resetTokenLifetimes";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors71;
}

/// Set one or more of the six
pub mod set_token_lifetimes {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/token-lifetimes/set";
    pub const OPERATION_ID: &str = "setTokenLifetimes";

    /// One property per setting, named by its dot path. THESE AND NO OTHERS, and
    /// the list below is BUILT from the one this action refuses against rather than
    /// typed beside it: the door refuses anything outside it BY NAME, which is the
    /// whole reason it exists beside `POST /config/set-many` — that one IGNORES a
    /// key it does not know, which is right for a form posting a section and wrong
    /// for a caller who misspelt a lifetime. A document short by one is then a
    /// caller refused for following it.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Access token lifetime (s)
        #[serde(rename = "oauth2.accessTokenTtlS", default, skip_serializing_if = "Option::is_none")]
        pub oauth2_access_token_ttl_s: Option<i64>,
        /// ID Token lifetime (s)
        #[serde(rename = "oauth2.idTokenTtlS", default, skip_serializing_if = "Option::is_none")]
        pub oauth2_id_token_ttl_s: Option<i64>,
        /// Refresh token lifetime (s)
        #[serde(rename = "oauth2.refreshTokenTtlS", default, skip_serializing_if = "Option::is_none")]
        pub oauth2_refresh_token_ttl_s: Option<i64>,
        /// Refresh token idle timeout (s)
        #[serde(rename = "oauth2.refreshIdleSeconds", default, skip_serializing_if = "Option::is_none")]
        pub oauth2_refresh_idle_seconds: Option<i64>,
        /// Revoke refresh tokens on sign-out
        #[serde(rename = "oauth2.revokeRefreshOnLogout", default, skip_serializing_if = "Option::is_none")]
        pub oauth2_revoke_refresh_on_logout: Option<bool>,
        /// Token clock skew (s)
        #[serde(rename = "oauth2.clockSkewS", default, skip_serializing_if = "Option::is_none")]
        pub oauth2_clock_skew_s: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors70;
}

/// Everything issued, grouped into what came back in one reply
pub mod get_issued {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/tokens";
    pub const OPERATION_ID: &str = "getIssued";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryFamily {
        #[serde(rename = "token")]
        Token,
        #[serde(rename = "assertion")]
        Assertion,
        #[serde(rename = "ticket")]
        Ticket,
        #[serde(rename = "svid")]
        Svid,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryKind {
        #[serde(rename = "id_token")]
        IdToken,
        #[serde(rename = "access_token")]
        AccessToken,
        #[serde(rename = "refresh_token")]
        RefreshToken,
        #[serde(rename = "userinfo_response")]
        UserinfoResponse,
        #[serde(rename = "request_object")]
        RequestObject,
        #[serde(rename = "gnap_access_token")]
        GnapAccessToken,
        #[serde(rename = "SAML 2.0")]
        Saml20,
        #[serde(rename = "SAML 1.1")]
        Saml11,
        #[serde(rename = "Kerberos TGT")]
        KerberosTgt,
        #[serde(rename = "Kerberos service ticket")]
        KerberosServiceTicket,
        #[serde(rename = "SVID (X.509)")]
        SvidX509,
        #[serde(rename = "SVID (JWT)")]
        SvidJwt,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryState {
        #[serde(rename = "valid")]
        Valid,
        #[serde(rename = "expired")]
        Expired,
        #[serde(rename = "revoked")]
        Revoked,
        #[serde(rename = "not yet valid")]
        NotYetValid,
        #[serde(rename = "no expiry stated")]
        NoExpiryStated,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub family: Option<QueryFamily>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<QueryKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<QueryState>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_2::IssuedList;
}

/// One credential and every generation behind it
pub mod get_credential_lineage {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/tokens/credential";
    pub const OPERATION_ID: &str = "getCredentialLineage";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryFormat {
        #[serde(rename = "json")]
        Json,
        #[serde(rename = "svg")]
        Svg,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub format: Option<QueryFormat>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Counts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub generations: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acts: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub exchanges: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub parties: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GenerationsItemActInitial {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub presented: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GenerationsItemActIntermediary {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub presented: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GenerationsItemActTarget {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub presented: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GenerationsItemActConsumedItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub note: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GenerationsItemActProducedItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub note: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GenerationsItemAct {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub seq: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub origin: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<String>,
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<String>,
        #[serde(rename = "typeLabel", default, skip_serializing_if = "Option::is_none")]
        pub type_label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub spec: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub outcome: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub initial: Option<Answer200GenerationsItemActInitial>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub intermediary: Option<Answer200GenerationsItemActIntermediary>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub target: Option<Answer200GenerationsItemActTarget>,
        #[serde(rename = "authorizedBy", default, skip_serializing_if = "Option::is_none")]
        pub authorized_by: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub consumed: Option<Vec<Answer200GenerationsItemActConsumedItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub produced: Option<Vec<Answer200GenerationsItemActProducedItem>>,
        #[serde(rename = "sessionId", default, skip_serializing_if = "Option::is_none")]
        pub session_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub note: Option<String>,
        #[serde(rename = "chainKey", default, skip_serializing_if = "Option::is_none")]
        pub chain_key: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GenerationsItemConsumedItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub note: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GenerationsItemOpaqueItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub note: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GenerationsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub generation: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub credential: Option<Option<sts_model_management_components_2::IssuedRecord>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub act: Option<Answer200GenerationsItemAct>,
        #[serde(rename = "producedByExchange", default, skip_serializing_if = "Option::is_none")]
        pub produced_by_exchange: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub consumed: Option<Vec<Answer200GenerationsItemConsumedItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub opaque: Option<Vec<Answer200GenerationsItemOpaqueItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub holder: Option<String>,
        #[serde(rename = "originLabel", default, skip_serializing_if = "Option::is_none")]
        pub origin_label: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200IssuancesItemFlow {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub flow: Option<String>,
        #[serde(rename = "match", default, skip_serializing_if = "Option::is_none")]
        pub match_: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub oidc: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub spec: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub browser: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unknown: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200IssuancesItemAudience {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub audience: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub registered: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200IssuancesItemAudiencesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub audience: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub registered: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200IssuancesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub credential: Option<sts_model_management_components_2::IssuedRecord>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub flow: Option<Answer200IssuancesItemFlow>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub holder: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub audience: Option<Answer200IssuancesItemAudience>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub audiences: Option<Vec<Answer200IssuancesItemAudiencesItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200WallsItemCredential {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub note: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200WallsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub act: Option<sts_model_management_components_4::WithSeqOriginAt>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub credential: Option<Answer200WallsItemCredential>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GraphRealm {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(rename = "isDefault", default, skip_serializing_if = "Option::is_none")]
        pub is_default: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GraphNodesItemRealm {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(rename = "isDefault", default, skip_serializing_if = "Option::is_none")]
        pub is_default: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GraphNodesItemRoles {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub initial: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub intermediary: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub target: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GraphNodesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<Answer200GraphNodesItemRealm>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub roles: Option<Answer200GraphNodesItemRoles>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acts: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issued: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refused: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub credentials: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub flows: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kinds: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authentications: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub presented: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub aliases: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocols: Option<Vec<String>>,
        #[serde(rename = "firstAt", default, skip_serializing_if = "Option::is_none")]
        pub first_at: Option<f64>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none")]
        pub last_at: Option<f64>,
        #[serde(rename = "selfTarget", default, skip_serializing_if = "Option::is_none")]
        pub self_target: Option<bool>,
        #[serde(rename = "chiefRole", default, skip_serializing_if = "Option::is_none")]
        pub chief_role: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GraphEdgesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acts: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issued: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refused: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub credentials: Option<i64>,
        #[serde(rename = "firstAt", default, skip_serializing_if = "Option::is_none")]
        pub first_at: Option<f64>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none")]
        pub last_at: Option<f64>,
        #[serde(rename = "authorizedBy", default, skip_serializing_if = "Option::is_none")]
        pub authorized_by: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub consumed: Option<sts_model_management_components_4::WithOkMessageErrors63>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub produced: Option<sts_model_management_components_4::WithOkMessageErrors63>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub skipped: Option<Vec<String>>,
        #[serde(rename = "chainKey", default, skip_serializing_if = "Option::is_none")]
        pub chain_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocols: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<String>,
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<String>,
        #[serde(rename = "typeLabel", default, skip_serializing_if = "Option::is_none")]
        pub type_label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub spec: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub from: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub to: Option<String>,
        #[serde(rename = "fromRole", default, skip_serializing_if = "Option::is_none")]
        pub from_role: Option<String>,
        #[serde(rename = "toRole", default, skip_serializing_if = "Option::is_none")]
        pub to_role: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub relation: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub audience: Option<String>,
        #[serde(rename = "audienceRegistered", default, skip_serializing_if = "Option::is_none")]
        pub audience_registered: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub permissions: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scopes: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attribute: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mechanism: Option<String>,
        #[serde(rename = "setOn", default, skip_serializing_if = "Option::is_none")]
        pub set_on: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub used: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GraphTokensItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub seq: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub note: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<String>,
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<String>,
        #[serde(rename = "typeLabel", default, skip_serializing_if = "Option::is_none")]
        pub type_label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<String>,
        #[serde(rename = "chainKey", default, skip_serializing_if = "Option::is_none")]
        pub chain_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub target: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Graph {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<Answer200GraphRealm>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub nodes: Option<Vec<Answer200GraphNodesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub edges: Option<Vec<Answer200GraphEdgesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tokens: Option<Vec<Answer200GraphTokensItem>>,
        #[serde(rename = "tokensLeftOff", default, skip_serializing_if = "Option::is_none")]
        pub tokens_left_off: Option<i64>,
        #[serde(rename = "maxTokenRows", default, skip_serializing_if = "Option::is_none")]
        pub max_token_rows: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acts: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chains: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Drawing {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub width: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub height: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub failed: Option<Option<String>>,
        /// Whether this realm verifies what is presented (its mode), which one
        /// sentence of a picture's tooltips turns on. The console lays the picture
        /// out in the browser from the answer's data and reads it there (#444).
        #[serde(rename = "verifiesCredentials", default, skip_serializing_if = "Option::is_none")]
        pub verifies_credentials: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Facts {
        /// Who in the answer has a user page.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub users: Option<serde_json::Map<String, serde_json::Value>>,
        /// Which values in the answer are applications.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub apps: Option<serde_json::Map<String, serde_json::Value>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub identifier: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub held: Option<Option<bool>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub credential: Option<Option<sts_model_management_components_2::IssuedRecord>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counts: Option<Answer200Counts>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub generations: Option<Vec<Answer200GenerationsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub origins: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuances: Option<Vec<Answer200IssuancesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub walls: Option<Vec<Answer200WallsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub truncated: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acts: Option<Vec<sts_model_management_components_4::WithSeqOriginAt>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub graph: Option<Answer200Graph>,
        #[serde(rename = "maxGenerations", default, skip_serializing_if = "Option::is_none")]
        pub max_generations: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub drawing: Option<Answer200Drawing>,
        /// How each node of the graph is drawn.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub looks: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub svg: Option<String>,
        #[serde(rename = "subjectKey", default, skip_serializing_if = "Option::is_none")]
        pub subject_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub facts: Option<Answer200Facts>,
    }
}

/// Un-revoke one token (NON-SPEC)
pub mod restore_token {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/tokens/restore";
    pub const OPERATION_ID: &str = "restoreToken";

    /// At least one of `target`, `jti` or `token` must be given and not blank
    /// (checked in that order).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// A jti, or a whole JWT.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub target: Option<String>,
        /// Accepted for `target`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub jti: Option<String>,
        /// Accepted for `target`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub token: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub jti: Option<String>,
    }
}

/// Stop disowning one assertion, ticket or SVID (NON-SPEC)
pub mod restore_issued_artifact {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/tokens/restore-artifact";
    pub const OPERATION_ID: &str = "restoreIssuedArtifact";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The `key` off a row of GET /admin-api/tokens. Must not be empty or
        /// blank; `key` is accepted in its place.
        pub artifact: String,
        /// Accepted for `artifact`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors64;
}

/// Un-revoke every revocable credential in one issuance (NON-SPEC)
pub mod restore_issued_set {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/tokens/restore-set";
    pub const OPERATION_ID: &str = "restoreIssuedSet";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The `setKey` off a row of GET /admin-api/tokens.
        pub set: String,
        /// Accepted for `set`.
        #[serde(rename = "setKey", default, skip_serializing_if = "Option::is_none")]
        pub set_key: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors65;
}

/// Revoke one token
pub mod revoke_token {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/tokens/revoke";
    pub const OPERATION_ID: &str = "revokeToken";

    /// At least one of `target`, `jti` or `token` must be given and not blank
    /// (checked in that order).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// A jti, or a whole JWT.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub target: Option<String>,
        /// Accepted for `target`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub jti: Option<String>,
        /// Accepted for `target`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub token: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub jti: Option<String>,
    }
}

/// Revoke every access token, ID Token and refresh token
pub mod revoke_all_tokens {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/tokens/revoke-all";
    pub const OPERATION_ID: &str = "revokeAllTokens";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revoked: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
    }
}

/// Disown one assertion, ticket or SVID (RECORD ONLY)
pub mod revoke_issued_artifact {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/tokens/revoke-artifact";
    pub const OPERATION_ID: &str = "revokeIssuedArtifact";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The `key` off a row of GET /admin-api/tokens. This service's own handle
        /// and NOT the protocol's — a Kerberos ticket carries no identifier anybody
        /// can quote, so `identifier` cannot address every row and this can. Must
        /// not be empty or blank; `key` is accepted in its place.
        pub artifact: String,
        /// Accepted for `artifact`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors64;
}

/// Revoke every token of one kind
pub mod revoke_tokens_by_kind {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/tokens/revoke-kind";
    pub const OPERATION_ID: &str = "revokeTokensByKind";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKind {
        #[serde(rename = "access_token")]
        AccessToken,
        #[serde(rename = "id_token")]
        IdToken,
        #[serde(rename = "refresh_token")]
        RefreshToken,
        #[serde(rename = "gnap_access_token")]
        GnapAccessToken,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub kind: BodyKind,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revoked: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
    }
}

/// Revoke every revocable credential in one issuance
pub mod revoke_issued_set {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/tokens/revoke-set";
    pub const OPERATION_ID: &str = "revokeIssuedSet";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The `setKey` off a row of GET /admin-api/tokens.
        pub set: String,
        /// Accepted for `set`.
        #[serde(rename = "setKey", default, skip_serializing_if = "Option::is_none")]
        pub set_key: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors65;
}

/// Revoke everything for one subject or username
pub mod revoke_tokens_by_subject {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/tokens/revoke-subject";
    pub const OPERATION_ID: &str = "revokeTokensBySubject";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub subject: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revoked: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
    }
}

/// Revoke everything for one identity, under every spelling
pub mod revoke_tokens_by_user {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/tokens/revoke-user";
    pub const OPERATION_ID: &str = "revokeTokensByUser";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub user: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revoked: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
    }
}

/// One issuance, and every credential it carried
pub mod get_issued_set {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/tokens/set";
    pub const OPERATION_ID: &str = "getIssuedSet";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        pub id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_2::IssuedSetDetail;
}

/// The authenticator-app second factor's settings
pub mod get_totp_settings {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/totp";
    pub const OPERATION_ID: &str = "getTotpSettings";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200LinksItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub href: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub notes: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub links: Option<Vec<Answer200LinksItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsValue>,
        #[serde(rename = "leadHtml", default, skip_serializing_if = "Option::is_none")]
        pub lead_html: Option<String>,
        #[serde(rename = "alsoHtml", default, skip_serializing_if = "Option::is_none")]
        pub also_html: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<sts_model_management_components_4::WithOfferedDigitsSecretBits>,
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
    }
}

/// Creates a transaction identifier
pub mod post_admin_transactions {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/transactions";
    pub const OPERATION_ID: &str = "postAdminTransactions";

    /// The kind the operation declares.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyType {
        #[serde(rename = "api")]
        Api,
        #[serde(rename = "navigation")]
        Navigation,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The protected operation the identifier is for.
        pub operation: String,
        /// The kind the operation declares.
        #[serde(rename = "type")]
        pub type_: BodyType,
        /// Named only when that operation binds a resource.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        /// How long the identifier stays usable, in seconds. A short ask is raised
        /// and a long ask is cut.
        #[serde(rename = "ttlSeconds", default, skip_serializing_if = "Option::is_none")]
        pub ttl_seconds: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200Type {
        #[serde(rename = "api")]
        Api,
        #[serde(rename = "navigation")]
        Navigation,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(rename = "transactionId")]
        pub transaction_id: String,
        #[serde(rename = "statusHandle")]
        pub status_handle: String,
        #[serde(rename = "type")]
        pub type_: Answer200Type,
        pub operation: String,
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }
}

/// Redeems a transaction identifier
pub mod post_admin_transactions_probe {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/transactions/probe";
    pub const OPERATION_ID: &str = "postAdminTransactionsProbe";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
    }
}

/// Redeems a transaction identifier bound to the sign-on session
pub mod post_admin_transactions_probe_navigation {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/transactions/probe-navigation";
    pub const OPERATION_ID: &str = "postAdminTransactionsProbeNavigation";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
    }
}

/// Revokes a transaction identifier before it is used
pub mod post_admin_transactions_revoke {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/transactions/revoke";
    pub const OPERATION_ID: &str = "postAdminTransactionsRevoke";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The status handle returned when the identifier was created.
        #[serde(rename = "statusHandle")]
        pub status_handle: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
    }
}

/// Reads a transaction by its status handle
pub mod post_admin_transactions_status {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/transactions/status";
    pub const OPERATION_ID: &str = "postAdminTransactionsStatus";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The status handle returned when the identifier was created.
        #[serde(rename = "statusHandle")]
        pub status_handle: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub redemption: String,
        pub outcome: Option<String>,
        #[serde(rename = "type")]
        pub type_: String,
        pub operation: String,
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
        #[serde(rename = "redeemedAt")]
        pub redeemed_at: Option<String>,
        #[serde(rename = "finishedAt")]
        pub finished_at: Option<String>,
        #[serde(rename = "redemptionId")]
        pub redemption_id: Option<String>,
    }
}

/// UMA 2.0: resource servers, resources, tickets, RPTs, pending approvals, an
/// owner, the what-if, settings
pub mod get_uma {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/uma";
    pub const OPERATION_ID: &str = "getUma";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(rename = "resourceServer", default, skip_serializing_if = "Option::is_none")]
        pub resource_server: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub owner: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub party: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(rename = "resourcesPage", default, skip_serializing_if = "Option::is_none")]
        pub resources_page: Option<i64>,
        #[serde(rename = "ticketsPage", default, skip_serializing_if = "Option::is_none")]
        pub tickets_page: Option<i64>,
        #[serde(rename = "rptsPage", default, skip_serializing_if = "Option::is_none")]
        pub rpts_page: Option<i64>,
        #[serde(rename = "pendingPage", default, skip_serializing_if = "Option::is_none")]
        pub pending_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    /// The realm's RFC 8414 authorization server metadata as this service builds
    /// it, with UMA's members added (`oauth2.asMetadata()`), or nothing when UMA is
    /// off. An authorization server profile's overrides are not in it (#2671): they
    /// move no endpoint, and /admin-api/authorization-servers carries them. GET
    /// /.well-known/uma2-configuration is the document as published.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Endpoints {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acr_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub assertion_encryption_alg_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub assertion_encryption_enc_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub assertion_signing_alg_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorization_details_types_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorization_encryption_alg_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorization_encryption_enc_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorization_endpoint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorization_response_iss_parameter_supported: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorization_signing_alg_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub challenge_endpoint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client_attestation_pop_methods_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client_attestation_pop_signing_alg_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client_attestation_signing_alg_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub code_challenge_methods_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub crypto_metadata_uri: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub device_authorization_endpoint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dpop_signing_alg_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub grant_management_actions_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub grant_management_endpoint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub grant_types_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub introspection_encryption_alg_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub introspection_encryption_enc_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub introspection_endpoint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub introspection_endpoint_auth_methods_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub introspection_endpoint_auth_signing_alg_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub introspection_signing_alg_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub jwks_uri: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mtls_endpoint_aliases: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub op_policy_uri: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub op_tos_uri: Option<String>,
        #[serde(rename = "pre-authorized_grant_anonymous_access_supported", default, skip_serializing_if = "Option::is_none")]
        pub pre_authorized_grant_anonymous_access_supported: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pushed_authorization_request_endpoint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub registration_endpoint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub request_object_encryption_alg_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub request_object_encryption_enc_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub request_object_signing_alg_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub request_parameter_supported: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub request_uri_parameter_supported: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub require_pushed_authorization_requests: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub require_request_uri_registration: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub require_signed_request_object: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub response_modes_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub response_types_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revocation_endpoint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revocation_endpoint_auth_methods_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revocation_endpoint_auth_signing_alg_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scopes_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub service_documentation: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signed_metadata: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status_list_aggregation_endpoint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tls_client_certificate_bound_access_tokens: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub token_endpoint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub token_endpoint_auth_signing_alg_values_supported: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ui_locales_supported: Option<Vec<String>>,
        #[serde(rename = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer_supported", default, skip_serializing_if = "Option::is_none")]
        pub urn_ietf_params_oauth_client_assertion_type_jwt_bearer_supported: Option<bool>,
        #[serde(rename = "urn:ietf:params:oauth:client-assertion-type:saml2-bearer_supported", default, skip_serializing_if = "Option::is_none")]
        pub urn_ietf_params_oauth_client_assertion_type_saml2_bearer_supported: Option<bool>,
        /// UMA 2.0 Grant section 2: where a client is sent to give claims.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claims_interaction_endpoint: Option<String>,
        /// Federated Authorization for UMA 2.0 section 2: the permission endpoint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub permission_endpoint: Option<String>,
        /// Federated Authorization for UMA 2.0 section 2: the resource registration
        /// endpoint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource_registration_endpoint: Option<String>,
        /// UMA 2.0 Grant section 2: the UMA profiles supported; none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub uma_profiles_supported: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Filter {
        #[serde(rename = "resourceServer", default, skip_serializing_if = "Option::is_none")]
        pub resource_server: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub owner: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Resources {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<sts_model_management_components_4::WithIdStateOwner>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_4::WithPagePagesPerPage2>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TicketsRowsItemPermissionsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scopes: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TicketsRowsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(rename = "resourceServer", default, skip_serializing_if = "Option::is_none")]
        pub resource_server: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub owner: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub permissions: Option<Vec<Answer200TicketsRowsItemPermissionsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pending: Option<String>,
        #[serde(rename = "issuedAt", default, skip_serializing_if = "Option::is_none")]
        pub issued_at: Option<f64>,
        #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
        pub expires_at: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Tickets {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<Vec<Answer200TicketsRowsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_4::WithPagePagesPerPage2>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RptsRowsItemPermissionsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scopes: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RptsRowsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub jti: Option<String>,
        #[serde(rename = "requestingParty", default, skip_serializing_if = "Option::is_none")]
        pub requesting_party: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client: Option<String>,
        #[serde(rename = "resourceServer", default, skip_serializing_if = "Option::is_none")]
        pub resource_server: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub permissions: Option<Vec<Answer200RptsRowsItemPermissionsItem>>,
        #[serde(rename = "upgradedFrom", default, skip_serializing_if = "Option::is_none")]
        pub upgraded_from: Option<String>,
        #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none")]
        pub created_at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub exp: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Rpts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<Vec<Answer200RptsRowsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_4::WithPagePagesPerPage2>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Pending {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<sts_model_management_components_4::WithIdResourceIdScopes>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_4::WithPagePagesPerPage2>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200OwnerDocumentCustomItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub alfa: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200OwnerDocument {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ok: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub stored: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub version: Option<sts_model_base::unions::NumberOrString>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rules: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub shares: Option<Vec<sts_model_management_components_4::WithIdResourceIdScopes2>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub custom: Option<Vec<Answer200OwnerDocumentCustomItem>>,
        #[serde(rename = "alfaEditing", default, skip_serializing_if = "Option::is_none")]
        pub alfa_editing: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub alfa: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Owner {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub found: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub asked: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub owner: Option<String>,
        #[serde(rename = "ownsResources", default, skip_serializing_if = "Option::is_none")]
        pub owns_resources: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub editable: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resources: Option<sts_model_management_components_4::WithIdStateOwner>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub document: Option<Answer200OwnerDocument>,
        #[serde(rename = "documentXml", default, skip_serializing_if = "Option::is_none")]
        pub document_xml: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pending: Option<sts_model_management_components_4::WithIdResourceIdScopes>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200WhatIfAsked {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub party: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200WhatIfLayersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub layer: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub outcome: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub decision: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub missing: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub approval: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200WhatIf {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub asked: Option<Answer200WhatIfAsked>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub problem: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub outcome: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub layers: Option<Vec<Answer200WhatIfLayersItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ProtocolEndpointsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub methods: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub route: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub transport: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub registered: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub listening: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub specifications: Option<Vec<String>>,
        /// The realm's RFC 8414 authorization server metadata as this service
        /// builds it, with UMA's members added (`oauth2.asMetadata()`), or nothing
        /// when UMA is off. An authorization server profile's overrides are not in
        /// it (#2671): they move no endpoint, and /admin-api/authorization-servers
        /// carries them. GET /.well-known/uma2-configuration is the document as
        /// published.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub endpoints: Option<Answer200Endpoints>,
        #[serde(rename = "resourceServers", default, skip_serializing_if = "Option::is_none")]
        pub resource_servers: Option<sts_model_management_components_4::WithIdNameType>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub filter: Option<Answer200Filter>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resources: Option<Answer200Resources>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tickets: Option<Answer200Tickets>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rpts: Option<Answer200Rpts>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pending: Option<Answer200Pending>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub owner: Option<Answer200Owner>,
        #[serde(rename = "whatIf", default, skip_serializing_if = "Option::is_none")]
        pub what_if: Option<Answer200WhatIf>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub monitor: Option<sts_model_management_components_2::MonitorValue>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actions: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsValue3>,
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<Vec<Answer200ProtocolEndpointsItem>>,
    }
}

/// Delete a registered UMA resource
pub mod delete_uma_resource {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/uma/delete-resource";
    pub const OPERATION_ID: &str = "deleteUmaResource";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The resource's _id.
        pub resource: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors182;
}

/// Stop an application being a UMA resource server
pub mod disable_uma_resource_server {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/uma/disable-resource-server";
    pub const OPERATION_ID: &str = "disableUmaResourceServer";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The application's identifier.
        pub application: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors181;
}

/// Make an application a UMA resource server
pub mod enable_uma_resource_server {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/uma/enable-resource-server";
    pub const OPERATION_ID: &str = "enableUmaResourceServer";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The application's identifier.
        pub application: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors181;
}

/// The UMA PEP's counts and what each resource server holds
pub mod get_uma_monitor {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/uma/monitor";
    pub const OPERATION_ID: &str = "getUmaMonitor";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Totals {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resources: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tickets: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rpts: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pending: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<sts_model_management_components_2::MonitorValue>,
        #[serde(rename = "resourceServers", default, skip_serializing_if = "Option::is_none")]
        pub resource_servers: Option<sts_model_management_components_4::WithIdNameType>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub totals: Option<Answer200Totals>,
    }
}

/// Approve a request waiting for an application
pub mod approve_uma_request {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/uma/owner-approve";
    pub const OPERATION_ID: &str = "approveUmaRequest";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The application whose document it is; it must carry umaOwnsResources
        /// TRUE.
        pub owner: String,
        /// The waiting request's id.
        pub pending: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors184;
}

/// Refuse a request waiting for an application
pub mod refuse_uma_request {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/uma/owner-refuse";
    pub const OPERATION_ID: &str = "refuseUmaRequest";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The application whose document it is; it must carry umaOwnsResources
        /// TRUE.
        pub owner: String,
        /// The waiting request's id.
        pub pending: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors184;
}

/// Share an application's resource
pub mod share_uma_resource {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/uma/owner-share";
    pub const OPERATION_ID: &str = "shareUmaResource";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyScope {
        V1(Vec<String>),
        String(String),
    }

    /// Who it is shared with.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyRecipientKind {
        #[serde(rename = "person")]
        Person,
        #[serde(rename = "group")]
        Group,
        #[serde(rename = "realm")]
        Realm,
        #[serde(rename = "claim")]
        Claim,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The application whose document it is; it must carry umaOwnsResources
        /// TRUE.
        pub owner: String,
        /// The resource's _id.
        pub resource: String,
        /// The scopes, a list or one string.
        pub scope: BodyScope,
        /// Who it is shared with.
        #[serde(rename = "recipientKind")]
        pub recipient_kind: BodyRecipientKind,
        /// A username, a group, or a claim's value; nothing for realm.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub recipient: Option<String>,
        /// For a claim share, its name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claim: Option<String>,
        /// When it ends (a date), or empty.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expires: Option<String>,
        /// An authentication context the requesting party must have.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acr: Option<String>,
        /// on: ask the owner each time.
        #[serde(rename = "askMe", default, skip_serializing_if = "Option::is_none")]
        pub ask_me: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors183;
}

/// Remove a share from an application's document
pub mod unshare_uma_resource {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/uma/owner-unshare";
    pub const OPERATION_ID: &str = "unshareUmaResource";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The application whose document it is; it must carry umaOwnsResources
        /// TRUE.
        pub owner: String,
        /// The share's id.
        pub share: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors183;
}

/// Revoke one RPT
pub mod revoke_uma_rpt {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/uma/revoke-rpt";
    pub const OPERATION_ID: &str = "revokeUmaRpt";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The RPT's jti.
        pub rpt: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rpt: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revoked: Option<i64>,
    }
}

/// Let an application own UMA resources, or not
pub mod set_uma_owns_resources {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/uma/set-owns-resources";
    pub const OPERATION_ID: &str = "setUmaOwnsResources";

    /// TRUE, or FALSE to clear it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyValue {
        #[serde(rename = "TRUE")]
        True,
        #[serde(rename = "FALSE")]
        False,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The application's identifier.
        pub application: String,
        /// TRUE, or FALSE to clear it.
        pub value: BodyValue,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors181;
}

/// Every RFC 7523 and RFC 7522 assertion this realm has accepted and that has
/// not yet expired
pub mod get_used_assertions {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/used-assertions";
    pub const OPERATION_ID: &str = "getUsedAssertions";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryFormat {
        #[serde(rename = "jwt")]
        Jwt,
        #[serde(rename = "openid2")]
        Openid2,
        #[serde(rename = "saml")]
        Saml,
        #[serde(rename = "saml11")]
        Saml11,
        #[serde(rename = "saml-message")]
        SamlMessage,
        #[serde(rename = "attestation-challenge")]
        AttestationChallenge,
        #[serde(rename = "wss-message")]
        WssMessage,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryUse {
        #[serde(rename = "steam-assertion")]
        SteamAssertion,
        #[serde(rename = "client-authentication")]
        ClientAuthentication,
        #[serde(rename = "authorization-grant")]
        AuthorizationGrant,
        #[serde(rename = "federated-sign-in")]
        FederatedSignIn,
        #[serde(rename = "request-object")]
        RequestObject,
        #[serde(rename = "ciba-request")]
        CibaRequest,
        #[serde(rename = "federated-logout")]
        FederatedLogout,
        #[serde(rename = "provider-notification")]
        ProviderNotification,
        #[serde(rename = "client-attestation-pop")]
        ClientAttestationPop,
        #[serde(rename = "token-exchange")]
        TokenExchange,
        #[serde(rename = "wstrust-requester")]
        WstrustRequester,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryState {
        #[serde(rename = "reserved")]
        Reserved,
        #[serde(rename = "spent")]
        Spent,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub format: Option<QueryFormat>,
        #[serde(rename = "use", default, skip_serializing_if = "Option::is_none")]
        pub use_: Option<QueryUse>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<QueryState>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Filter {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub format: Option<String>,
        #[serde(rename = "use", default, skip_serializing_if = "Option::is_none")]
        pub use_: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RowsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub format: Option<String>,
        #[serde(rename = "formatLabel", default, skip_serializing_if = "Option::is_none")]
        pub format_label: Option<String>,
        #[serde(rename = "use", default, skip_serializing_if = "Option::is_none")]
        pub use_: Option<String>,
        #[serde(rename = "useLabel", default, skip_serializing_if = "Option::is_none")]
        pub use_label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none")]
        pub client_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(rename = "usedAt", default, skip_serializing_if = "Option::is_none")]
        pub used_at: Option<f64>,
        #[serde(rename = "spentAt", default, skip_serializing_if = "Option::is_none")]
        pub spent_at: Option<f64>,
        #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
        pub expires_at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub origin: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub store: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub persistent: Option<bool>,
        #[serde(rename = "atomicAcrossProcesses", default, skip_serializing_if = "Option::is_none")]
        pub atomic_across_processes: Option<bool>,
        #[serde(rename = "storeNote", default, skip_serializing_if = "Option::is_none")]
        pub store_note: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cap: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub live: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub matched: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub shown: Option<i64>,
        #[serde(rename = "searchNote", default, skip_serializing_if = "Option::is_none")]
        pub search_note: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub filter: Option<Answer200Filter>,
        /// Each format and what it is called.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub formats: Option<serde_json::Map<String, serde_json::Value>>,
        /// Each use and what it is called.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub uses: Option<serde_json::Map<String, serde_json::Value>>,
        /// Each state and what it means.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub states: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<Vec<Answer200RowsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub param: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub noun: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pages: Option<i64>,
        #[serde(rename = "perPage", default, skip_serializing_if = "Option::is_none")]
        pub per_page: Option<i64>,
        #[serde(rename = "firstRow", default, skip_serializing_if = "Option::is_none")]
        pub first_row: Option<i64>,
        #[serde(rename = "lastRow", default, skip_serializing_if = "Option::is_none")]
        pub last_row: Option<i64>,
    }
}

/// What every UserInfo response will carry, and what a client may ask it for
pub mod get_user_info_claims {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/userinfo-claims";
    pub const OPERATION_ID: &str = "getUserInfoClaims";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub request: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_3::UserInfoClaimSets;
}

/// Add one claim to one set
pub mod add_user_info_claim {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/userinfo-claims/add";
    pub const OPERATION_ID: &str = "addUserInfoClaim";

    /// The Kerberos PAC set only (#493): the PAC claim type. Defaults to string;
    /// ignored by the other sets.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyType {
        #[serde(rename = "string")]
        String,
        #[serde(rename = "int64")]
        Int64,
        #[serde(rename = "uint64")]
        Uint64,
        #[serde(rename = "boolean")]
        Boolean,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub set: String,
        pub name: String,
        /// May carry a ${...} placeholder.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        /// The Kerberos PAC set only (#493): the PAC claim type. Defaults to
        /// string; ignored by the other sets.
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<BodyType>,
        /// The SAML 2.0 set only.
        #[serde(rename = "nameFormat", default, skip_serializing_if = "Option::is_none")]
        pub name_format: Option<String>,
        /// The SAML 1.1 set only. Defaults to the WS-Federation claim namespace,
        /// which is what every relying party already reads.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub namespace: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors74;
}

/// Add one claim carrying a directory attribute
pub mod add_user_info_attribute_claim {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/userinfo-claims/add-attribute-claim";
    pub const OPERATION_ID: &str = "addUserInfoAttributeClaim";

    /// The JSON type of each value, in a JWT or UserInfo set. Ignored by the SAML
    /// sets.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyType {
        #[serde(rename = "string")]
        String,
        #[serde(rename = "number")]
        Number,
        #[serde(rename = "boolean")]
        Boolean,
        #[serde(rename = "json")]
        Json,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub set: String,
        pub name: String,
        /// The directory attribute. Never a secret, a binary value or an attribute
        /// this service keeps: userPassword, audio, jpegPhoto, photo,
        /// userCertificate, userPKCS12, userSMIMECertificate, or one starting sts,
        /// hoba, app or pwd (matched without regard to case).
        pub attribute: String,
        /// Every value rather than the first.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub multi: Option<bool>,
        /// The JSON type of each value, in a JWT or UserInfo set. Ignored by the
        /// SAML sets.
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<BodyType>,
        /// The SAML 2.0 set only.
        #[serde(rename = "nameFormat", default, skip_serializing_if = "Option::is_none")]
        pub name_format: Option<String>,
        /// The SAML 1.1 set only.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub namespace: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors74;
}

/// Set which LDAP attributes one set carries
pub mod set_user_info_claim_attributes {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/userinfo-claims/attributes";
    pub const OPERATION_ID: &str = "setUserInfoClaimAttributes";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub set: String,
        /// LDAP attribute type names, from `attributeCatalogue`. An EMPTY array
        /// clears the selection — and so does an ABSENT one, so a misspelt field
        /// name empties the set rather than being refused. The reply names
        /// everything it `removed` and the audit log keeps a row saying the same,
        /// and `attributes-clear` is how a caller that means it says so.
        pub attributes: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors74;
}

/// Put every catalogued attribute in one set
pub mod select_all_user_info_claim_attributes {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/userinfo-claims/attributes-all";
    pub const OPERATION_ID: &str = "selectAllUserInfoClaimAttributes";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub set: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors74;
}

/// Take every directory attribute out of one set
pub mod clear_user_info_claim_attributes {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/userinfo-claims/attributes-clear";
    pub const OPERATION_ID: &str = "clearUserInfoClaimAttributes";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub set: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors74;
}

/// Empty one set
pub mod clear_user_info_claims {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/userinfo-claims/clear";
    pub const OPERATION_ID: &str = "clearUserInfoClaims";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub set: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors74;
}

/// Remove one claim from one set
pub mod remove_user_info_claim {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/userinfo-claims/remove";
    pub const OPERATION_ID: &str = "removeUserInfoClaim";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub set: String,
        pub name: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors74;
}

/// Set a whole claim set at once
pub mod replace_user_info_claims {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/userinfo-claims/replace";
    pub const OPERATION_ID: &str = "replaceUserInfoClaims";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub set: String,
        pub claims: Vec<sts_model_management_components_1::ClaimEntry>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors74;
}

/// Everyone this service has authenticated, or one of them in full
pub mod get_users {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/users";
    pub const OPERATION_ID: &str = "getUsers";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryFactor {
        #[serde(rename = "any")]
        Any,
        #[serde(rename = "totp")]
        Totp,
        #[serde(rename = "key")]
        Key,
        #[serde(rename = "none")]
        None,
        #[serde(rename = "unreadable")]
        Unreadable,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryKind {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "person")]
        Person,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub factor: Option<QueryFactor>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<QueryKind>,
        #[serde(rename = "authenticationsPage", default, skip_serializing_if = "Option::is_none")]
        pub authentications_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(rename = "sessionsPage", default, skip_serializing_if = "Option::is_none")]
        pub sessions_page: Option<i64>,
        #[serde(rename = "tokensOnEndedSessionsPage", default, skip_serializing_if = "Option::is_none")]
        pub tokens_on_ended_sessions_page: Option<i64>,
        #[serde(rename = "tokensWithNoSessionPage", default, skip_serializing_if = "Option::is_none")]
        pub tokens_with_no_session_page: Option<i64>,
        #[serde(rename = "artifactsPage", default, skip_serializing_if = "Option::is_none")]
        pub artifacts_page: Option<i64>,
        #[serde(rename = "authenticationHistoryPage", default, skip_serializing_if = "Option::is_none")]
        pub authentication_history_page: Option<i64>,
        #[serde(rename = "federationLinksPage", default, skip_serializing_if = "Option::is_none")]
        pub federation_links_page: Option<i64>,
        #[serde(rename = "gnapGrantsPage", default, skip_serializing_if = "Option::is_none")]
        pub gnap_grants_page: Option<i64>,
        #[serde(rename = "umaPage", default, skip_serializing_if = "Option::is_none")]
        pub uma_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200V3 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub known: Option<bool>,
        #[serde(rename = "registryKeeps", default, skip_serializing_if = "Option::is_none")]
        pub registry_keeps: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200 {
        UserList(sts_model_management_components_3::UserList),
        UserDetail(sts_model_management_components_3::UserDetail),
        V3(Answer200V3),
    }
}

/// Add a value to one of somebody's multi-valued attributes
pub mod add_user_attribute_value {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/add-attribute";
    pub const OPERATION_ID: &str = "addUserAttributeValue";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The attribute, as `attributeEditor.attributes[].name` in GET
        /// /admin-api/users?user= names it.
        pub attribute: String,
        /// The value to add.
        pub value: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors23;
}

/// Store a certificate on somebody's entry, so an outside certificate
/// authority's certificate signs them in
pub mod add_user_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/add-certificate";
    pub const OPERATION_ID: &str = "addUserCertificate";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The leaf, as one PEM block or base64 DER.
        pub certificate: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors38;
}

/// Add one owner to a service account
pub mod add_service_account_owner {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/add-service-account-owner";
    pub const OPERATION_ID: &str = "addServiceAccountOwner";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The service account, as /admin-api/users names it.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The person or group to add.
        pub owner: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors31;
}

/// Approve or deny a CIBA request waiting for somebody (development test
/// control)
pub mod answer_user_ciba_request {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/answer-ciba-request";
    pub const OPERATION_ID: &str = "answerUserCibaRequest";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The request's auth_req_id.
        pub id: String,
        /// true approves, false denies.
        pub approve: bool,
        /// The level the approval is recorded as reaching.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acr: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors36;
}

/// One person's app passwords, and which password-only doors refuse their own
/// password
pub mod get_user_app_passwords {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/users/app-passwords";
    pub const OPERATION_ID: &str = "getUserAppPasswords";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        pub user: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DoorsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PasswordOnlyDoors {
        #[serde(rename = "secondFactor", default, skip_serializing_if = "Option::is_none")]
        pub second_factor: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refused: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub accepted: Option<Vec<String>>,
        #[serde(rename = "passwordAloneDoors", default, skip_serializing_if = "Option::is_none")]
        pub password_alone_doors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sentence: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(rename = "maxPerPerson", default, skip_serializing_if = "Option::is_none")]
        pub max_per_person: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unreadable: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub doors: Option<Vec<Answer200DoorsItem>>,
        #[serde(rename = "passwordOnlyDoors", default, skip_serializing_if = "Option::is_none")]
        pub password_only_doors: Option<Answer200PasswordOnlyDoors>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub passwords: Option<Vec<sts_model_management_components_4::WithIdNameDoors>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pages: Option<i64>,
        #[serde(rename = "perPage", default, skip_serializing_if = "Option::is_none")]
        pub per_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_4::WithPagePagesPerPage>,
    }
}

/// Begin enrolling a passkey for somebody, in your own browser
pub mod begin_user_passkey_enrolment {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/begin-passkey-enrolment";
    pub const OPERATION_ID: &str = "beginUserPasskeyEnrolment";

    /// The lane (#643) where the realm offers both
    /// (webauthn.pqcAlongsideClassical): `primary`, the person's own user handle,
    /// or `pqc`; `primary` otherwise. `classical` is the deprecated name of
    /// `primary` (#2444): still accepted, read as `primary`, and never answered.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyLane {
        #[serde(rename = "primary")]
        Primary,
        #[serde(rename = "pqc")]
        Pqc,
        #[serde(rename = "classical")]
        Classical,
    }

    /// Which kind of authenticator to ask for; the realm's attachment setting
    /// decides either way.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKind {
        #[serde(rename = "passkey")]
        Passkey,
        #[serde(rename = "security-key")]
        SecurityKey,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// Ignored since #1135: a passkey has no role. Accepted so that an older
        /// body is not refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub role: Option<String>,
        /// The lane (#643) where the realm offers both
        /// (webauthn.pqcAlongsideClassical): `primary`, the person's own user
        /// handle, or `pqc`; `primary` otherwise. `classical` is the deprecated
        /// name of `primary` (#2444): still accepted, read as `primary`, and never
        /// answered.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lane: Option<BodyLane>,
        /// Which kind of authenticator to ask for; the realm's attachment setting
        /// decides either way.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<BodyKind>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors52;
}

/// Begin upgrading a person's classical passkey
pub mod begin_user_passkey_upgrade {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/begin-passkey-upgrade";
    pub const OPERATION_ID: &str = "beginUserPasskeyUpgrade";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub user: String,
        #[serde(rename = "credentialId")]
        pub credential_id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors49;
}

/// Cancel a person's pending passkey upgrade
pub mod cancel_user_passkey_upgrade {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/cancel-passkey-upgrade";
    pub const OPERATION_ID: &str = "cancelUserPasskeyUpgrade";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// A blank value (empty or only whitespace) is refused; `username` is read
        /// instead when `user` is empty.
        pub user: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
    }
}

/// The certificates stored on one person's entry (userCertificate)
pub mod get_user_certificates {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/users/certificates";
    pub const OPERATION_ID: &str = "getUserCertificates";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        pub user: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SshCertificatesItem {
        /// The serial, lower-case hex.
        #[serde(rename = "serialHex")]
        pub serial_hex: String,
        /// The certified key's OpenSSH type.
        #[serde(rename = "keyType")]
        pub key_type: String,
        /// The certified key's SHA256 fingerprint.
        #[serde(rename = "keyFingerprint")]
        pub key_fingerprint: String,
        pub principals: Vec<String>,
        #[serde(rename = "issuedAt")]
        pub issued_at: String,
        #[serde(rename = "notAfter")]
        pub not_after: String,
        /// `classical`, or `ssh-mldsa-65` for a certificate the ML-DSA authority
        /// signed.
        pub authority: String,
        /// The certificate in OpenSSH text form; empty for one issued before #2050,
        /// whose text was never kept.
        pub certificate: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub certificates: Option<sts_model_management_components_4::WithSubjectLabelEnrolledAt>,
        /// The person's S/MIME certificates (userSMIMECertificate), described as
        /// the stored ones are (#2050).
        #[serde(rename = "smimeCertificates", default, skip_serializing_if = "Option::is_none")]
        pub smime_certificates: Option<sts_model_management_components_4::WithSubjectLabelEnrolledAt>,
        /// The person's live SSH user certificates, as their entry carries them
        /// (stsSshUserCertificate, #2050).
        #[serde(rename = "sshCertificates", default, skip_serializing_if = "Option::is_none")]
        pub ssh_certificates: Option<Vec<Answer200SshCertificatesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rule: Option<String>,
    }
}

/// Clear somebody's recovery codes
pub mod clear_user_backup_codes {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/clear-backup-codes";
    pub const OPERATION_ID: &str = "clearUserBackupCodes";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// How the person's identity was verified, in at least 8 characters.
        /// Product mode requires it, and it is recorded in the audit log. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evidence: Option<String>,
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        /// A blank value (empty or only whitespace) is refused; `username` is read
        /// instead when `user` is empty. A blank value (empty or only whitespace)
        /// is refused; `username` is read instead when `user` is empty. A blank
        /// value (empty or only whitespace) is refused; `username` is read instead
        /// when `user` is empty. A blank value (empty or only whitespace) is
        /// refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors20;
}

/// Turn off somebody's emailed second factor
pub mod clear_user_email_factor {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/clear-email-factor";
    pub const OPERATION_ID: &str = "clearUserEmailFactor";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// How the person's identity was verified, in at least 8 characters.
        /// Product mode requires it, and it is recorded in the audit log. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evidence: Option<String>,
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        /// A blank value (empty or only whitespace) is refused; `username` is read
        /// instead when `user` is empty. A blank value (empty or only whitespace)
        /// is refused; `username` is read instead when `user` is empty. A blank
        /// value (empty or only whitespace) is refused; `username` is read instead
        /// when `user` is empty. A blank value (empty or only whitespace) is
        /// refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors21;
}

/// Clear somebody's one-time code token (HOTP) (#1955)
pub mod clear_user_hotp_token {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/clear-hotp";
    pub const OPERATION_ID: &str = "clearUserHotpToken";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// How the person's identity was verified, in at least 8 characters.
        /// Product mode requires it, and it is recorded in the audit log. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evidence: Option<String>,
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        /// A blank value (empty or only whitespace) is refused; `username` is read
        /// instead when `user` is empty. A blank value (empty or only whitespace)
        /// is refused; `username` is read instead when `user` is empty. A blank
        /// value (empty or only whitespace) is refused; `username` is read instead
        /// when `user` is empty. A blank value (empty or only whitespace) is
        /// refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors20;
}

/// Remove one of somebody's security keys
pub mod clear_user_security_key {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/clear-key";
    pub const OPERATION_ID: &str = "clearUserSecurityKey";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// How the person's identity was verified, in at least 8 characters.
        /// Product mode requires it, and it is recorded in the audit log. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evidence: Option<String>,
        /// A blank value (empty or only whitespace) is refused; `username` is read
        /// instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// base64url, as WebAuthn produced it.
        #[serde(rename = "credentialId")]
        pub credential_id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors20;
}

/// Clear somebody's authenticator app enrolment
pub mod clear_user_authenticator_app {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/clear-totp";
    pub const OPERATION_ID: &str = "clearUserAuthenticatorApp";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// How the person's identity was verified, in at least 8 characters.
        /// Product mode requires it, and it is recorded in the audit log. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evidence: Option<String>,
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        /// A blank value (empty or only whitespace) is refused; `username` is read
        /// instead when `user` is empty. A blank value (empty or only whitespace)
        /// is refused; `username` is read instead when `user` is empty. A blank
        /// value (empty or only whitespace) is refused; `username` is read instead
        /// when `user` is empty. A blank value (empty or only whitespace) is
        /// refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors20;
}

/// Clear somebody's YubiKey OTP (#1955)
pub mod clear_user_yubi_otp {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/clear-yubi";
    pub const OPERATION_ID: &str = "clearUserYubiOtp";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// How the person's identity was verified, in at least 8 characters.
        /// Product mode requires it, and it is recorded in the audit log. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evidence: Option<String>,
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        /// A blank value (empty or only whitespace) is refused; `username` is read
        /// instead when `user` is empty. A blank value (empty or only whitespace)
        /// is refused; `username` is read instead when `user` is empty. A blank
        /// value (empty or only whitespace) is refused; `username` is read instead
        /// when `user` is empty. A blank value (empty or only whitespace) is
        /// refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors20;
}

/// Put a person in the directory before they authenticate
pub mod create_user {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/create";
    pub const OPERATION_ID: &str = "createUser";

    /// How they first get in. **`generate` is the DEFAULT since 2026-09-12**: a
    /// password drawn to satisfy this realm's password policy (`GET
    /// /admin-api/policies`), set, and RETURNED ONCE in `password` — this service
    /// stores a scrypt hash and cannot produce it again. It costs one hash per
    /// create, about 70ms, so a bulk load that wants nobody holding anything sends
    /// `none`. `none` was the default before, and in development mode it is enough
    /// to sign in, since no password is checked there; `password`, hashing the
    /// `password` field onto the entry, and refused by the password policy in
    /// product mode when it does not meet it; `activation`, issuing a single-use
    /// link and returning it ONCE in `activationUrl` for you to send them, at which
    /// they choose a password, a security key or both. **A CREDENTIAL STEP THAT
    /// FAILS DOES NOT UNDO THE CREATE.** A password can only be written onto an
    /// entry that exists, so the person is there either way; the reply is `ok:
    /// true` with `credentialError` set and says so, because answering `ok: false`
    /// would send a caller to create them again and meet "that username is taken".
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyCredential {
        #[serde(rename = "none")]
        None,
        #[serde(rename = "password")]
        Password,
        #[serde(rename = "generate")]
        Generate,
        #[serde(rename = "activation")]
        Activation,
    }

    /// With `credential: activation`, `mail` (#63) sends the link to the address on
    /// the person's entry through the realm's mail transport and does NOT return
    /// it: the answer carries `mailedTo`. If it cannot be mailed the link is
    /// returned as with `show` (the default), with `mailError` saying why.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyDeliver {
        #[serde(rename = "show")]
        Show,
        #[serde(rename = "mail")]
        Mail,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The name they will authenticate under — the same string that appears in
        /// a token's `sub` and on /admin/users. Not a DN and not a `did:`, and it
        /// may not carry a character RFC 4514 reserves in a DN: those name entries
        /// that get here by being presented rather than by being created.
        pub username: String,
        /// Optional. What the entry's `description` says about why it exists; the
        /// default says it was created by hand rather than by authenticating. An
        /// `attributes.description` wins over it, because an operator's own
        /// sentence about a person is the more useful one and two values would be
        /// the entry answering the question twice.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub note: Option<String>,
        /// What is known about them, as `{attribute: value}`. The names are the
        /// catalogue `GET /admin-api/users/new` publishes, in that document's own
        /// spelling, and they are the names the entry carries — so an `ldapsearch`
        /// shows exactly what was sent. **A NAME THAT IS NOT ON THE CATALOGUE IS
        /// REFUSED and the whole create fails**, rather than the value being
        /// ignored: silently dropping it would answer "created" to a request asking
        /// for something this did not do. `userPassword` is refused by that rule —
        /// use `credential` — and so is `uid`, which is `username`. An empty string
        /// is the same as sending nothing: the attribute is absent from the entry
        /// rather than present and empty. In product mode nothing is invented
        /// whatever `invent` says, so `attributes` must supply every attribute the
        /// realm's attribute policy requires (by default cn, sn, givenName and
        /// mail; cn is derived from givenName and sn when absent), or the create is
        /// refused naming the missing ones.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attributes: Option<serde_json::Map<String, serde_json::Value>>,
        /// Whether to MAKE UP the attributes not sent. **Defaults to TRUE**, which
        /// is what this operation has always done and what its own description
        /// above promises: `vc_claims.js` invents a consistent person per username,
        /// so the entry and any credential issued for them agree from the start.
        /// Send `false` for an entry carrying ONLY what you sent — its object
        /// classes, its uid, a description and your attributes. That is what the
        /// console's form does. It is not a promise the entry stays that way: the
        /// Populate button on /admin/vc fills every missing SELECTED attribute on
        /// every person, and does not know which were typed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub invent: Option<bool>,
        /// How they first get in. **`generate` is the DEFAULT since 2026-09-12**: a
        /// password drawn to satisfy this realm's password policy (`GET
        /// /admin-api/policies`), set, and RETURNED ONCE in `password` — this
        /// service stores a scrypt hash and cannot produce it again. It costs one
        /// hash per create, about 70ms, so a bulk load that wants nobody holding
        /// anything sends `none`. `none` was the default before, and in development
        /// mode it is enough to sign in, since no password is checked there;
        /// `password`, hashing the `password` field onto the entry, and refused by
        /// the password policy in product mode when it does not meet it;
        /// `activation`, issuing a single-use link and returning it ONCE in
        /// `activationUrl` for you to send them, at which they choose a password, a
        /// security key or both. **A CREDENTIAL STEP THAT FAILS DOES NOT UNDO THE
        /// CREATE.** A password can only be written onto an entry that exists, so
        /// the person is there either way; the reply is `ok: true` with
        /// `credentialError` set and says so, because answering `ok: false` would
        /// send a caller to create them again and meet "that username is taken".
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub credential: Option<BodyCredential>,
        /// Read only when `credential` is `password`. Hashed with scrypt by
        /// credentials.js and never stored or logged in the clear; nothing in this
        /// service can show it again.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub password: Option<String>,
        /// Optional, and CHECKED WHERE SENT: the console's form always sends it,
        /// because a mistyped password nobody can read back is a person who cannot
        /// sign in and nobody who can say why. An API caller with one value has
        /// nothing to mistype against and may omit it.
        #[serde(rename = "passwordConfirm", default, skip_serializing_if = "Option::is_none")]
        pub password_confirm: Option<String>,
        /// Create the person as a SERVICE ACCOUNT (#221): a person entry carrying
        /// `stsServiceAccount`, governed by the realm's service-account policy.
        /// `owners`, and `destination` with `secretName`, are read with it, and
        /// checked BEFORE the person is created — a refusal creates nobody.
        #[serde(rename = "serviceAccount", default, skip_serializing_if = "Option::is_none")]
        pub service_account: Option<bool>,
        /// With `serviceAccount` true, at least one owner is required while the
        /// realm's service-account policy has requireOwner on (the default).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub owners: Option<sts_model_base::unions::StringOrList>,
        /// With `serviceAccount`: the DN of the push destination (an application
        /// entry) its rotated password is written to.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub destination: Option<String>,
        /// With `destination`: the secret's name or path there, which must already
        /// exist.
        #[serde(rename = "secretName", default, skip_serializing_if = "Option::is_none")]
        pub secret_name: Option<String>,
        /// With `credential: activation`, `mail` (#63) sends the link to the
        /// address on the person's entry through the realm's mail transport and
        /// does NOT return it: the answer carries `mailedTo`. If it cannot be
        /// mailed the link is returned as with `show` (the default), with
        /// `mailError` saying why.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub deliver: Option<BodyDeliver>,
        /// Only when this service is deployed as cells (#98): the id of the cell
        /// the person is homed in. Empty means the realm's `cells.homeCell`, or the
        /// cell that answers. Another cell's id makes the creation THERE; a cell
        /// the service does not have, or one in a jurisdiction the realm does not
        /// allow, is refused 400. Ignored in single-cell mode.
        #[serde(rename = "homeCell", default, skip_serializing_if = "Option::is_none")]
        pub home_cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors18;
}

/// Make an app password for somebody, returned once
pub mod create_user_app_password {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/create-app-password";
    pub const OPERATION_ID: &str = "createUserAppPassword";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyDoorsItem {
        #[serde(rename = "ldap")]
        Ldap,
        #[serde(rename = "wstrust")]
        Wstrust,
        #[serde(rename = "scim")]
        Scim,
        #[serde(rename = "ssf")]
        Ssf,
        #[serde(rename = "est")]
        Est,
        #[serde(rename = "xacml-pep")]
        XacmlPep,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// What it is for — the client it goes in. At most 64 characters, unique
        /// among this person's.
        pub name: String,
        /// The doors it is accepted at. At least one.
        pub doors: Vec<BodyDoorsItem>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors47;
}

/// Deactivate a did:web this realm publishes for somebody
pub mod deactivate_user_published_did {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/deactivate-published-did";
    pub const OPERATION_ID: &str = "deactivateUserPublishedDid";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The DID, or its random id (`rid`), as GET
        /// /admin-api/users/published-dids lists it.
        pub did: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors43;
}

/// Delete somebody's entry from the directory
pub mod delete_user {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/delete";
    pub const OPERATION_ID: &str = "deleteUser";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_3::UserDeleted;
}

/// One person's devices (ou=devices)
pub mod get_user_devices {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/users/devices";
    pub const OPERATION_ID: &str = "getUserDevices";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        pub user: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DevicesItemKeysItemAttestationRevocation {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub serial: Option<String>,
        #[serde(rename = "listVersion", default, skip_serializing_if = "Option::is_none")]
        pub list_version: Option<String>,
        #[serde(rename = "checkedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub checked_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(rename = "chainSerials", default, skip_serializing_if = "Option::is_none")]
        pub chain_serials: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DevicesItemKeysItemAttestationFreshness {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detail: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DevicesItemKeysItemAttestation {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub level: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub format: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub summary: Option<String>,
        #[serde(rename = "verifiedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub verified_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(rename = "chainSerials", default, skip_serializing_if = "Option::is_none")]
        pub chain_serials: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revocation: Option<Answer200DevicesItemKeysItemAttestationRevocation>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub freshness: Option<Answer200DevicesItemKeysItemAttestationFreshness>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DevicesItemKeysItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub thumbprint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub added: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(rename = "addedBy", default, skip_serializing_if = "Option::is_none")]
        pub added_by: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub proof: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attestation: Option<Answer200DevicesItemKeysItemAttestation>,
        /// A device key's public material as its kind carries it: a client's JWK, a
        /// certificate, or a WebAuthn credential.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub material: Option<serde_json::Value>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DevicesItemAttestation {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub level: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub format: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub summary: Option<String>,
        #[serde(rename = "keyId", default, skip_serializing_if = "Option::is_none")]
        pub key_id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DevicesItemEnrolment {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub method: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actor: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DevicesItemRememberedBrowser {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub generation: Option<f64>,
        #[serde(rename = "issuedAt", default, skip_serializing_if = "Option::is_none")]
        pub issued_at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub browser: Option<String>,
        #[serde(rename = "secondFactorAt", default, skip_serializing_if = "Option::is_none")]
        pub second_factor_at: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DevicesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub owner: Option<String>,
        #[serde(rename = "ownerKind", default, skip_serializing_if = "Option::is_none")]
        pub owner_kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub applications: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub keys: Option<Vec<Answer200DevicesItemKeysItem>>,
        #[serde(rename = "keyKinds", default, skip_serializing_if = "Option::is_none")]
        pub key_kinds: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attestation: Option<Answer200DevicesItemAttestation>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub compliance: Option<String>,
        #[serde(rename = "complianceChange", default, skip_serializing_if = "Option::is_none")]
        pub compliance_change: Option<sts_model_management_components_1::ComplianceChangeValue>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<String>,
        #[serde(rename = "statusChange", default, skip_serializing_if = "Option::is_none")]
        pub status_change: Option<sts_model_management_components_1::ComplianceChangeValue>,
        #[serde(rename = "riskLevel", default, skip_serializing_if = "Option::is_none")]
        pub risk_level: Option<String>,
        #[serde(rename = "riskChange", default, skip_serializing_if = "Option::is_none")]
        pub risk_change: Option<sts_model_management_components_1::ComplianceChangeValue>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub platform: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub model: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub os: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enrolment: Option<Answer200DevicesItemEnrolment>,
        #[serde(rename = "nativeSso", default, skip_serializing_if = "Option::is_none")]
        pub native_sso: Option<bool>,
        #[serde(rename = "rememberedBrowser", default, skip_serializing_if = "Option::is_none")]
        pub remembered_browser: Option<Answer200DevicesItemRememberedBrowser>,
        #[serde(rename = "sessionLive", default, skip_serializing_if = "Option::is_none")]
        pub session_live: Option<bool>,
        #[serde(rename = "lastUsed", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_used: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub created: Option<Option<sts_model_base::unions::NumberOrString>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        #[serde(rename = "maxPerPerson", default, skip_serializing_if = "Option::is_none")]
        pub max_per_person: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub devices: Option<Vec<Answer200DevicesItem>>,
    }
}

/// Disable somebody's account, and end everything they hold
pub mod disable_user_account {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/disable";
    pub const OPERATION_ID: &str = "disableUserAccount";

    /// RISC account-disabled's `reason` (section 2.2), sent to receivers; omitted
    /// when not given (#146).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyRiscReason {
        #[serde(rename = "hijacking")]
        Hijacking,
        #[serde(rename = "bulk-account")]
        BulkAccount,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// Recorded on the audit row.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
        /// RISC account-disabled's `reason` (section 2.2), sent to receivers;
        /// omitted when not given (#146).
        #[serde(rename = "riscReason", default, skip_serializing_if = "Option::is_none")]
        pub risc_reason: Option<BodyRiscReason>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors45;
}

/// Remove every second factor somebody holds
pub mod disable_user_second_factors {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/disable-mfa";
    pub const OPERATION_ID: &str = "disableUserSecondFactors";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// How the person's identity was verified, in at least 8 characters.
        /// Product mode requires it, and it is recorded in the audit log. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evidence: Option<String>,
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors28;
}

/// Remove every passkey somebody holds
pub mod disable_user_passkeys {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/disable-primary-keys";
    pub const OPERATION_ID: &str = "disableUserPasskeys";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// How the person's identity was verified, in at least 8 characters.
        /// Product mode requires it, and it is recorded in the audit log. In
        /// product mode it is required, and what counts is its length after leading
        /// and trailing whitespace is trimmed (at least 8 characters); only the
        /// first 500 characters are kept. Development mode does not ask for it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evidence: Option<String>,
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors27;
}

/// Enable a disabled account again
pub mod enable_user_account {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/enable";
    pub const OPERATION_ID: &str = "enableUserAccount";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// Recorded on the audit row.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors45;
}

/// Enrol a self-issued (SIOPv2) subject for somebody
pub mod enrol_user_self_issued_subject {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/enrol-self-issued-subject";
    pub const OPERATION_ID: &str = "enrolUserSelfIssuedSubject";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The DID, thumbprint or JWK. A did:jwk, did:key or did:web, an RFC 9278
        /// JWK thumbprint URI, a base64url SHA-256 JWK thumbprint (43 characters),
        /// or a public JWK as JSON text (no private `d`).
        pub subject: String,
        /// A name for it, at most 64 characters.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors41;
}

/// Export one person's entry as an LDIF file
pub mod export_user_ldif {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/export-ldif";
    pub const OPERATION_ID: &str = "exportUserLdif";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyCredentialsV1 {
        #[serde(rename = "true")]
        True,
        #[serde(rename = "false")]
        False,
        #[serde(rename = "on")]
        On,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyCredentials {
        V1(BodyCredentialsV1),
        Bool(bool),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// Include credential material, UNENCRYPTED. False when absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub credentials: Option<BodyCredentials>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_3::UserLdifExportAnswer;
}

/// Link a federation partner's subject to a person
pub mod link_user_federation {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/federation-link";
    pub const OPERATION_ID: &str = "linkUserFederation";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The service-provider-side relationship the link is through.
        pub relationship: String,
        /// The partner's identifier for the person.
        pub subject: String,
        /// The partner's entity ID or `iss`; the relationship's fedPeer when
        /// omitted, and refused if it differs from it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors46;
}

/// Remove a federation partner's link from a person, and end the sessions it
/// made
pub mod unlink_user_federation {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/federation-unlink";
    pub const OPERATION_ID: &str = "unlinkUserFederation";

    /// Name the link either whole in `link`, or by `relationship` with `subject`
    /// (and `issuer` when it is not the relationship's fedPeer); with `link` blank,
    /// `relationship` must not be blank.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The whole value, as `federationLinks[].link` shows it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub link: Option<String>,
        /// Instead of `link`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub relationship: Option<String>,
        /// Instead of `link`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        /// Instead of `link`; the relationship's fedPeer when omitted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors46;
}

/// Finish enrolling a passkey for somebody
pub mod finish_user_passkey_enrolment {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/finish-passkey-enrolment";
    pub const OPERATION_ID: &str = "finishUserPasskeyEnrolment";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The `enrolmentId` the begin answered.
        #[serde(rename = "enrolmentId")]
        pub enrolment_id: String,
        /// The browser's registration as JSON: `id`, `rawId`, `type`,
        /// `authenticatorAttachment`, `clientExtensionResults` and `response`
        /// (`clientDataJSON`, `attestationObject`, `transports`), base64url — or `{
        /// error, message }` where the browser refused.
        pub credential: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors53;
}

/// Finish upgrading a person's passkey
pub mod finish_user_passkey_upgrade {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/finish-passkey-upgrade";
    pub const OPERATION_ID: &str = "finishUserPasskeyUpgrade";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// A blank value (empty or only whitespace) is refused; `username` is read
        /// instead when `user` is empty. A blank value (empty or only whitespace)
        /// is refused; `username` is read instead when `user` is empty.
        pub user: String,
        #[serde(rename = "upgradeId")]
        pub upgrade_id: String,
        pub credential: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors51;
}

/// Create a person from an LDIF file
pub mod import_user_ldif {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/import-ldif";
    pub const OPERATION_ID: &str = "importUserLdif";

    /// An uploaded LDIF file: its name and its text.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct BodyFile {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        pub text: String,
    }

    /// Send `ldif`, or `file` with its `text`: the document must hold exactly one
    /// record, and it must be a person (uid=<name>,ou=users,... with that name as
    /// its one uid). `ldif` wins when it is not blank. No LDIF with a different
    /// number of records, and no application entry, is accepted.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The LDIF document.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ldif: Option<String>,
        /// An uploaded LDIF file: its name and its text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub file: Option<BodyFile>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_3::UserLdifImportAnswer;
}

/// Import a legacy FIDO U2F security key for somebody
pub mod import_user_u2f_key {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/import-u2f-key";
    pub const OPERATION_ID: &str = "importUserU2fKey";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The AppID the key was registered under, an https URL
        /// `webauthn.u2fAppIds` lists.
        #[serde(rename = "appId")]
        pub app_id: String,
        /// The U2F key handle, base64 or base64url of 1 to 255 bytes.
        #[serde(rename = "keyHandle")]
        pub key_handle: String,
        /// The P-256 public key as the uncompressed point, base64 or base64url of
        /// 65 bytes.
        #[serde(rename = "publicKey")]
        pub public_key: String,
        /// The signature counter the legacy service last recorded, 0 to 4294967295;
        /// 0 when left out.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counter: Option<sts_model_base::unions::IntegerOrString>,
        /// A name for the key; empty gives it the default.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
    }
}

/// Issue a one-time activation link for a provisioned person
pub mod issue_activation_link {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/issue-activation";
    pub const OPERATION_ID: &str = "issueActivationLink";

    /// `mail` (#63) sends the link to the address on the person's entry through the
    /// realm's mail transport and does NOT return it: the answer carries
    /// `mailedTo`. If it cannot be mailed the link is returned as with `show` (the
    /// default), with `mailError` saying why.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyDeliver {
        #[serde(rename = "show")]
        Show,
        #[serde(rename = "mail")]
        Mail,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them. They must already exist.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// `mail` (#63) sends the link to the address on the person's entry through
        /// the realm's mail transport and does NOT return it: the answer carries
        /// `mailedTo`. If it cannot be mailed the link is returned as with `show`
        /// (the default), with `mailError` saying why.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub deliver: Option<BodyDeliver>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors17;
}

/// Revoke somebody's password and issue a one-time reset link
pub mod issue_password_reset_link {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/issue-password-reset";
    pub const OPERATION_ID: &str = "issuePasswordResetLink";

    /// `mail` (#63) sends the link to the address on the person's entry through the
    /// realm's mail transport and does NOT return it: the answer carries
    /// `mailedTo`. If it cannot be mailed the link is returned as with `show` (the
    /// default), with `mailError` saying why.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyDeliver {
        #[serde(rename = "show")]
        Show,
        #[serde(rename = "mail")]
        Mail,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The reset is BECAUSE a credential was compromised: RISC
        /// `credential-compromise` (`password`) is sent as well (#146).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub compromised: Option<bool>,
        /// `mail` (#63) sends the link to the address on the person's entry through
        /// the realm's mail transport and does NOT return it: the answer carries
        /// `mailedTo`. If it cannot be mailed the link is returned as with `show`
        /// (the default), with `mailError` saying why.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub deliver: Option<BodyDeliver>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors26;
}

/// Issue somebody a message-signing certificate from this realm's CA
pub mod issue_user_signing_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/issue-signing-certificate";
    pub const OPERATION_ID: &str = "issueUserSigningCertificate";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKeyAlg {
        #[serde(rename = "rsa-2048")]
        Rsa2048,
        #[serde(rename = "rsa-3072")]
        Rsa3072,
        #[serde(rename = "ec-p256")]
        EcP256,
        #[serde(rename = "ec-p384")]
        EcP384,
        #[serde(rename = "ml-dsa-44")]
        MlDsa44,
        #[serde(rename = "ml-dsa-65")]
        MlDsa65,
        #[serde(rename = "ml-dsa-87")]
        MlDsa87,
        #[serde(rename = "mldsa65-ecdsa-p384-sha512")]
        Mldsa65EcdsaP384Sha512,
        #[serde(rename = "mldsa87-ecdsa-p384-sha512")]
        Mldsa87EcdsaP384Sha512,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        pub password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub confirm: Option<String>,
        #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
        pub key_alg: Option<BodyKeyAlg>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub days: Option<i64>,
        /// The serials of this holder's valid certificates of the same kind that
        /// this one replaces (#2373). Each is revoked as superseded in the same
        /// act, after the new one is issued and under the holder's issuance lock,
        /// and stops counting toward the cap at once; one that is not a valid
        /// certificate of the holder's refuses the issue before anything is made
        /// (STS-PKI-0320). A certificate revoked on its own counts until it
        /// expires.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub replaces: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors39;
}

/// Issue somebody a TLS client certificate from this realm's CA
pub mod issue_user_tls_client_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/issue-tls-client-certificate";
    pub const OPERATION_ID: &str = "issueUserTlsClientCertificate";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKeyAlg {
        #[serde(rename = "rsa-2048")]
        Rsa2048,
        #[serde(rename = "rsa-3072")]
        Rsa3072,
        #[serde(rename = "ec-p256")]
        EcP256,
        #[serde(rename = "ec-p384")]
        EcP384,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        pub password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub confirm: Option<String>,
        #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
        pub key_alg: Option<BodyKeyAlg>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub days: Option<i64>,
        /// The serials of this holder's valid certificates of the same kind that
        /// this one replaces (#2373). Each is revoked as superseded in the same
        /// act, after the new one is issued and under the holder's issuance lock,
        /// and stops counting toward the cap at once; one that is not a valid
        /// certificate of the holder's refuses the issue before anything is made
        /// (STS-PKI-0320). A certificate revoked on its own counts until it
        /// expires.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub replaces: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors194;
}

/// Every attribute a person may be created with, and the four ways they can be
/// given a way in
pub mod get_new_user_form {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/users/new";
    pub const OPERATION_ID: &str = "getNewUserForm";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub invent: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_2::NewUserForm;
}

/// Prove possession of a person's classical passkey
pub mod prove_user_passkey_upgrade {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/prove-passkey-upgrade";
    pub const OPERATION_ID: &str = "proveUserPasskeyUpgrade";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// A blank value (empty or only whitespace) is refused; `username` is read
        /// instead when `user` is empty. A blank value (empty or only whitespace)
        /// is refused; `username` is read instead when `user` is empty.
        pub user: String,
        #[serde(rename = "upgradeId")]
        pub upgrade_id: String,
        pub credential: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors50;
}

/// The did:web DIDs this realm publishes for one person
pub mod get_user_published_dids {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/users/published-dids";
    pub const OPERATION_ID: &str = "getUserPublishedDids";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        pub user: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DidsItemDeactivatedV1 {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub by: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub via: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200DidsItemDeactivated {
        V1(Answer200DidsItemDeactivatedV1),
        Bool(bool),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DidsItemPending {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub change: Option<String>,
        #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub expires_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DidsItemVersionsItemKeysItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kty: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub crv: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub alg: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DidsItemVersionsItemAuthorizedByItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(rename = "keyThumbprint", default, skip_serializing_if = "Option::is_none")]
        pub key_thumbprint: Option<String>,
        #[serde(rename = "versionId", default, skip_serializing_if = "Option::is_none")]
        pub version_id: Option<sts_model_base::unions::NumberOrString>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub transaction: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DidsItemVersionsItem {
        #[serde(rename = "versionId", default, skip_serializing_if = "Option::is_none")]
        pub version_id: Option<sts_model_base::unions::NumberOrString>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub created: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub change: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub keys: Option<Vec<Answer200DidsItemVersionsItemKeysItem>>,
        #[serde(rename = "authorizedBy", default, skip_serializing_if = "Option::is_none")]
        pub authorized_by: Option<Vec<Answer200DidsItemVersionsItemAuthorizedByItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DidsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub did: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub custody: Option<String>,
        #[serde(rename = "documentUrl", default, skip_serializing_if = "Option::is_none")]
        pub document_url: Option<String>,
        #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub created_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub by: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub deactivated: Option<Option<Answer200DidsItemDeactivated>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub proof: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub preferred: Option<bool>,
        #[serde(rename = "currentVersion", default, skip_serializing_if = "Option::is_none")]
        pub current_version: Option<sts_model_base::unions::NumberOrString>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pending: Option<Answer200DidsItemPending>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub versions: Option<Vec<Answer200DidsItemVersionsItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        #[serde(rename = "entryFound", default, skip_serializing_if = "Option::is_none")]
        pub entry_found: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub publishing: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub custody: Option<String>,
        #[serde(rename = "maxPerPerson", default, skip_serializing_if = "Option::is_none")]
        pub max_per_person: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dids: Option<Vec<Answer200DidsItem>>,
    }
}

/// Record an identity verification for somebody
pub mod record_user_verification {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/record-verification";
    pub const OPERATION_ID: &str = "recordUserVerification";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyClaimsItem {
        #[serde(rename = "name")]
        Name,
        #[serde(rename = "given_name")]
        GivenName,
        #[serde(rename = "family_name")]
        FamilyName,
        #[serde(rename = "middle_name")]
        MiddleName,
        #[serde(rename = "birthdate")]
        Birthdate,
        #[serde(rename = "gender")]
        Gender,
        #[serde(rename = "address")]
        Address,
        #[serde(rename = "email")]
        Email,
        #[serde(rename = "phone_number")]
        PhoneNumber,
        #[serde(rename = "place_of_birth")]
        PlaceOfBirth,
        #[serde(rename = "nationalities")]
        Nationalities,
        #[serde(rename = "birth_family_name")]
        BirthFamilyName,
        #[serde(rename = "birth_given_name")]
        BirthGivenName,
        #[serde(rename = "birth_middle_name")]
        BirthMiddleName,
        #[serde(rename = "salutation")]
        Salutation,
        #[serde(rename = "title")]
        Title,
        #[serde(rename = "msisdn")]
        Msisdn,
        #[serde(rename = "also_known_as")]
        AlsoKnownAs,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct Body {
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The verification element (Identity Assurance section 5.1).
        pub verification: serde_json::Map<String, serde_json::Value>,
        /// The claims it covered, from claims_in_verified_claims_supported.
        pub claims: Vec<BodyClaimsItem>,
        /// The members the schema does not name, which it allows.
        #[serde(flatten)]
        pub extra: serde_json::Map<String, serde_json::Value>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors44;
}

/// Remove one value from one of somebody's attributes
pub mod remove_user_attribute_value {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/remove-attribute";
    pub const OPERATION_ID: &str = "removeUserAttributeValue";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The attribute, as `attributeEditor.attributes[].name` in GET
        /// /admin-api/users?user= names it.
        pub attribute: String,
        /// The value to remove.
        pub value: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors23;
}

/// Take a stored certificate off somebody's entry
pub mod remove_user_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/remove-certificate";
    pub const OPERATION_ID: &str = "removeUserCertificate";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The SHA-256 of the certificate's DER, hex.
        pub sha256: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors38;
}

/// Remove one of somebody's devices
pub mod remove_user_device {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/remove-device";
    pub const OPERATION_ID: &str = "removeUserDevice";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The device's id, from GET /admin-api/users/devices.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors37;
}

/// Remove one of somebody's self-issued subjects
pub mod remove_user_self_issued_subject {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/remove-self-issued-subject";
    pub const OPERATION_ID: &str = "removeUserSelfIssuedSubject";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The subject, as listed.
        pub subject: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors37;
}

/// Take one owner off a service account
pub mod remove_service_account_owner {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/remove-service-account-owner";
    pub const OPERATION_ID: &str = "removeServiceAccountOwner";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The service account, as /admin-api/users names it.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The owner's DN.
        pub owner: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors31;
}

/// Remove one of somebody's identity verifications
pub mod remove_user_verification {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/remove-verification";
    pub const OPERATION_ID: &str = "removeUserVerification";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The verification's id, from GET /admin-api/users/verifications.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors37;
}

/// Rename one of somebody's passkeys
pub mod rename_user_passkey {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/rename-key";
    pub const OPERATION_ID: &str = "renameUserPasskey";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// base64url, as WebAuthn produced it.
        #[serde(rename = "credentialId")]
        pub credential_id: String,
        /// The new name; empty restores the default.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
    }
}

/// Require somebody to sign in with a second factor
pub mod require_user_second_factor {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/require-mfa";
    pub const OPERATION_ID: &str = "requireUserSecondFactor";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors29;
}

/// Reset somebody's password to a generated one, returned once
pub mod reset_user_password {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/reset-password";
    pub const OPERATION_ID: &str = "resetUserPassword";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The reset is BECAUSE a credential was compromised: RISC
        /// `credential-compromise` (`password`) is sent as well (#146).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub compromised: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors25;
}

/// Revoke one of somebody's app passwords
pub mod revoke_user_app_password {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/revoke-app-password";
    pub const OPERATION_ID: &str = "revokeUserAppPassword";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The app password's public id.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors48;
}

/// Revoke one of somebody's message-signing certificates
pub mod revoke_user_signing_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/revoke-signing-certificate";
    pub const OPERATION_ID: &str = "revokeUserSigningCertificate";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyReason {
        #[serde(rename = "cessationOfOperation")]
        CessationOfOperation,
        #[serde(rename = "keyCompromise")]
        KeyCompromise,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        #[serde(rename = "serialHex")]
        pub serial_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<BodyReason>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors40;
}

/// Revoke one of somebody's TLS client certificates
pub mod revoke_user_tls_client_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/revoke-tls-client-certificate";
    pub const OPERATION_ID: &str = "revokeUserTlsClientCertificate";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyReason {
        #[serde(rename = "cessationOfOperation")]
        CessationOfOperation,
        #[serde(rename = "keyCompromise")]
        KeyCompromise,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        #[serde(rename = "serialHex")]
        pub serial_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<BodyReason>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors195;
}

/// Rotate a service account's password now
pub mod rotate_service_account_password {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/rotate-password";
    pub const OPERATION_ID: &str = "rotateServiceAccountPassword";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The service account, as /admin-api/users names it.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors32;
}

/// The self-issued (SIOPv2) subjects enrolled for one person
pub mod get_user_self_issued_subjects {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/users/self-issued-subjects";
    pub const OPERATION_ID: &str = "getUserSelfIssuedSubjects";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        pub user: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        #[serde(rename = "entryFound", default, skip_serializing_if = "Option::is_none")]
        pub entry_found: Option<bool>,
        #[serde(rename = "signInEnabled", default, skip_serializing_if = "Option::is_none")]
        pub sign_in_enabled: Option<bool>,
        #[serde(rename = "maxPerPerson", default, skip_serializing_if = "Option::is_none")]
        pub max_per_person: Option<f64>,
        #[serde(rename = "subjectSyntaxTypes", default, skip_serializing_if = "Option::is_none")]
        pub subject_syntax_types: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subjects: Option<Vec<sts_model_management_components_4::WithSubjectLabelEnrolledAt2>>,
    }
}

/// Replace every value of one of somebody's attributes
pub mod set_user_attribute {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/set-attribute";
    pub const OPERATION_ID: &str = "setUserAttribute";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The attribute, as `attributeEditor.attributes[].name` in GET
        /// /admin-api/users?user= names it.
        pub attribute: String,
        /// The one value it will hold; empty removes it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors23;
}

/// Record the account id a client knows somebody by
pub mod set_user_aud_sub {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/set-aud-sub";
    pub const OPERATION_ID: &str = "setUserAudSub";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The client_id.
        pub client: String,
        /// The aud_sub; empty removes it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
    }
}

/// Set the delegation semantics a person allows
pub mod set_user_delegation_semantics {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/set-delegation-semantics";
    pub const OPERATION_ID: &str = "setUserDelegationSemantics";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodySemanticsV1Item {
        #[serde(rename = "delegation")]
        Delegation,
        #[serde(rename = "impersonation")]
        Impersonation,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodySemantics {
        V1(Vec<BodySemanticsV1Item>),
        String(String),
    }

    /// The default; left out, it is cleared.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyDefault {
        #[serde(rename = "delegation")]
        Delegation,
        #[serde(rename = "impersonation")]
        Impersonation,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// delegation and/or impersonation, as a list or comma separated; empty
        /// clears.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub semantics: Option<BodySemantics>,
        /// The default; left out, it is cleared.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub default: Option<BodyDefault>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors35;
}

/// Store one language of somebody's name, address, profile or website
pub mod set_user_localized_claims {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/set-localized-claims";
    pub const OPERATION_ID: &str = "setUserLocalizedClaims";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// name, given_name, family_name, middle_name, nickname, address, profile
        /// or website.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claim: Option<String>,
        /// A BCP 47 language tag.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub locale: Option<String>,
        /// The value, for a claim other than address. Empty removes that language.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        /// The formatted address, when `claim` is address.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub formatted: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub street_address: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub locality: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub region: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub postal_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub country: Option<String>,
        /// True removes that language of the claim.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub remove: Option<sts_model_base::unions::BoolOrString>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Claims {
        /// Each language's name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub given_name: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub family_name: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub middle_name: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub nickname: Option<serde_json::Map<String, serde_json::Value>>,
        /// Each language's address, the whole object.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub address: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub website: Option<serde_json::Map<String, serde_json::Value>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claims: Option<Answer200Claims>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub offered: Option<Vec<String>>,
    }
}

/// Set somebody's email address
pub mod set_user_mail {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/set-mail";
    pub const OPERATION_ID: &str = "setUserMail";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The address.
        pub mail: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mail: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub verified: Option<bool>,
    }
}

/// Name the one party who may act for somebody
pub mod set_user_may_act {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/set-may-act";
    pub const OPERATION_ID: &str = "setUserMayAct";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The DN of the person or application; empty clears it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub delegate: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors34;
}

/// Mark somebody as one who cannot be delegated
pub mod set_user_not_delegated {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/set-not-delegated";
    pub const OPERATION_ID: &str = "setUserNotDelegated";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// true sets the flag (the default), false clears it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors33;
}

/// Set or replace somebody's password
pub mod set_user_password {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/set-password";
    pub const OPERATION_ID: &str = "setUserPassword";

    /// Send a non-empty `password`, or `generate` as true (true, or the text true,
    /// yes, on or 1); with neither the call is refused.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them. They must already exist.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The password to set. Required unless `generate` is true.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub password: Option<String>,
        /// Optional, checked where sent.
        #[serde(rename = "passwordConfirm", default, skip_serializing_if = "Option::is_none")]
        pub password_confirm: Option<String>,
        /// Make one up instead — 32 bytes of randomBytes, base64url, the same
        /// generator the product-mode bootstrap account uses. It is RETURNED ONCE
        /// in `password` and never again.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub generate: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors19;
}

/// Mark one of somebody's proved DIDs as their preferred one, or clear the mark
pub mod set_user_preferred_self_issued_subject {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/set-preferred-self-issued-subject";
    pub const OPERATION_ID: &str = "setUserPreferredSelfIssuedSubject";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The DID, as listed; empty or absent clears the mark.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors42;
}

/// Add or remove one of somebody's sign-in names
pub mod set_user_pseudonyms {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/set-pseudonyms";
    pub const OPERATION_ID: &str = "setUserPseudonyms";

    /// Send exactly one of `add`, `remove` or `cancelPending`: a member that is
    /// present counts even when empty, so sending two of them, or one that is
    /// blank, is refused.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// A name to add. Must not be blank after trimming.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub add: Option<String>,
        /// A live name to remove.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub remove: Option<String>,
        /// Only a true value is accepted (true, or the text true, on, 1 or yes, any
        /// case); false is refused, so leave the member out instead.
        #[serde(rename = "cancelPending", default, skip_serializing_if = "Option::is_none")]
        pub cancel_pending: Option<sts_model_base::unions::BoolOrString>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors22;
}

/// Make somebody a service account, or change one
pub mod set_user_service_account {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/set-service-account";
    pub const OPERATION_ID: &str = "setUserServiceAccount";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them. A blank value (empty or only
        /// whitespace) is refused; `username` is read instead when `user` is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// true makes or keeps them a service account (the default). false is
        /// refused on a service account, which is never made a person again, and
        /// changes nothing on an ordinary person.
        #[serde(rename = "serviceAccount", default, skip_serializing_if = "Option::is_none")]
        pub service_account: Option<bool>,
        /// The people and groups answerable for the account (#600), each a DN, a
        /// username or a group's cn: an array, or a string of one per line. It
        /// REPLACES the owners the account names; absent or empty is none, refused
        /// while the policy requires an owner, and always refused on a service
        /// account that names an owner now.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub owners: Option<sts_model_base::unions::StringOrList>,
        /// The DN of the push destination (an application entry).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub destination: Option<String>,
        /// The secret's name or path at the destination; it must already exist
        /// there.
        #[serde(rename = "secretName", default, skip_serializing_if = "Option::is_none")]
        pub secret_name: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors30;
}

/// Set or clear a service account's push destination
pub mod set_service_account_destination {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/set-service-account-destination";
    pub const OPERATION_ID: &str = "setServiceAccountDestination";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The service account, as /admin-api/users names it. A blank value (empty
        /// or only whitespace) is refused; `username` is read instead when `user`
        /// is empty.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// The destination's DN, or empty. Send both `destination` and
        /// `secretName`, or neither (empty clears).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub destination: Option<String>,
        /// The secret's name or path there, or empty.
        #[serde(rename = "secretName", default, skip_serializing_if = "Option::is_none")]
        pub secret_name: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors31;
}

/// Take the per-account second-factor requirement off
pub mod stop_requiring_user_second_factor {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/stop-requiring-mfa";
    pub const OPERATION_ID: &str = "stopRequiringUserSecondFactor";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors29;
}

/// Set several of somebody's attributes at once
pub mod update_user_fields {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/users/update-fields";
    pub const OPERATION_ID: &str = "updateUserFields";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, as /admin-api/users names them.
        pub user: String,
        /// Accepted for `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// Attribute name to a string or an array of strings; empty clears it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fields: Option<serde_json::Map<String, serde_json::Value>>,
        /// The fields the console's form drew, by attribute name, space or comma
        /// separated or as a list: each one is cleared when the form carries no
        /// value for it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub present: Option<sts_model_base::unions::StringOrList>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors24;
}

/// One person's identity verifications (OpenID Connect for Identity Assurance)
pub mod get_user_verifications {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/users/verifications";
    pub const OPERATION_ID: &str = "getUserVerifications";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        pub user: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        #[serde(rename = "trustFrameworks", default, skip_serializing_if = "Option::is_none")]
        pub trust_frameworks: Option<Vec<String>>,
        #[serde(rename = "evidenceTypes", default, skip_serializing_if = "Option::is_none")]
        pub evidence_types: Option<Vec<String>>,
        #[serde(rename = "documentTypes", default, skip_serializing_if = "Option::is_none")]
        pub document_types: Option<Vec<String>>,
        #[serde(rename = "checkMethods", default, skip_serializing_if = "Option::is_none")]
        pub check_methods: Option<Vec<String>>,
        #[serde(rename = "electronicRecordTypes", default, skip_serializing_if = "Option::is_none")]
        pub electronic_record_types: Option<Vec<String>>,
        #[serde(rename = "attestationTypes", default, skip_serializing_if = "Option::is_none")]
        pub attestation_types: Option<Vec<String>>,
        #[serde(rename = "verifiableClaims", default, skip_serializing_if = "Option::is_none")]
        pub verifiable_claims: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub verifications: Option<Vec<sts_model_management_components_4::WithIdRecordedSource>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pages: Option<i64>,
        #[serde(rename = "perPage", default, skip_serializing_if = "Option::is_none")]
        pub per_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_4::WithPagePagesPerPage>,
    }
}

/// A verification's outcome, or the verifications still open
pub mod get_verifications {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/verifications";
    pub const OPERATION_ID: &str = "getVerifications";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200VerdictChecksItemDetail {
        V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
        Bool(bool),
        Number(f64),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200VerdictChecksItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ok: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub detail: Option<Option<Answer200VerdictChecksItemDetail>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200VerdictDisclosedItem {
        V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
        Bool(bool),
        Number(f64),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200VerdictExtraDisclosedItem {
        V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
        Bool(bool),
        Number(f64),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200VerdictVct {
        V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
        Bool(bool),
        Number(f64),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200VerdictSub {
        V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
        Bool(bool),
        Number(f64),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200VerdictPresentationDigest {
        V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
        Bool(bool),
        Number(f64),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200VerdictSelfIssuedSubject {
        V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
        Bool(bool),
        Number(f64),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200VerdictSelfIssued {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub subject: Option<Option<Answer200VerdictSelfIssuedSubject>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claims: Option<sts_model_management_components_2::HolderSWalletDisclosedCredential>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Verdict {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ok: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refused: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub error: Option<String>,
        #[serde(rename = "errorDescription", default, skip_serializing_if = "Option::is_none")]
        pub error_description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub checks: Option<Vec<Answer200VerdictChecksItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claims: Option<sts_model_management_components_2::HolderSWalletDisclosedCredential>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub disclosed: Option<Vec<Option<Answer200VerdictDisclosedItem>>>,
        #[serde(rename = "extraDisclosed", default, skip_serializing_if = "Option::is_none")]
        pub extra_disclosed: Option<Vec<Option<Answer200VerdictExtraDisclosedItem>>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub requested: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub vct: Option<Option<Answer200VerdictVct>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub sub: Option<Option<Answer200VerdictSub>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub format: Option<String>,
        #[serde(rename = "presentationDigest", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub presentation_digest: Option<Option<Answer200VerdictPresentationDigest>>,
        #[serde(rename = "selfIssued", default, skip_serializing_if = "Option::is_none")]
        pub self_issued: Option<Answer200VerdictSelfIssued>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub verifications: Option<sts_model_management_components_4::WithOkMessageErrors76>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub limit: Option<i64>,
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub found: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub nonce: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub requested: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dcql_query: Option<sts_model_management_components_3::WithCredentialsCredentialsetsState2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub received: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub verdict: Option<Answer200Verdict>,
    }
}

/// Start an OpenID4VP verification: build a request for a wallet
pub mod start_verification {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/verifications/start";
    pub const OPERATION_ID: &str = "startVerification";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyBy {
        #[serde(rename = "value")]
        Value,
        #[serde(rename = "reference")]
        Reference,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyClientIdPrefix {
        #[serde(rename = "pre-registered")]
        PreRegistered,
        #[serde(rename = "decentralized_identifier")]
        DecentralizedIdentifier,
        #[serde(rename = "verifier_attestation")]
        VerifierAttestation,
        #[serde(rename = "openid_federation")]
        OpenidFederation,
        #[serde(rename = "x509_san_dns")]
        X509SanDns,
        #[serde(rename = "x509_hash")]
        X509Hash,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyResponseType {
        #[serde(rename = "vp_token")]
        VpToken,
        #[serde(rename = "id_token")]
        IdToken,
        #[serde(rename = "vp_token id_token")]
        VpTokenIdToken,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyResponseMode {
        #[serde(rename = "direct_post")]
        DirectPost,
        #[serde(rename = "direct_post.jwt")]
        DirectPostJwt,
        #[serde(rename = "form_post")]
        FormPost,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyMode {
        #[serde(rename = "same-device")]
        SameDevice,
        #[serde(rename = "cross-device")]
        CrossDevice,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// A format id: dc+sd-jwt, jwt_vc_json, ldp_vc, mso_mdoc. Not a closed set
        /// here, as on `/verifier-request/format`: a form-encoded `+` arrives as a
        /// space and is put back, and the Verifier refuses anything else by name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub format: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub by: Option<BodyBy>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client_id_prefix: Option<BodyClientIdPrefix>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub response_type: Option<BodyResponseType>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub response_mode: Option<BodyResponseMode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<BodyMode>,
        /// A web wallet to send the holder to, if not `oid4vp.walletUrl` or a
        /// wallet app (the default).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub wallet: Option<String>,
        /// The caller's page the wallet is sent to once the Verifier has answered
        /// (#594); a registered redirect URI of the calling client wherever only
        /// registered addresses are accepted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub redirect_uri: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors78;
}

/// What this realm's OID4VP Verifier asks a wallet for
pub mod get_verifier_request {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/verifier-request";
    pub const OPERATION_ID: &str = "getVerifierRequest";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200FormatsItemIdentifier {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200FormatsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(rename = "identifiedBy", default, skip_serializing_if = "Option::is_none")]
        pub identified_by: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<Answer200FormatsItemIdentifier>,
        #[serde(rename = "selectiveDisclosure", default, skip_serializing_if = "Option::is_none")]
        pub selective_disclosure: Option<String>,
        #[serde(rename = "holderBinding", default, skip_serializing_if = "Option::is_none")]
        pub holder_binding: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub configurations: Option<Vec<String>>,
        #[serde(rename = "identifierText", default, skip_serializing_if = "Option::is_none")]
        pub identifier_text: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200CatalogueItemAttributesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ldap: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub schema: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200CatalogueItemIssued {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub known: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub carried: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub missing: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200CatalogueItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claim: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub nested: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attributes: Option<Vec<Answer200CatalogueItemAttributesItem>>,
        #[serde(rename = "ldpTerms", default, skip_serializing_if = "Option::is_none")]
        pub ldp_terms: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paths: Option<Vec<Vec<String>>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub requested: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issued: Option<Answer200CatalogueItemIssued>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ExtrasItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claim: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paths: Option<Vec<Vec<String>>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RecentVerifications {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub verifications: Option<sts_model_management_components_4::WithOkMessageErrors76>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub limit: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200StartChoices {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub format: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub by: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub response_type: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub response_mode: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client_id_prefix: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub requested: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub defaults: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub format: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub formats: Option<Vec<Answer200FormatsItem>>,
        #[serde(rename = "ldpOmitted", default, skip_serializing_if = "Option::is_none")]
        pub ldp_omitted: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub catalogue: Option<Vec<Answer200CatalogueItem>>,
        #[serde(rename = "dcqlQuery", default, skip_serializing_if = "Option::is_none")]
        pub dcql_query: Option<sts_model_management_components_3::WithCredentialsCredentialsetsState2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub extras: Option<Vec<Answer200ExtrasItem>>,
        #[serde(rename = "recentVerifications", default, skip_serializing_if = "Option::is_none")]
        pub recent_verifications: Option<Answer200RecentVerifications>,
        #[serde(rename = "startChoices", default, skip_serializing_if = "Option::is_none")]
        pub start_choices: Option<Answer200StartChoices>,
    }
}

/// Ask for one more claim
pub mod add_requested_claim {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/verifier-request/add";
    pub const OPERATION_ID: &str = "addRequestedClaim";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claim: Option<String>,
        /// An alias for `claim`; `vpConfigAction()` reads `body.claim ||
        /// body.name`, so both spellings have always worked and only one was
        /// published.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors77;
}

/// Back to what this process started with
pub mod reset_requested_claims {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/verifier-request/defaults";
    pub const OPERATION_ID: &str = "resetRequestedClaims";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors77;
}

/// Set the credential format a request asks in
pub mod set_request_format {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/verifier-request/format";
    pub const OPERATION_ID: &str = "setRequestFormat";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// A format id. `GET /admin-api/verifier-request` lists them under
        /// `formats`.
        pub format: String,
        /// An alias for `claim`; `vpConfigAction()` reads `body.claim ||
        /// body.name`, so both spellings have always worked and only one was
        /// published.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors77;
}

/// Stop asking for one claim
pub mod remove_requested_claim {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/verifier-request/remove";
    pub const OPERATION_ID: &str = "removeRequestedClaim";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claim: Option<String>,
        /// An alias for `claim`; `vpConfigAction()` reads `body.claim ||
        /// body.name`, so both spellings have always worked and only one was
        /// published.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors77;
}

/// Set the whole list of requested claims
pub mod select_requested_claims {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/verifier-request/select";
    pub const OPERATION_ID: &str = "selectRequestedClaims";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Top-level claim names. A credential carries one Disclosure per top-level
        /// claim, so `address` is one unit however many attributes feed it.
        pub claims: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors77;
}

/// The security-key ceremony's settings, and what a key may be here
pub mod get_webauthn_settings {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/webauthn";
    pub const OPERATION_ID: &str = "getWebauthnSettings";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200LinksItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub href: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub notes: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub links: Option<Vec<Answer200LinksItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsValue>,
        #[serde(rename = "leadHtml", default, skip_serializing_if = "Option::is_none")]
        pub lead_html: Option<String>,
        #[serde(rename = "alsoHtml", default, skip_serializing_if = "Option::is_none")]
        pub also_html: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<sts_model_management_components_4::WithOfferedRpNameRpId>,
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
    }
}

/// The passive requestor profile's page
pub mod get_ws_fed_settings {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/wsfed";
    pub const OPERATION_ID: &str = "getWsFedSettings";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithPageTitleWhat2;
}

/// Consume a WS-Federation relying party's metadata document
pub mod upload_ws_fed_metadata {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/wsfed/upload-metadata";
    pub const OPERATION_ID: &str = "uploadWsFedMetadata";

    /// An uploaded metadata file, decoded as text by the static console.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct BodyFile {
        /// The uploaded file name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The uploaded metadata document.
        pub text: String,
    }

    /// The document must not be blank: `document` or `file.text` must hold the
    /// metadata XML (`document` is used when both are given and non-blank).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The relying party's application identifier — its wtrealm, which the
        /// document's entityID must be (or one of its `wsfedRealm` values).
        pub rp: String,
        /// The metadata document, as XML.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub document: Option<String>,
        /// An uploaded metadata file, decoded as text by the static console.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub file: Option<BodyFile>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WsFedMetadataConsumed;
}

/// The security token service's own settings
pub mod get_ws_trust_settings {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/wstrust";
    pub const OPERATION_ID: &str = "getWsTrustSettings";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithPageTitleWhat2;
}

/// Reads `value` as the JSON body of `operation_id`; `None` when the
/// operation takes no JSON body.
pub fn read_body(operation_id: &str, value: &serde_json::Value)
    -> Option<Result<(), serde_json::Error>> {
    match operation_id {
        "endLiveSessions" => Some(serde_json::from_value::<end_live_sessions::Body>(value.clone()).map(|_| ())),
        "globalLogout" => Some(serde_json::from_value::<global_logout::Body>(value.clone()).map(|_| ())),
        "clearKerberosSignOut" => Some(serde_json::from_value::<clear_kerberos_sign_out::Body>(value.clone()).map(|_| ())),
        "restoreLoggedOutToken" => Some(serde_json::from_value::<restore_logged_out_token::Body>(value.clone()).map(|_| ())),
        "retryBackchannelDelivery" => Some(serde_json::from_value::<retry_backchannel_delivery::Body>(value.clone()).map(|_| ())),
        "createRealm" => Some(serde_json::from_value::<create_realm::Body>(value.clone()).map(|_| ())),
        "removeRealm" => Some(serde_json::from_value::<remove_realm::Body>(value.clone()).map(|_| ())),
        "setRealmSetting" => Some(serde_json::from_value::<set_realm_setting::Body>(value.clone()).map(|_| ())),
        "unsetRealmSetting" => Some(serde_json::from_value::<unset_realm_setting::Body>(value.clone()).map(|_| ())),
        "updateRealm" => Some(serde_json::from_value::<update_realm::Body>(value.clone()).map(|_| ())),
        "addTrustAnchors" => Some(serde_json::from_value::<add_trust_anchors::Body>(value.clone()).map(|_| ())),
        "removeTrustAnchor" => Some(serde_json::from_value::<remove_trust_anchor::Body>(value.clone()).map(|_| ())),
        "resetTokenLifetimes" => Some(serde_json::from_value::<reset_token_lifetimes::Body>(value.clone()).map(|_| ())),
        "setTokenLifetimes" => Some(serde_json::from_value::<set_token_lifetimes::Body>(value.clone()).map(|_| ())),
        "restoreToken" => Some(serde_json::from_value::<restore_token::Body>(value.clone()).map(|_| ())),
        "restoreIssuedArtifact" => Some(serde_json::from_value::<restore_issued_artifact::Body>(value.clone()).map(|_| ())),
        "restoreIssuedSet" => Some(serde_json::from_value::<restore_issued_set::Body>(value.clone()).map(|_| ())),
        "revokeToken" => Some(serde_json::from_value::<revoke_token::Body>(value.clone()).map(|_| ())),
        "revokeAllTokens" => Some(serde_json::from_value::<revoke_all_tokens::Body>(value.clone()).map(|_| ())),
        "revokeIssuedArtifact" => Some(serde_json::from_value::<revoke_issued_artifact::Body>(value.clone()).map(|_| ())),
        "revokeTokensByKind" => Some(serde_json::from_value::<revoke_tokens_by_kind::Body>(value.clone()).map(|_| ())),
        "revokeIssuedSet" => Some(serde_json::from_value::<revoke_issued_set::Body>(value.clone()).map(|_| ())),
        "revokeTokensBySubject" => Some(serde_json::from_value::<revoke_tokens_by_subject::Body>(value.clone()).map(|_| ())),
        "revokeTokensByUser" => Some(serde_json::from_value::<revoke_tokens_by_user::Body>(value.clone()).map(|_| ())),
        "postAdminTransactions" => Some(serde_json::from_value::<post_admin_transactions::Body>(value.clone()).map(|_| ())),
        "postAdminTransactionsRevoke" => Some(serde_json::from_value::<post_admin_transactions_revoke::Body>(value.clone()).map(|_| ())),
        "postAdminTransactionsStatus" => Some(serde_json::from_value::<post_admin_transactions_status::Body>(value.clone()).map(|_| ())),
        "deleteUmaResource" => Some(serde_json::from_value::<delete_uma_resource::Body>(value.clone()).map(|_| ())),
        "disableUmaResourceServer" => Some(serde_json::from_value::<disable_uma_resource_server::Body>(value.clone()).map(|_| ())),
        "enableUmaResourceServer" => Some(serde_json::from_value::<enable_uma_resource_server::Body>(value.clone()).map(|_| ())),
        "approveUmaRequest" => Some(serde_json::from_value::<approve_uma_request::Body>(value.clone()).map(|_| ())),
        "refuseUmaRequest" => Some(serde_json::from_value::<refuse_uma_request::Body>(value.clone()).map(|_| ())),
        "shareUmaResource" => Some(serde_json::from_value::<share_uma_resource::Body>(value.clone()).map(|_| ())),
        "unshareUmaResource" => Some(serde_json::from_value::<unshare_uma_resource::Body>(value.clone()).map(|_| ())),
        "revokeUmaRpt" => Some(serde_json::from_value::<revoke_uma_rpt::Body>(value.clone()).map(|_| ())),
        "setUmaOwnsResources" => Some(serde_json::from_value::<set_uma_owns_resources::Body>(value.clone()).map(|_| ())),
        "addUserInfoClaim" => Some(serde_json::from_value::<add_user_info_claim::Body>(value.clone()).map(|_| ())),
        "addUserInfoAttributeClaim" => Some(serde_json::from_value::<add_user_info_attribute_claim::Body>(value.clone()).map(|_| ())),
        "setUserInfoClaimAttributes" => Some(serde_json::from_value::<set_user_info_claim_attributes::Body>(value.clone()).map(|_| ())),
        "selectAllUserInfoClaimAttributes" => Some(serde_json::from_value::<select_all_user_info_claim_attributes::Body>(value.clone()).map(|_| ())),
        "clearUserInfoClaimAttributes" => Some(serde_json::from_value::<clear_user_info_claim_attributes::Body>(value.clone()).map(|_| ())),
        "clearUserInfoClaims" => Some(serde_json::from_value::<clear_user_info_claims::Body>(value.clone()).map(|_| ())),
        "removeUserInfoClaim" => Some(serde_json::from_value::<remove_user_info_claim::Body>(value.clone()).map(|_| ())),
        "replaceUserInfoClaims" => Some(serde_json::from_value::<replace_user_info_claims::Body>(value.clone()).map(|_| ())),
        "addUserAttributeValue" => Some(serde_json::from_value::<add_user_attribute_value::Body>(value.clone()).map(|_| ())),
        "addUserCertificate" => Some(serde_json::from_value::<add_user_certificate::Body>(value.clone()).map(|_| ())),
        "addServiceAccountOwner" => Some(serde_json::from_value::<add_service_account_owner::Body>(value.clone()).map(|_| ())),
        "answerUserCibaRequest" => Some(serde_json::from_value::<answer_user_ciba_request::Body>(value.clone()).map(|_| ())),
        "beginUserPasskeyEnrolment" => Some(serde_json::from_value::<begin_user_passkey_enrolment::Body>(value.clone()).map(|_| ())),
        "beginUserPasskeyUpgrade" => Some(serde_json::from_value::<begin_user_passkey_upgrade::Body>(value.clone()).map(|_| ())),
        "cancelUserPasskeyUpgrade" => Some(serde_json::from_value::<cancel_user_passkey_upgrade::Body>(value.clone()).map(|_| ())),
        "clearUserBackupCodes" => Some(serde_json::from_value::<clear_user_backup_codes::Body>(value.clone()).map(|_| ())),
        "clearUserEmailFactor" => Some(serde_json::from_value::<clear_user_email_factor::Body>(value.clone()).map(|_| ())),
        "clearUserHotpToken" => Some(serde_json::from_value::<clear_user_hotp_token::Body>(value.clone()).map(|_| ())),
        "clearUserSecurityKey" => Some(serde_json::from_value::<clear_user_security_key::Body>(value.clone()).map(|_| ())),
        "clearUserAuthenticatorApp" => Some(serde_json::from_value::<clear_user_authenticator_app::Body>(value.clone()).map(|_| ())),
        "clearUserYubiOtp" => Some(serde_json::from_value::<clear_user_yubi_otp::Body>(value.clone()).map(|_| ())),
        "createUser" => Some(serde_json::from_value::<create_user::Body>(value.clone()).map(|_| ())),
        "createUserAppPassword" => Some(serde_json::from_value::<create_user_app_password::Body>(value.clone()).map(|_| ())),
        "deactivateUserPublishedDid" => Some(serde_json::from_value::<deactivate_user_published_did::Body>(value.clone()).map(|_| ())),
        "deleteUser" => Some(serde_json::from_value::<delete_user::Body>(value.clone()).map(|_| ())),
        "disableUserAccount" => Some(serde_json::from_value::<disable_user_account::Body>(value.clone()).map(|_| ())),
        "disableUserSecondFactors" => Some(serde_json::from_value::<disable_user_second_factors::Body>(value.clone()).map(|_| ())),
        "disableUserPasskeys" => Some(serde_json::from_value::<disable_user_passkeys::Body>(value.clone()).map(|_| ())),
        "enableUserAccount" => Some(serde_json::from_value::<enable_user_account::Body>(value.clone()).map(|_| ())),
        "enrolUserSelfIssuedSubject" => Some(serde_json::from_value::<enrol_user_self_issued_subject::Body>(value.clone()).map(|_| ())),
        "exportUserLdif" => Some(serde_json::from_value::<export_user_ldif::Body>(value.clone()).map(|_| ())),
        "linkUserFederation" => Some(serde_json::from_value::<link_user_federation::Body>(value.clone()).map(|_| ())),
        "unlinkUserFederation" => Some(serde_json::from_value::<unlink_user_federation::Body>(value.clone()).map(|_| ())),
        "finishUserPasskeyEnrolment" => Some(serde_json::from_value::<finish_user_passkey_enrolment::Body>(value.clone()).map(|_| ())),
        "finishUserPasskeyUpgrade" => Some(serde_json::from_value::<finish_user_passkey_upgrade::Body>(value.clone()).map(|_| ())),
        "importUserLdif" => Some(serde_json::from_value::<import_user_ldif::Body>(value.clone()).map(|_| ())),
        "importUserU2fKey" => Some(serde_json::from_value::<import_user_u2f_key::Body>(value.clone()).map(|_| ())),
        "issueActivationLink" => Some(serde_json::from_value::<issue_activation_link::Body>(value.clone()).map(|_| ())),
        "issuePasswordResetLink" => Some(serde_json::from_value::<issue_password_reset_link::Body>(value.clone()).map(|_| ())),
        "issueUserSigningCertificate" => Some(serde_json::from_value::<issue_user_signing_certificate::Body>(value.clone()).map(|_| ())),
        "issueUserTlsClientCertificate" => Some(serde_json::from_value::<issue_user_tls_client_certificate::Body>(value.clone()).map(|_| ())),
        "proveUserPasskeyUpgrade" => Some(serde_json::from_value::<prove_user_passkey_upgrade::Body>(value.clone()).map(|_| ())),
        "recordUserVerification" => Some(serde_json::from_value::<record_user_verification::Body>(value.clone()).map(|_| ())),
        "removeUserAttributeValue" => Some(serde_json::from_value::<remove_user_attribute_value::Body>(value.clone()).map(|_| ())),
        "removeUserCertificate" => Some(serde_json::from_value::<remove_user_certificate::Body>(value.clone()).map(|_| ())),
        "removeUserDevice" => Some(serde_json::from_value::<remove_user_device::Body>(value.clone()).map(|_| ())),
        "removeUserSelfIssuedSubject" => Some(serde_json::from_value::<remove_user_self_issued_subject::Body>(value.clone()).map(|_| ())),
        "removeServiceAccountOwner" => Some(serde_json::from_value::<remove_service_account_owner::Body>(value.clone()).map(|_| ())),
        "removeUserVerification" => Some(serde_json::from_value::<remove_user_verification::Body>(value.clone()).map(|_| ())),
        "renameUserPasskey" => Some(serde_json::from_value::<rename_user_passkey::Body>(value.clone()).map(|_| ())),
        "requireUserSecondFactor" => Some(serde_json::from_value::<require_user_second_factor::Body>(value.clone()).map(|_| ())),
        "resetUserPassword" => Some(serde_json::from_value::<reset_user_password::Body>(value.clone()).map(|_| ())),
        "revokeUserAppPassword" => Some(serde_json::from_value::<revoke_user_app_password::Body>(value.clone()).map(|_| ())),
        "revokeUserSigningCertificate" => Some(serde_json::from_value::<revoke_user_signing_certificate::Body>(value.clone()).map(|_| ())),
        "revokeUserTlsClientCertificate" => Some(serde_json::from_value::<revoke_user_tls_client_certificate::Body>(value.clone()).map(|_| ())),
        "rotateServiceAccountPassword" => Some(serde_json::from_value::<rotate_service_account_password::Body>(value.clone()).map(|_| ())),
        "setUserAttribute" => Some(serde_json::from_value::<set_user_attribute::Body>(value.clone()).map(|_| ())),
        "setUserAudSub" => Some(serde_json::from_value::<set_user_aud_sub::Body>(value.clone()).map(|_| ())),
        "setUserDelegationSemantics" => Some(serde_json::from_value::<set_user_delegation_semantics::Body>(value.clone()).map(|_| ())),
        "setUserLocalizedClaims" => Some(serde_json::from_value::<set_user_localized_claims::Body>(value.clone()).map(|_| ())),
        "setUserMail" => Some(serde_json::from_value::<set_user_mail::Body>(value.clone()).map(|_| ())),
        "setUserMayAct" => Some(serde_json::from_value::<set_user_may_act::Body>(value.clone()).map(|_| ())),
        "setUserNotDelegated" => Some(serde_json::from_value::<set_user_not_delegated::Body>(value.clone()).map(|_| ())),
        "setUserPassword" => Some(serde_json::from_value::<set_user_password::Body>(value.clone()).map(|_| ())),
        "setUserPreferredSelfIssuedSubject" => Some(serde_json::from_value::<set_user_preferred_self_issued_subject::Body>(value.clone()).map(|_| ())),
        "setUserPseudonyms" => Some(serde_json::from_value::<set_user_pseudonyms::Body>(value.clone()).map(|_| ())),
        "setUserServiceAccount" => Some(serde_json::from_value::<set_user_service_account::Body>(value.clone()).map(|_| ())),
        "setServiceAccountDestination" => Some(serde_json::from_value::<set_service_account_destination::Body>(value.clone()).map(|_| ())),
        "stopRequiringUserSecondFactor" => Some(serde_json::from_value::<stop_requiring_user_second_factor::Body>(value.clone()).map(|_| ())),
        "updateUserFields" => Some(serde_json::from_value::<update_user_fields::Body>(value.clone()).map(|_| ())),
        "startVerification" => Some(serde_json::from_value::<start_verification::Body>(value.clone()).map(|_| ())),
        "addRequestedClaim" => Some(serde_json::from_value::<add_requested_claim::Body>(value.clone()).map(|_| ())),
        "resetRequestedClaims" => Some(serde_json::from_value::<reset_requested_claims::Body>(value.clone()).map(|_| ())),
        "setRequestFormat" => Some(serde_json::from_value::<set_request_format::Body>(value.clone()).map(|_| ())),
        "removeRequestedClaim" => Some(serde_json::from_value::<remove_requested_claim::Body>(value.clone()).map(|_| ())),
        "selectRequestedClaims" => Some(serde_json::from_value::<select_requested_claims::Body>(value.clone()).map(|_| ())),
        "uploadWsFedMetadata" => Some(serde_json::from_value::<upload_ws_fed_metadata::Body>(value.clone()).map(|_| ())),
        _ => None,
    }
}

/// Reads `value` as the JSON answer of `operation_id` for `status`;
/// `None` when the model gives that status no JSON answer.
pub fn read_answer(operation_id: &str, status: u16, value: &serde_json::Value)
    -> Option<Result<(), serde_json::Error>> {
    match (operation_id, status) {
        ("getLiveSessions", 200) => Some(serde_json::from_value::<get_live_sessions::Answer200>(value.clone()).map(|_| ())),
        ("endLiveSessions", 200) => Some(serde_json::from_value::<end_live_sessions::Answer200>(value.clone()).map(|_| ())),
        ("globalLogout", 200) => Some(serde_json::from_value::<global_logout::Answer200>(value.clone()).map(|_| ())),
        ("clearKerberosSignOut", 200) => Some(serde_json::from_value::<clear_kerberos_sign_out::Answer200>(value.clone()).map(|_| ())),
        ("restoreLoggedOutToken", 200) => Some(serde_json::from_value::<restore_logged_out_token::Answer200>(value.clone()).map(|_| ())),
        ("retryBackchannelDelivery", 200) => Some(serde_json::from_value::<retry_backchannel_delivery::Answer200>(value.clone()).map(|_| ())),
        ("getRealms", 200) => Some(serde_json::from_value::<get_realms::Answer200>(value.clone()).map(|_| ())),
        ("createRealm", 200) => Some(serde_json::from_value::<create_realm::Answer200>(value.clone()).map(|_| ())),
        ("removeRealm", 200) => Some(serde_json::from_value::<remove_realm::Answer200>(value.clone()).map(|_| ())),
        ("removeRealm", 202) => Some(serde_json::from_value::<remove_realm::Answer202>(value.clone()).map(|_| ())),
        ("setRealmSetting", 200) => Some(serde_json::from_value::<set_realm_setting::Answer200>(value.clone()).map(|_| ())),
        ("setRealmSetting", 202) => Some(serde_json::from_value::<set_realm_setting::Answer202>(value.clone()).map(|_| ())),
        ("unsetRealmSetting", 200) => Some(serde_json::from_value::<unset_realm_setting::Answer200>(value.clone()).map(|_| ())),
        ("unsetRealmSetting", 202) => Some(serde_json::from_value::<unset_realm_setting::Answer202>(value.clone()).map(|_| ())),
        ("updateRealm", 200) => Some(serde_json::from_value::<update_realm::Answer200>(value.clone()).map(|_| ())),
        ("getServiceAccounts", 200) => Some(serde_json::from_value::<get_service_accounts::Answer200>(value.clone()).map(|_| ())),
        ("getTlsSettings", 200) => Some(serde_json::from_value::<get_tls_settings::Answer200>(value.clone()).map(|_| ())),
        ("getTlsConnection", 200) => Some(serde_json::from_value::<get_tls_connection::Answer200>(value.clone()).map(|_| ())),
        ("getTlsKeyExchange", 200) => Some(serde_json::from_value::<get_tls_key_exchange::Answer200>(value.clone()).map(|_| ())),
        ("getTruststore", 200) => Some(serde_json::from_value::<get_truststore::Answer200>(value.clone()).map(|_| ())),
        ("addTrustAnchors", 200) => Some(serde_json::from_value::<add_trust_anchors::Answer200>(value.clone()).map(|_| ())),
        ("addTrustAnchors", 202) => Some(serde_json::from_value::<add_trust_anchors::Answer202>(value.clone()).map(|_| ())),
        ("removeTrustAnchor", 200) => Some(serde_json::from_value::<remove_trust_anchor::Answer200>(value.clone()).map(|_| ())),
        ("removeTrustAnchor", 202) => Some(serde_json::from_value::<remove_trust_anchor::Answer202>(value.clone()).map(|_| ())),
        ("getTokenLifetimes", 200) => Some(serde_json::from_value::<get_token_lifetimes::Answer200>(value.clone()).map(|_| ())),
        ("resetTokenLifetimes", 200) => Some(serde_json::from_value::<reset_token_lifetimes::Answer200>(value.clone()).map(|_| ())),
        ("setTokenLifetimes", 200) => Some(serde_json::from_value::<set_token_lifetimes::Answer200>(value.clone()).map(|_| ())),
        ("getIssued", 200) => Some(serde_json::from_value::<get_issued::Answer200>(value.clone()).map(|_| ())),
        ("getCredentialLineage", 200) => Some(serde_json::from_value::<get_credential_lineage::Answer200>(value.clone()).map(|_| ())),
        ("restoreToken", 200) => Some(serde_json::from_value::<restore_token::Answer200>(value.clone()).map(|_| ())),
        ("restoreIssuedArtifact", 200) => Some(serde_json::from_value::<restore_issued_artifact::Answer200>(value.clone()).map(|_| ())),
        ("restoreIssuedSet", 200) => Some(serde_json::from_value::<restore_issued_set::Answer200>(value.clone()).map(|_| ())),
        ("revokeToken", 200) => Some(serde_json::from_value::<revoke_token::Answer200>(value.clone()).map(|_| ())),
        ("revokeAllTokens", 200) => Some(serde_json::from_value::<revoke_all_tokens::Answer200>(value.clone()).map(|_| ())),
        ("revokeIssuedArtifact", 200) => Some(serde_json::from_value::<revoke_issued_artifact::Answer200>(value.clone()).map(|_| ())),
        ("revokeTokensByKind", 200) => Some(serde_json::from_value::<revoke_tokens_by_kind::Answer200>(value.clone()).map(|_| ())),
        ("revokeIssuedSet", 200) => Some(serde_json::from_value::<revoke_issued_set::Answer200>(value.clone()).map(|_| ())),
        ("revokeTokensBySubject", 200) => Some(serde_json::from_value::<revoke_tokens_by_subject::Answer200>(value.clone()).map(|_| ())),
        ("revokeTokensByUser", 200) => Some(serde_json::from_value::<revoke_tokens_by_user::Answer200>(value.clone()).map(|_| ())),
        ("getIssuedSet", 200) => Some(serde_json::from_value::<get_issued_set::Answer200>(value.clone()).map(|_| ())),
        ("getTotpSettings", 200) => Some(serde_json::from_value::<get_totp_settings::Answer200>(value.clone()).map(|_| ())),
        ("postAdminTransactions", 200) => Some(serde_json::from_value::<post_admin_transactions::Answer200>(value.clone()).map(|_| ())),
        ("postAdminTransactionsProbe", 200) => Some(serde_json::from_value::<post_admin_transactions_probe::Answer200>(value.clone()).map(|_| ())),
        ("postAdminTransactionsProbeNavigation", 200) => Some(serde_json::from_value::<post_admin_transactions_probe_navigation::Answer200>(value.clone()).map(|_| ())),
        ("postAdminTransactionsRevoke", 200) => Some(serde_json::from_value::<post_admin_transactions_revoke::Answer200>(value.clone()).map(|_| ())),
        ("postAdminTransactionsStatus", 200) => Some(serde_json::from_value::<post_admin_transactions_status::Answer200>(value.clone()).map(|_| ())),
        ("getUma", 200) => Some(serde_json::from_value::<get_uma::Answer200>(value.clone()).map(|_| ())),
        ("deleteUmaResource", 200) => Some(serde_json::from_value::<delete_uma_resource::Answer200>(value.clone()).map(|_| ())),
        ("disableUmaResourceServer", 200) => Some(serde_json::from_value::<disable_uma_resource_server::Answer200>(value.clone()).map(|_| ())),
        ("enableUmaResourceServer", 200) => Some(serde_json::from_value::<enable_uma_resource_server::Answer200>(value.clone()).map(|_| ())),
        ("getUmaMonitor", 200) => Some(serde_json::from_value::<get_uma_monitor::Answer200>(value.clone()).map(|_| ())),
        ("approveUmaRequest", 200) => Some(serde_json::from_value::<approve_uma_request::Answer200>(value.clone()).map(|_| ())),
        ("refuseUmaRequest", 200) => Some(serde_json::from_value::<refuse_uma_request::Answer200>(value.clone()).map(|_| ())),
        ("shareUmaResource", 200) => Some(serde_json::from_value::<share_uma_resource::Answer200>(value.clone()).map(|_| ())),
        ("unshareUmaResource", 200) => Some(serde_json::from_value::<unshare_uma_resource::Answer200>(value.clone()).map(|_| ())),
        ("revokeUmaRpt", 200) => Some(serde_json::from_value::<revoke_uma_rpt::Answer200>(value.clone()).map(|_| ())),
        ("setUmaOwnsResources", 200) => Some(serde_json::from_value::<set_uma_owns_resources::Answer200>(value.clone()).map(|_| ())),
        ("getUsedAssertions", 200) => Some(serde_json::from_value::<get_used_assertions::Answer200>(value.clone()).map(|_| ())),
        ("getUserInfoClaims", 200) => Some(serde_json::from_value::<get_user_info_claims::Answer200>(value.clone()).map(|_| ())),
        ("addUserInfoClaim", 200) => Some(serde_json::from_value::<add_user_info_claim::Answer200>(value.clone()).map(|_| ())),
        ("addUserInfoAttributeClaim", 200) => Some(serde_json::from_value::<add_user_info_attribute_claim::Answer200>(value.clone()).map(|_| ())),
        ("setUserInfoClaimAttributes", 200) => Some(serde_json::from_value::<set_user_info_claim_attributes::Answer200>(value.clone()).map(|_| ())),
        ("selectAllUserInfoClaimAttributes", 200) => Some(serde_json::from_value::<select_all_user_info_claim_attributes::Answer200>(value.clone()).map(|_| ())),
        ("clearUserInfoClaimAttributes", 200) => Some(serde_json::from_value::<clear_user_info_claim_attributes::Answer200>(value.clone()).map(|_| ())),
        ("clearUserInfoClaims", 200) => Some(serde_json::from_value::<clear_user_info_claims::Answer200>(value.clone()).map(|_| ())),
        ("removeUserInfoClaim", 200) => Some(serde_json::from_value::<remove_user_info_claim::Answer200>(value.clone()).map(|_| ())),
        ("replaceUserInfoClaims", 200) => Some(serde_json::from_value::<replace_user_info_claims::Answer200>(value.clone()).map(|_| ())),
        ("getUsers", 200) => Some(serde_json::from_value::<get_users::Answer200>(value.clone()).map(|_| ())),
        ("addUserAttributeValue", 200) => Some(serde_json::from_value::<add_user_attribute_value::Answer200>(value.clone()).map(|_| ())),
        ("addUserCertificate", 200) => Some(serde_json::from_value::<add_user_certificate::Answer200>(value.clone()).map(|_| ())),
        ("addServiceAccountOwner", 200) => Some(serde_json::from_value::<add_service_account_owner::Answer200>(value.clone()).map(|_| ())),
        ("answerUserCibaRequest", 200) => Some(serde_json::from_value::<answer_user_ciba_request::Answer200>(value.clone()).map(|_| ())),
        ("getUserAppPasswords", 200) => Some(serde_json::from_value::<get_user_app_passwords::Answer200>(value.clone()).map(|_| ())),
        ("beginUserPasskeyEnrolment", 200) => Some(serde_json::from_value::<begin_user_passkey_enrolment::Answer200>(value.clone()).map(|_| ())),
        ("beginUserPasskeyUpgrade", 200) => Some(serde_json::from_value::<begin_user_passkey_upgrade::Answer200>(value.clone()).map(|_| ())),
        ("cancelUserPasskeyUpgrade", 200) => Some(serde_json::from_value::<cancel_user_passkey_upgrade::Answer200>(value.clone()).map(|_| ())),
        ("getUserCertificates", 200) => Some(serde_json::from_value::<get_user_certificates::Answer200>(value.clone()).map(|_| ())),
        ("clearUserBackupCodes", 200) => Some(serde_json::from_value::<clear_user_backup_codes::Answer200>(value.clone()).map(|_| ())),
        ("clearUserEmailFactor", 200) => Some(serde_json::from_value::<clear_user_email_factor::Answer200>(value.clone()).map(|_| ())),
        ("clearUserHotpToken", 200) => Some(serde_json::from_value::<clear_user_hotp_token::Answer200>(value.clone()).map(|_| ())),
        ("clearUserSecurityKey", 200) => Some(serde_json::from_value::<clear_user_security_key::Answer200>(value.clone()).map(|_| ())),
        ("clearUserAuthenticatorApp", 200) => Some(serde_json::from_value::<clear_user_authenticator_app::Answer200>(value.clone()).map(|_| ())),
        ("clearUserYubiOtp", 200) => Some(serde_json::from_value::<clear_user_yubi_otp::Answer200>(value.clone()).map(|_| ())),
        ("createUser", 200) => Some(serde_json::from_value::<create_user::Answer200>(value.clone()).map(|_| ())),
        ("createUserAppPassword", 200) => Some(serde_json::from_value::<create_user_app_password::Answer200>(value.clone()).map(|_| ())),
        ("deactivateUserPublishedDid", 200) => Some(serde_json::from_value::<deactivate_user_published_did::Answer200>(value.clone()).map(|_| ())),
        ("deleteUser", 200) => Some(serde_json::from_value::<delete_user::Answer200>(value.clone()).map(|_| ())),
        ("getUserDevices", 200) => Some(serde_json::from_value::<get_user_devices::Answer200>(value.clone()).map(|_| ())),
        ("disableUserAccount", 200) => Some(serde_json::from_value::<disable_user_account::Answer200>(value.clone()).map(|_| ())),
        ("disableUserSecondFactors", 200) => Some(serde_json::from_value::<disable_user_second_factors::Answer200>(value.clone()).map(|_| ())),
        ("disableUserPasskeys", 200) => Some(serde_json::from_value::<disable_user_passkeys::Answer200>(value.clone()).map(|_| ())),
        ("enableUserAccount", 200) => Some(serde_json::from_value::<enable_user_account::Answer200>(value.clone()).map(|_| ())),
        ("enrolUserSelfIssuedSubject", 200) => Some(serde_json::from_value::<enrol_user_self_issued_subject::Answer200>(value.clone()).map(|_| ())),
        ("exportUserLdif", 200) => Some(serde_json::from_value::<export_user_ldif::Answer200>(value.clone()).map(|_| ())),
        ("linkUserFederation", 200) => Some(serde_json::from_value::<link_user_federation::Answer200>(value.clone()).map(|_| ())),
        ("unlinkUserFederation", 200) => Some(serde_json::from_value::<unlink_user_federation::Answer200>(value.clone()).map(|_| ())),
        ("finishUserPasskeyEnrolment", 200) => Some(serde_json::from_value::<finish_user_passkey_enrolment::Answer200>(value.clone()).map(|_| ())),
        ("finishUserPasskeyUpgrade", 200) => Some(serde_json::from_value::<finish_user_passkey_upgrade::Answer200>(value.clone()).map(|_| ())),
        ("importUserLdif", 200) => Some(serde_json::from_value::<import_user_ldif::Answer200>(value.clone()).map(|_| ())),
        ("importUserU2fKey", 200) => Some(serde_json::from_value::<import_user_u2f_key::Answer200>(value.clone()).map(|_| ())),
        ("issueActivationLink", 200) => Some(serde_json::from_value::<issue_activation_link::Answer200>(value.clone()).map(|_| ())),
        ("issuePasswordResetLink", 200) => Some(serde_json::from_value::<issue_password_reset_link::Answer200>(value.clone()).map(|_| ())),
        ("issueUserSigningCertificate", 200) => Some(serde_json::from_value::<issue_user_signing_certificate::Answer200>(value.clone()).map(|_| ())),
        ("issueUserTlsClientCertificate", 200) => Some(serde_json::from_value::<issue_user_tls_client_certificate::Answer200>(value.clone()).map(|_| ())),
        ("getNewUserForm", 200) => Some(serde_json::from_value::<get_new_user_form::Answer200>(value.clone()).map(|_| ())),
        ("proveUserPasskeyUpgrade", 200) => Some(serde_json::from_value::<prove_user_passkey_upgrade::Answer200>(value.clone()).map(|_| ())),
        ("getUserPublishedDids", 200) => Some(serde_json::from_value::<get_user_published_dids::Answer200>(value.clone()).map(|_| ())),
        ("recordUserVerification", 200) => Some(serde_json::from_value::<record_user_verification::Answer200>(value.clone()).map(|_| ())),
        ("removeUserAttributeValue", 200) => Some(serde_json::from_value::<remove_user_attribute_value::Answer200>(value.clone()).map(|_| ())),
        ("removeUserCertificate", 200) => Some(serde_json::from_value::<remove_user_certificate::Answer200>(value.clone()).map(|_| ())),
        ("removeUserDevice", 200) => Some(serde_json::from_value::<remove_user_device::Answer200>(value.clone()).map(|_| ())),
        ("removeUserSelfIssuedSubject", 200) => Some(serde_json::from_value::<remove_user_self_issued_subject::Answer200>(value.clone()).map(|_| ())),
        ("removeServiceAccountOwner", 200) => Some(serde_json::from_value::<remove_service_account_owner::Answer200>(value.clone()).map(|_| ())),
        ("removeUserVerification", 200) => Some(serde_json::from_value::<remove_user_verification::Answer200>(value.clone()).map(|_| ())),
        ("renameUserPasskey", 200) => Some(serde_json::from_value::<rename_user_passkey::Answer200>(value.clone()).map(|_| ())),
        ("requireUserSecondFactor", 200) => Some(serde_json::from_value::<require_user_second_factor::Answer200>(value.clone()).map(|_| ())),
        ("resetUserPassword", 200) => Some(serde_json::from_value::<reset_user_password::Answer200>(value.clone()).map(|_| ())),
        ("revokeUserAppPassword", 200) => Some(serde_json::from_value::<revoke_user_app_password::Answer200>(value.clone()).map(|_| ())),
        ("revokeUserSigningCertificate", 200) => Some(serde_json::from_value::<revoke_user_signing_certificate::Answer200>(value.clone()).map(|_| ())),
        ("revokeUserTlsClientCertificate", 200) => Some(serde_json::from_value::<revoke_user_tls_client_certificate::Answer200>(value.clone()).map(|_| ())),
        ("rotateServiceAccountPassword", 200) => Some(serde_json::from_value::<rotate_service_account_password::Answer200>(value.clone()).map(|_| ())),
        ("getUserSelfIssuedSubjects", 200) => Some(serde_json::from_value::<get_user_self_issued_subjects::Answer200>(value.clone()).map(|_| ())),
        ("setUserAttribute", 200) => Some(serde_json::from_value::<set_user_attribute::Answer200>(value.clone()).map(|_| ())),
        ("setUserAudSub", 200) => Some(serde_json::from_value::<set_user_aud_sub::Answer200>(value.clone()).map(|_| ())),
        ("setUserDelegationSemantics", 200) => Some(serde_json::from_value::<set_user_delegation_semantics::Answer200>(value.clone()).map(|_| ())),
        ("setUserLocalizedClaims", 200) => Some(serde_json::from_value::<set_user_localized_claims::Answer200>(value.clone()).map(|_| ())),
        ("setUserMail", 200) => Some(serde_json::from_value::<set_user_mail::Answer200>(value.clone()).map(|_| ())),
        ("setUserMayAct", 200) => Some(serde_json::from_value::<set_user_may_act::Answer200>(value.clone()).map(|_| ())),
        ("setUserNotDelegated", 200) => Some(serde_json::from_value::<set_user_not_delegated::Answer200>(value.clone()).map(|_| ())),
        ("setUserPassword", 200) => Some(serde_json::from_value::<set_user_password::Answer200>(value.clone()).map(|_| ())),
        ("setUserPreferredSelfIssuedSubject", 200) => Some(serde_json::from_value::<set_user_preferred_self_issued_subject::Answer200>(value.clone()).map(|_| ())),
        ("setUserPseudonyms", 200) => Some(serde_json::from_value::<set_user_pseudonyms::Answer200>(value.clone()).map(|_| ())),
        ("setUserServiceAccount", 200) => Some(serde_json::from_value::<set_user_service_account::Answer200>(value.clone()).map(|_| ())),
        ("setServiceAccountDestination", 200) => Some(serde_json::from_value::<set_service_account_destination::Answer200>(value.clone()).map(|_| ())),
        ("stopRequiringUserSecondFactor", 200) => Some(serde_json::from_value::<stop_requiring_user_second_factor::Answer200>(value.clone()).map(|_| ())),
        ("updateUserFields", 200) => Some(serde_json::from_value::<update_user_fields::Answer200>(value.clone()).map(|_| ())),
        ("getUserVerifications", 200) => Some(serde_json::from_value::<get_user_verifications::Answer200>(value.clone()).map(|_| ())),
        ("getVerifications", 200) => Some(serde_json::from_value::<get_verifications::Answer200>(value.clone()).map(|_| ())),
        ("startVerification", 200) => Some(serde_json::from_value::<start_verification::Answer200>(value.clone()).map(|_| ())),
        ("getVerifierRequest", 200) => Some(serde_json::from_value::<get_verifier_request::Answer200>(value.clone()).map(|_| ())),
        ("addRequestedClaim", 200) => Some(serde_json::from_value::<add_requested_claim::Answer200>(value.clone()).map(|_| ())),
        ("resetRequestedClaims", 200) => Some(serde_json::from_value::<reset_requested_claims::Answer200>(value.clone()).map(|_| ())),
        ("setRequestFormat", 200) => Some(serde_json::from_value::<set_request_format::Answer200>(value.clone()).map(|_| ())),
        ("removeRequestedClaim", 200) => Some(serde_json::from_value::<remove_requested_claim::Answer200>(value.clone()).map(|_| ())),
        ("selectRequestedClaims", 200) => Some(serde_json::from_value::<select_requested_claims::Answer200>(value.clone()).map(|_| ())),
        ("getWebauthnSettings", 200) => Some(serde_json::from_value::<get_webauthn_settings::Answer200>(value.clone()).map(|_| ())),
        ("getWsFedSettings", 200) => Some(serde_json::from_value::<get_ws_fed_settings::Answer200>(value.clone()).map(|_| ())),
        ("uploadWsFedMetadata", 200) => Some(serde_json::from_value::<upload_ws_fed_metadata::Answer200>(value.clone()).map(|_| ())),
        ("getWsTrustSettings", 200) => Some(serde_json::from_value::<get_ws_trust_settings::Answer200>(value.clone()).map(|_| ())),
        _ => None,
    }
}
