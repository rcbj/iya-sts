// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// GENERATED from models/api/ (#1390, #444) by models/lib/rust_lib.mjs.
// Do not edit: change the model and run
// tests/tools/regenerate-model-docs.sh. tests/model_domain.js fails when
// this differs.

pub mod components {
}

/// The resource owner's answer
pub mod answer_approval {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/gnap-api/approve/{id}";
    pub const OPERATION_ID: &str = "answerApproval";

    pub type Answer200 = serde_json::Map<String, serde_json::Value>;
}

/// Spends a user code
pub mod enter_user_code {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/gnap-api/code";
    pub const OPERATION_ID: &str = "enterUserCode";

    pub type Answer200 = serde_json::Map<String, serde_json::Value>;
}

/// Creates a transaction identifier
pub mod post_gnap_transactions {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/gnap-api/transactions";
    pub const OPERATION_ID: &str = "postGnapTransactions";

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
pub mod post_gnap_transactions_probe {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/gnap-api/transactions/probe";
    pub const OPERATION_ID: &str = "postGnapTransactionsProbe";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
    }
}

/// Redeems a transaction identifier bound to the sign-on session
pub mod post_gnap_transactions_probe_navigation {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/gnap-api/transactions/probe-navigation";
    pub const OPERATION_ID: &str = "postGnapTransactionsProbeNavigation";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
    }
}

/// Revokes a transaction identifier before it is used
pub mod post_gnap_transactions_revoke {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/gnap-api/transactions/revoke";
    pub const OPERATION_ID: &str = "postGnapTransactionsRevoke";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The status handle returned when the identifier was created.
        #[serde(rename = "statusHandle")]
        pub status_handle: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
    }
}

/// Reads a transaction by its status handle
pub mod post_gnap_transactions_status {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/gnap-api/transactions/status";
    pub const OPERATION_ID: &str = "postGnapTransactionsStatus";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The status handle returned when the identifier was created.
        #[serde(rename = "statusHandle")]
        pub status_handle: String,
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

/// Reads `value` as the JSON body of `operation_id`; `None` when the
/// operation takes no JSON body.
pub fn read_body(operation_id: &str, value: &serde_json::Value)
    -> Option<Result<(), serde_json::Error>> {
    match operation_id {
        "postGnapTransactions" => Some(serde_json::from_value::<post_gnap_transactions::Body>(value.clone()).map(|_| ())),
        "postGnapTransactionsRevoke" => Some(serde_json::from_value::<post_gnap_transactions_revoke::Body>(value.clone()).map(|_| ())),
        "postGnapTransactionsStatus" => Some(serde_json::from_value::<post_gnap_transactions_status::Body>(value.clone()).map(|_| ())),
        _ => None,
    }
}

/// Reads `value` as the JSON answer of `operation_id` for `status`;
/// `None` when the model gives that status no JSON answer.
pub fn read_answer(operation_id: &str, status: u16, value: &serde_json::Value)
    -> Option<Result<(), serde_json::Error>> {
    match (operation_id, status) {
        ("answerApproval", 200) => Some(serde_json::from_value::<answer_approval::Answer200>(value.clone()).map(|_| ())),
        ("enterUserCode", 200) => Some(serde_json::from_value::<enter_user_code::Answer200>(value.clone()).map(|_| ())),
        ("postGnapTransactions", 200) => Some(serde_json::from_value::<post_gnap_transactions::Answer200>(value.clone()).map(|_| ())),
        ("postGnapTransactionsProbe", 200) => Some(serde_json::from_value::<post_gnap_transactions_probe::Answer200>(value.clone()).map(|_| ())),
        ("postGnapTransactionsProbeNavigation", 200) => Some(serde_json::from_value::<post_gnap_transactions_probe_navigation::Answer200>(value.clone()).map(|_| ())),
        ("postGnapTransactionsRevoke", 200) => Some(serde_json::from_value::<post_gnap_transactions_revoke::Answer200>(value.clone()).map(|_| ())),
        ("postGnapTransactionsStatus", 200) => Some(serde_json::from_value::<post_gnap_transactions_status::Answer200>(value.clone()).map(|_| ())),
        _ => None,
    }
}
