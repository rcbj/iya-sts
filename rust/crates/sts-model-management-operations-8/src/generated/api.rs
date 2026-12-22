// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// GENERATED from models/api/ (#1390, #444) by models/lib/rust_lib.mjs.
// Do not edit: change the model and run
// tests/tools/regenerate-model-docs.sh. tests/model_domain.js fails when
// this differs.

/// This realm's conditional access policies
pub mod get_conditional_access {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/conditional-access";
    pub const OPERATION_ID: &str = "getConditionalAccess";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_1::ConditionalAccessView;
}

/// Clear one person's conditional access restrictions and signals
pub mod clear_conditional_access {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/conditional-access/clear";
    pub const OPERATION_ID: &str = "clearConditionalAccess";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct Body {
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

    pub type Answer200 = sts_model_management_components_1::ConditionalAccessCleared;
}

/// Export conditional access policies
pub mod export_conditional_access {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/conditional-access/export";
    pub const OPERATION_ID: &str = "exportConditionalAccess";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct Body {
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

    pub type Answer200 = sts_model_management_components_1::ConditionalAccessExported;
}

/// Recent conditional access decisions
pub mod history_conditional_access {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/conditional-access/history";
    pub const OPERATION_ID: &str = "historyConditionalAccess";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct Body {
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

    pub type Answer200 = sts_model_management_components_1::ConditionalAccessHistory;
}

/// Import conditional access policies
pub mod import_conditional_access {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/conditional-access/import";
    pub const OPERATION_ID: &str = "importConditionalAccess";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct Body {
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

    pub type Answer200 = sts_model_management_components_1::ConditionalAccessImported;
}

/// Remove one conditional access policy
pub mod remove_conditional_access {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/conditional-access/remove";
    pub const OPERATION_ID: &str = "removeConditionalAccess";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct Body {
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

    pub type Answer200 = sts_model_management_components_1::ConditionalAccessRemoved;
}

/// Save one conditional access policy
pub mod save_conditional_access {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/conditional-access/save";
    pub const OPERATION_ID: &str = "saveConditionalAccess";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct Body {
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

    pub type Answer200 = sts_model_management_components_1::ConditionalAccessSaved;
}

/// Simulate a conditional access decision
pub mod simulate_conditional_access {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/conditional-access/simulate";
    pub const OPERATION_ID: &str = "simulateConditionalAccess";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct Body {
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

    pub type Answer200 = sts_model_management_components_1::ConditionalAccessSimulated;
}

/// Push a remote PEP's decision records (#1827)
pub mod report_pep_decisions {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pep-audit";
    pub const OPERATION_ID: &str = "reportPepDecisions";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyEventsItemDecision {
        #[serde(rename = "Permit")]
        Permit,
        #[serde(rename = "Deny")]
        Deny,
        #[serde(rename = "NotApplicable")]
        NotApplicable,
        #[serde(rename = "Indeterminate")]
        Indeterminate,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct BodyEventsItem {
        pub seq: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub at: Option<String>,
        pub kind: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub decision: Option<BodyEventsItemDecision>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub allowed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fault: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub bias: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policies: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub discharged: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub undischargeable: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub caller: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(rename = "subjectType", default, skip_serializing_if = "Option::is_none")]
        pub subject_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub endpoint: Option<String>,
        #[serde(rename = "requestId", default, skip_serializing_if = "Option::is_none")]
        pub request_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub route: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub instance: String,
        pub events: Vec<BodyEventsItem>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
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
        pub acknowledged: i64,
        pub recorded: i64,
        pub ignored: i64,
    }
}

/// The Policy Decision Point settings and current status
pub mod get_xacml {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/xacml";
    pub const OPERATION_ID: &str = "getXacml";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub xacml: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policies: Option<i64>,
        #[serde(rename = "enabledPolicies", default, skip_serializing_if = "Option::is_none")]
        pub enabled_policies: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub root: Option<Option<String>>,
        #[serde(rename = "pipAvailable", default, skip_serializing_if = "Option::is_none")]
        pub pip_available: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsValue3>,
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
    }
}

/// Add an alternative to a Target clause
pub mod add_xacml_alternative {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/add-allof";
    pub const OPERATION_ID: &str = "addXacmlAlternative";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// The match function. Defaults to string-equal. THE DATATYPE FOLLOWS IT on
        /// both sides, so choosing the function settles the literal's type and the
        /// designator's together.
        #[serde(rename = "matchId", default, skip_serializing_if = "Option::is_none")]
        pub match_id: Option<String>,
        /// The literal to test against.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        /// The attribute category. Defaults to access-subject.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub category: Option<String>,
        /// The attribute to read. A bare name or the `urn:sts:xacml:attribute:`
        /// prefix reaches the directory through the PIP; anything else must be in
        /// the request.
        #[serde(rename = "attributeId", default, skip_serializing_if = "Option::is_none")]
        pub attribute_id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Add an argument to a function call
pub mod add_xacml_argument {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/add-argument";
    pub const OPERATION_ID: &str = "addXacmlArgument";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Add an attribute assignment to an obligation or advice
pub mod add_xacml_assignment {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/add-assignment";
    pub const OPERATION_ID: &str = "addXacmlAssignment";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Add a Condition to a rule
pub mod add_xacml_condition {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/add-condition";
    pub const OPERATION_ID: &str = "addXacmlCondition";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Add a Match to an alternative
pub mod add_xacml_match {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/add-match";
    pub const OPERATION_ID: &str = "addXacmlMatch";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// The match function. Defaults to string-equal. THE DATATYPE FOLLOWS IT on
        /// both sides, so choosing the function settles the literal's type and the
        /// designator's together.
        #[serde(rename = "matchId", default, skip_serializing_if = "Option::is_none")]
        pub match_id: Option<String>,
        /// The literal to test against.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        /// The attribute category. Defaults to access-subject.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub category: Option<String>,
        /// The attribute to read. A bare name or the `urn:sts:xacml:attribute:`
        /// prefix reaches the directory through the PIP; anything else must be in
        /// the request.
        #[serde(rename = "attributeId", default, skip_serializing_if = "Option::is_none")]
        pub attribute_id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Add a member to a remote PEP cluster
pub mod add_xacml_pep_cluster_member {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/add-pep-cluster-member";
    pub const OPERATION_ID: &str = "addXacmlPepClusterMember";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The cluster's name.
        pub cluster: String,
        /// The member's name: a registered PEP's, or one not registered yet.
        pub pep: String,
        /// The member's own public base URL, the origin a browser reaches it at;
        /// empty for the cluster's.
        #[serde(rename = "publicBaseUrl", default, skip_serializing_if = "Option::is_none")]
        pub public_base_url: Option<String>,
        /// The member's own notify URL, which the nudge dials; empty for the one it
        /// registered with.
        #[serde(rename = "notifyUrl", default, skip_serializing_if = "Option::is_none")]
        pub notify_url: Option<String>,
        /// The member's own listener addresses: { <listener id>: { address, port,
        /// names } }, its JSON, or the console's lines of `<id> <address>:<port>
        /// <name> ...`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub listeners: Option<sts_model_base::unions::StringOrObject>,
        /// true confirms that the PEP's own configuration is replaced by the
        /// cluster's.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub discard: Option<sts_model_base::unions::BoolOrString>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepClusterAnswer;
}

/// Add a Policy inside a PolicySet
pub mod add_xacml_policy_to_set {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/add-policy";
    pub const OPERATION_ID: &str = "addXacmlPolicyToSet";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Add advice to a policy
pub mod add_xacml_policy_advice {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/add-policy-advice";
    pub const OPERATION_ID: &str = "addXacmlPolicyAdvice";

    /// Permit or Deny. Defaults to Permit.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyOn {
        #[serde(rename = "Permit")]
        Permit,
        #[serde(rename = "Deny")]
        Deny,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        /// Permit or Deny. Defaults to Permit.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub on: Option<BodyOn>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Add an obligation to a policy
pub mod add_xacml_policy_obligation {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/add-policy-obligation";
    pub const OPERATION_ID: &str = "addXacmlPolicyObligation";

    /// Permit or Deny. Defaults to Permit.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyOn {
        #[serde(rename = "Permit")]
        Permit,
        #[serde(rename = "Deny")]
        Deny,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        /// Permit or Deny. Defaults to Permit.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub on: Option<BodyOn>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Reference a policy stored separately in the repository
pub mod add_xacml_policy_reference {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/add-policy-reference";
    pub const OPERATION_ID: &str = "addXacmlPolicyReference";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// The PolicyId being referenced. Any URI.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        pub ref_: Option<String>,
        /// An optional version constraint. Omit for no constraint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub version: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Add a nested PolicySet inside a PolicySet
pub mod add_xacml_policy_set_to_set {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/add-policyset";
    pub const OPERATION_ID: &str = "addXacmlPolicySetToSet";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Reference a policy SET stored separately
pub mod add_xacml_policy_set_reference {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/add-policyset-reference";
    pub const OPERATION_ID: &str = "addXacmlPolicySetReference";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// The PolicySetId being referenced.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        pub ref_: Option<String>,
        /// An optional version constraint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub version: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Add a rule to a policy
pub mod add_xacml_rule {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/add-rule";
    pub const OPERATION_ID: &str = "addXacmlRule";

    /// Permit or Deny. Defaults to Permit.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyEffect {
        #[serde(rename = "Permit")]
        Permit,
        #[serde(rename = "Deny")]
        Deny,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        /// Permit or Deny. Defaults to Permit.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub effect: Option<BodyEffect>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Add advice to a rule
pub mod add_xacml_rule_advice {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/add-rule-advice";
    pub const OPERATION_ID: &str = "addXacmlRuleAdvice";

    /// Permit or Deny. Defaults to Permit.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyOn {
        #[serde(rename = "Permit")]
        Permit,
        #[serde(rename = "Deny")]
        Deny,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// Permit or Deny. Defaults to Permit.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub on: Option<BodyOn>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Add an obligation to a rule
pub mod add_xacml_rule_obligation {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/add-rule-obligation";
    pub const OPERATION_ID: &str = "addXacmlRuleObligation";

    /// Permit or Deny — the effect this fires on. Defaults to Permit. An obligation
    /// attached to the wrong effect is silently never discharged.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyOn {
        #[serde(rename = "Permit")]
        Permit,
        #[serde(rename = "Deny")]
        Deny,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// Permit or Deny — the effect this fires on. Defaults to Permit. An
        /// obligation attached to the wrong effect is silently never discharged.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub on: Option<BodyOn>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Add a Target clause to a policy, a rule or a Target
pub mod add_xacml_target_clause {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/add-target-anyof";
    pub const OPERATION_ID: &str = "addXacmlTargetClause";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        /// The match function. Defaults to string-equal. THE DATATYPE FOLLOWS IT on
        /// both sides, so choosing the function settles the literal's type and the
        /// designator's together.
        #[serde(rename = "matchId", default, skip_serializing_if = "Option::is_none")]
        pub match_id: Option<String>,
        /// The literal to test against.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        /// The attribute category. Defaults to access-subject.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub category: Option<String>,
        /// The attribute to read. A bare name or the `urn:sts:xacml:attribute:`
        /// prefix reaches the directory through the PIP; anything else must be in
        /// the request.
        #[serde(rename = "attributeId", default, skip_serializing_if = "Option::is_none")]
        pub attribute_id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Add a VariableDefinition to a policy
pub mod add_xacml_variable {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/add-variable";
    pub const OPERATION_ID: &str = "addXacmlVariable";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// The name. Defaults to the next free `v<n>`. A duplicate is refused — the
        /// reader rejects a document defining one id twice, so allowing it here
        /// would write a policy this service cannot load back.
        #[serde(rename = "variableId", default, skip_serializing_if = "Option::is_none")]
        pub variable_id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// The AuthZEN API: its settings, attribute catalogue and callers
pub mod get_xacml_authzen {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/xacml/authzen";
    pub const OPERATION_ID: &str = "getXacmlAuthzen";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub caller: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Catalogue {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<Vec<sts_model_management_components_4::WithKeyObjectProperty>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub problems: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub objects: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub categories: Option<Vec<String>>,
        #[serde(rename = "dataTypes", default, skip_serializing_if = "Option::is_none")]
        pub data_types: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub multiplicities: Option<Vec<String>>,
        #[serde(rename = "reservedPrefix", default, skip_serializing_if = "Option::is_none")]
        pub reserved_prefix: Option<String>,
        #[serde(rename = "reservedContext", default, skip_serializing_if = "Option::is_none")]
        pub reserved_context: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Looked {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub applications: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub callbacks: Option<Vec<String>>,
        #[serde(rename = "callbackConfigs", default, skip_serializing_if = "Option::is_none")]
        pub callback_configs: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub member: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AccessRequests {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<Vec<sts_model_management_components_4::WithIdStatusRequester>>,
        #[serde(rename = "maxCallbacks", default, skip_serializing_if = "Option::is_none")]
        pub max_callbacks: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(rename = "xacmlEnabled", default, skip_serializing_if = "Option::is_none")]
        pub xacml_enabled: Option<bool>,
        #[serde(rename = "apiObject", default, skip_serializing_if = "Option::is_none")]
        pub api_object: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub audience: Option<Vec<String>>,
        #[serde(rename = "callerAuthentication", default, skip_serializing_if = "Option::is_none")]
        pub caller_authentication: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub doors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub role: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub group: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsValue3>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub catalogue: Option<Answer200Catalogue>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub callers: Option<Vec<sts_model_management_components_4::WithDnNameKind>>,
        #[serde(rename = "callersTotal", default, skip_serializing_if = "Option::is_none")]
        pub callers_total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub looked: Option<Answer200Looked>,
        #[serde(rename = "accessRequests", default, skip_serializing_if = "Option::is_none")]
        pub access_requests: Option<Answer200AccessRequests>,
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
    }
}

/// Approve an AuthZEN access request
pub mod approve_authzen_access_request {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/authzen/approve-access-request";
    pub const OPERATION_ID: &str = "approveAuthzenAccessRequest";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The access request's id (arq_...).
        pub request: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors180;
}

/// Cancel an AuthZEN access request
pub mod cancel_authzen_access_request {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/authzen/cancel-access-request";
    pub const OPERATION_ID: &str = "cancelAuthzenAccessRequest";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The access request's id (arq_...).
        pub request: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors180;
}

/// Deny an AuthZEN access request
pub mod deny_authzen_access_request {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/authzen/deny-access-request";
    pub const OPERATION_ID: &str = "denyAuthzenAccessRequest";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The access request's id (arq_...).
        pub request: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors180;
}

/// Remove one row of the AuthZEN attribute catalogue
pub mod remove_authzen_attribute {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/authzen/remove-attribute";
    pub const OPERATION_ID: &str = "removeAuthzenAttribute";

    /// The AuthZEN object the property is on.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyObject {
        #[serde(rename = "subject")]
        Subject,
        #[serde(rename = "resource")]
        Resource,
        #[serde(rename = "action")]
        Action,
        #[serde(rename = "context")]
        Context,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The AuthZEN object the property is on.
        pub object: BodyObject,
        /// The property's name, or a dotted path into a nested object
        /// (owner.country). For context, the member's name; context.application is
        /// reserved.
        pub property: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors178;
}

/// Revoke an AuthZEN access request's approval
pub mod revoke_authzen_access_request {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/authzen/revoke-access-request";
    pub const OPERATION_ID: &str = "revokeAuthzenAccessRequest";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The access request's id (arq_...).
        pub request: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors180;
}

/// Add or replace one row of the AuthZEN attribute catalogue
pub mod set_authzen_attribute {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/authzen/set-attribute";
    pub const OPERATION_ID: &str = "setAuthzenAttribute";

    /// The AuthZEN object the property is on.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyObject {
        #[serde(rename = "subject")]
        Subject,
        #[serde(rename = "resource")]
        Resource,
        #[serde(rename = "action")]
        Action,
        #[serde(rename = "context")]
        Context,
    }

    /// string, boolean, integer, double, date, dateTime, time, anyURI,
    /// dayTimeDuration, yearMonthDuration, hexBinary, base64Binary, rfc822Name,
    /// x500Name, dnsName, ipAddress, or the type's URI; string when empty.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyDataType {
        #[serde(rename = "")]
        Empty,
        #[serde(rename = "string")]
        String,
        #[serde(rename = "boolean")]
        Boolean,
        #[serde(rename = "integer")]
        Integer,
        #[serde(rename = "double")]
        Double,
        #[serde(rename = "time")]
        Time,
        #[serde(rename = "date")]
        Date,
        #[serde(rename = "dateTime")]
        DateTime,
        #[serde(rename = "dayTimeDuration")]
        DayTimeDuration,
        #[serde(rename = "yearMonthDuration")]
        YearMonthDuration,
        #[serde(rename = "anyURI")]
        AnyUri,
        #[serde(rename = "hexBinary")]
        HexBinary,
        #[serde(rename = "base64Binary")]
        Base64Binary,
        #[serde(rename = "rfc822Name")]
        Rfc822Name,
        #[serde(rename = "x500Name")]
        X500Name,
        #[serde(rename = "dnsName")]
        DnsName,
        #[serde(rename = "ipAddress")]
        IpAddress,
        #[serde(rename = "http://www.w3.org/2001/XMLSchema#string")]
        HttpWwwW3Org2001XmlSchemaString,
        #[serde(rename = "http://www.w3.org/2001/XMLSchema#boolean")]
        HttpWwwW3Org2001XmlSchemaBoolean,
        #[serde(rename = "http://www.w3.org/2001/XMLSchema#integer")]
        HttpWwwW3Org2001XmlSchemaInteger,
        #[serde(rename = "http://www.w3.org/2001/XMLSchema#double")]
        HttpWwwW3Org2001XmlSchemaDouble,
        #[serde(rename = "http://www.w3.org/2001/XMLSchema#time")]
        HttpWwwW3Org2001XmlSchemaTime,
        #[serde(rename = "http://www.w3.org/2001/XMLSchema#date")]
        HttpWwwW3Org2001XmlSchemaDate,
        #[serde(rename = "http://www.w3.org/2001/XMLSchema#dateTime")]
        HttpWwwW3Org2001XmlSchemaDateTime,
        #[serde(rename = "http://www.w3.org/2001/XMLSchema#dayTimeDuration")]
        HttpWwwW3Org2001XmlSchemaDayTimeDuration,
        #[serde(rename = "http://www.w3.org/2001/XMLSchema#yearMonthDuration")]
        HttpWwwW3Org2001XmlSchemaYearMonthDuration,
        #[serde(rename = "http://www.w3.org/2001/XMLSchema#anyURI")]
        HttpWwwW3Org2001XmlSchemaAnyUri,
        #[serde(rename = "http://www.w3.org/2001/XMLSchema#hexBinary")]
        HttpWwwW3Org2001XmlSchemaHexBinary,
        #[serde(rename = "http://www.w3.org/2001/XMLSchema#base64Binary")]
        HttpWwwW3Org2001XmlSchemaBase64Binary,
        #[serde(rename = "urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name")]
        UrnOasisNamesTcXacml10DataTypeRfc822Name,
        #[serde(rename = "urn:oasis:names:tc:xacml:1.0:data-type:x500Name")]
        UrnOasisNamesTcXacml10DataTypeX500Name,
        #[serde(rename = "urn:oasis:names:tc:xacml:2.0:data-type:dnsName")]
        UrnOasisNamesTcXacml20DataTypeDnsName,
        #[serde(rename = "urn:oasis:names:tc:xacml:2.0:data-type:ipAddress")]
        UrnOasisNamesTcXacml20DataTypeIpAddress,
    }

    /// single (one value) or bag (a JSON array); single when left out.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyMultiplicity {
        #[serde(rename = "single")]
        Single,
        #[serde(rename = "bag")]
        Bag,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The AuthZEN object the property is on.
        pub object: BodyObject,
        /// The property's name, or a dotted path into a nested object
        /// (owner.country). For context, the member's name; context.application is
        /// reserved.
        pub property: String,
        /// The XACML attribute it is sent as. Never urn:sts:xacml:*, subject-id,
        /// resource-id or action-id, nor a bare directory name in a subject
        /// category.
        #[serde(rename = "attributeId")]
        pub attribute_id: String,
        /// access-subject, resource, action, environment (or another XACML
        /// category, or its URI); the object's own when empty.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub category: Option<String>,
        /// string, boolean, integer, double, date, dateTime, time, anyURI,
        /// dayTimeDuration, yearMonthDuration, hexBinary, base64Binary, rfc822Name,
        /// x500Name, dnsName, ipAddress, or the type's URI; string when empty.
        #[serde(rename = "dataType", default, skip_serializing_if = "Option::is_none")]
        pub data_type: Option<BodyDataType>,
        /// single (one value) or bag (a JSON array); single when left out.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub multiplicity: Option<BodyMultiplicity>,
        /// Free text for administrators.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors178;
}

/// Set the access request callback URLs of an AuthZEN caller
pub mod set_authzen_callbacks {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/authzen/set-callbacks";
    pub const OPERATION_ID: &str = "setAuthzenCallbacks";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyCallbacks {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// A username, an application identifier, or a DN.
        pub caller: String,
        /// The callbacks, as a list or as one string. One per line when the string
        /// contains a newline: an https URL, or that URL followed by attempts=N and
        /// backoff=S. A string with no override is separated by commas or spaces.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub callbacks: Option<BodyCallbacks>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors179;
}

/// Set the applications an AuthZEN caller may ask about
pub mod set_authzen_scope {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/authzen/set-scope";
    pub const OPERATION_ID: &str = "setAuthzenScope";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyApplications {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// A username, an application identifier, or a DN.
        pub caller: String,
        /// Names are separated by white space or commas when sent as one string. At
        /// most 64 distinct names, each at most 256 characters with no control
        /// characters.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub applications: Option<BodyApplications>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors179;
}

/// Remove an embedded remote PEP's binding to its application
pub mod clear_xacml_pep_application {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/clear-pep-application";
    pub const OPERATION_ID: &str = "clearXacmlPepApplication";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The username of the PEP's entry under this realm's ou=users: a service
        /// account in the remote PEPs group.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The same, under the member GET /admin-api/xacml/peps calls it. Send
        /// `pep` or `name`; both, they must name the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepBindingAnswer;
}

/// Remove a remote PEP's reverse-proxy configuration
pub mod clear_xacml_pep_proxy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/clear-pep-proxy";
    pub const OPERATION_ID: &str = "clearXacmlPepProxy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepProxyAnswer;
}

/// Remove a remote PEP's managed settings
pub mod clear_xacml_pep_settings {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/clear-pep-settings";
    pub const OPERATION_ID: &str = "clearXacmlPepSettings";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepSettingsAnswer;
}

/// Create a policy from a template
pub mod create_xacml_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/create-from-template";
    pub const OPERATION_ID: &str = "createXacmlPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct Body {
        /// Which template. GET /admin-api/xacml/policies lists them with the
        /// parameters each takes.
        pub template: String,
        /// Names the DIRECTORY ENTRY. The PolicyId inside the document is a
        /// separate identifier and may be any URI.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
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

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Create a remote PEP cluster, empty or from a registered PEP
pub mod create_xacml_pep_cluster {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/create-pep-cluster";
    pub const OPERATION_ID: &str = "createXacmlPepCluster";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The cluster's name.
        pub cluster: String,
        /// The registered PEP whose configuration the cluster starts from; omitted
        /// for an empty cluster.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub from: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepClusterAnswer;
}

/// Ask the PDP about somebody and see the decision, which policies applied, and
/// what the embedded PEP would do with it
pub mod get_xacml_decision {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/xacml/decide";
    pub const OPERATION_ID: &str = "getXacmlDecision";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200StatusDetail {
        #[serde(rename = "attributeId", default, skip_serializing_if = "Option::is_none")]
        pub attribute_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub category: Option<String>,
        #[serde(rename = "dataType", default, skip_serializing_if = "Option::is_none")]
        pub data_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub problems: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<String>>,
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lexical: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Status {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub message: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detail: Option<Answer200StatusDetail>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ApplicablePoliciesItemV1 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub version: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200ApplicablePoliciesItem {
        V1(Answer200ApplicablePoliciesItemV1),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Enforcement {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub allowed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub bias: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub why: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200EnforcementsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub allowed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub bias: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub why: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub xacml: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub asked: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub resource: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub decision: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<Answer200Status>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub obligations: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub advice: Option<Vec<String>>,
        #[serde(rename = "applicablePolicies", default, skip_serializing_if = "Option::is_none")]
        pub applicable_policies: Option<Vec<Answer200ApplicablePoliciesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enforcement: Option<Answer200Enforcement>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enforcements: Option<Vec<Answer200EnforcementsItem>>,
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
    }
}

/// Remove a policy from the repository
pub mod delete_xacml_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/delete";
    pub const OPERATION_ID: &str = "deleteXacmlPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The policy's directory entry name.
        pub name: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Delete a remote PEP cluster
pub mod delete_xacml_pep_cluster {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/delete-pep-cluster";
    pub const OPERATION_ID: &str = "deleteXacmlPepCluster";

    /// keep or empty; required while the cluster has members.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyRelease {
        #[serde(rename = "keep")]
        Keep,
        #[serde(rename = "empty")]
        Empty,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The cluster's name.
        pub cluster: String,
        /// keep or empty; required while the cluster has members.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub release: Option<BodyRelease>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepClusterAnswer;
}

/// Take a policy out of the decision without deleting it
pub mod disable_xacml_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/disable";
    pub const OPERATION_ID: &str = "disableXacmlPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The policy's directory entry name.
        pub name: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Stop nudging a registered remote PEP
pub mod disable_xacml_pep {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/disable-pep";
    pub const OPERATION_ID: &str = "disableXacmlPep";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Change which function a call applies
pub mod edit_xacml_apply {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/edit-apply";
    pub const OPERATION_ID: &str = "editXacmlApply";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// The function to apply instead. The arguments are reshaped to the new
        /// signature.
        #[serde(rename = "functionId", default, skip_serializing_if = "Option::is_none")]
        pub function_id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Change an attribute assignment's id, category or issuer
pub mod edit_xacml_assignment {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/edit-assignment";
    pub const OPERATION_ID: &str = "editXacmlAssignment";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// The name the PEP receives it under.
        #[serde(rename = "attributeId", default, skip_serializing_if = "Option::is_none")]
        pub attribute_id: Option<String>,
        /// An optional category. Empty removes it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub category: Option<String>,
        /// An optional issuer. Empty removes it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Change an attribute reference
pub mod edit_xacml_designator {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/edit-designator";
    pub const OPERATION_ID: &str = "editXacmlDesignator";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// A new category.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub category: Option<String>,
        /// A new attribute id.
        #[serde(rename = "attributeId", default, skip_serializing_if = "Option::is_none")]
        pub attribute_id: Option<String>,
        /// A new datatype URI.
        #[serde(rename = "dataType", default, skip_serializing_if = "Option::is_none")]
        pub data_type: Option<String>,
        /// False makes an absent attribute an empty bag; true makes the whole
        /// expression Indeterminate, which the combining algorithms treat quite
        /// differently from a Deny.
        #[serde(rename = "mustBePresent", default, skip_serializing_if = "Option::is_none")]
        pub must_be_present: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Change which function a Function reference names
pub mod edit_xacml_function_reference {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/edit-function";
    pub const OPERATION_ID: &str = "editXacmlFunctionReference";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// Any identifier in the function library.
        #[serde(rename = "functionId", default, skip_serializing_if = "Option::is_none")]
        pub function_id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Change a Match's function, value or attribute
pub mod edit_xacml_match {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/edit-match";
    pub const OPERATION_ID: &str = "editXacmlMatch";

    /// Whether the Match names its attribute by an AttributeDesignator (the
    /// default) or reads it with an AttributeSelector's XPath `path`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyReferenceKind {
        #[serde(rename = "designator")]
        Designator,
        #[serde(rename = "selector")]
        Selector,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// The match function. Defaults to string-equal. THE DATATYPE FOLLOWS IT on
        /// both sides, so choosing the function settles the literal's type and the
        /// designator's together.
        #[serde(rename = "matchId", default, skip_serializing_if = "Option::is_none")]
        pub match_id: Option<String>,
        /// The literal to test against.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        /// The attribute category. Defaults to access-subject.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub category: Option<String>,
        /// The attribute to read. A bare name or the `urn:sts:xacml:attribute:`
        /// prefix reaches the directory through the PIP; anything else must be in
        /// the request.
        #[serde(rename = "attributeId", default, skip_serializing_if = "Option::is_none")]
        pub attribute_id: Option<String>,
        /// Whether an absent attribute is an empty bag (false) or makes the whole
        /// expression Indeterminate (true).
        #[serde(rename = "mustBePresent", default, skip_serializing_if = "Option::is_none")]
        pub must_be_present: Option<bool>,
        /// Whether the Match names its attribute by an AttributeDesignator (the
        /// default) or reads it with an AttributeSelector's XPath `path`.
        #[serde(rename = "referenceKind", default, skip_serializing_if = "Option::is_none")]
        pub reference_kind: Option<BodyReferenceKind>,
        /// A selector's ContextSelectorId.
        #[serde(rename = "contextSelectorId", default, skip_serializing_if = "Option::is_none")]
        pub context_selector_id: Option<String>,
        /// A designator's Issuer; empty clears it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Change an obligation's or advice's id, or when it fires
pub mod edit_xacml_obligation {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/edit-obligation";
    pub const OPERATION_ID: &str = "editXacmlObligation";

    /// Permit or Deny — the effect it fires on.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyOn {
        #[serde(rename = "Permit")]
        Permit,
        #[serde(rename = "Deny")]
        Deny,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// A new obligation or advice identifier.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        /// Permit or Deny — the effect it fires on.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub on: Option<BodyOn>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Change a policy's id, description or combining algorithm
pub mod edit_xacml_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/edit-policy";
    pub const OPERATION_ID: &str = "editXacmlPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        /// A new PolicySetId or PolicyId. Any URI.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        /// The document's own <Description>.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        /// The document's Version: dot-separated numbers, "1" or "1.0". Empty
        /// leaves it as it is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub version: Option<String>,
        /// One of the rule-combining algorithms this editor offers; anything else
        /// is refused rather than written. THE SINGLE MOST CONSEQUENTIAL LINE IN A
        /// POLICY.
        #[serde(rename = "combiningAlgId", default, skip_serializing_if = "Option::is_none")]
        pub combining_alg_id: Option<String>,
        /// The document's <MaxDelegationDepth>: a non-negative integer, or empty
        /// for none.
        #[serde(rename = "maxDelegationDepth", default, skip_serializing_if = "Option::is_none")]
        pub max_delegation_depth: Option<String>,
        /// The document's <XPathVersion> in its defaults, a URI; empty removes it.
        #[serde(rename = "xpathVersion", default, skip_serializing_if = "Option::is_none")]
        pub xpath_version: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Change what a policy reference names
pub mod edit_xacml_reference {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/edit-reference";
    pub const OPERATION_ID: &str = "editXacmlReference";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// The PolicyId or PolicySetId to name.
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        pub ref_: Option<String>,
        /// A version constraint, or empty for none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub version: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Change a rule's id, effect or description
pub mod edit_xacml_rule {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/edit-rule";
    pub const OPERATION_ID: &str = "editXacmlRule";

    /// Permit or Deny.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyEffect {
        #[serde(rename = "Permit")]
        Permit,
        #[serde(rename = "Deny")]
        Deny,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        /// A new RuleId.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        /// Permit or Deny.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub effect: Option<BodyEffect>,
        /// The rule's own description.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Change an AttributeSelector's path, category or bindings
pub mod edit_xacml_selector {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/edit-selector";
    pub const OPERATION_ID: &str = "editXacmlSelector";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// Sent as `path` collides with the node address; this operation reads the
        /// XPath from `path` ONLY when it is not the address — see the console
        /// form, which posts them separately.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path_xpath: Option<String>,
        /// The category whose content is selected.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub category: Option<String>,
        /// The datatype of the bag it returns.
        #[serde(rename = "dataType", default, skip_serializing_if = "Option::is_none")]
        pub data_type: Option<String>,
        /// An attribute naming the starting node, or empty for the whole content.
        #[serde(rename = "contextSelectorId", default, skip_serializing_if = "Option::is_none")]
        pub context_selector_id: Option<String>,
        /// "true" or "false". Absent KEEPS the current value rather than clearing
        /// it.
        #[serde(rename = "mustBePresent", default, skip_serializing_if = "Option::is_none")]
        pub must_be_present: Option<String>,
        /// A prefix to bind, rebind or remove.
        #[serde(rename = "namespacePrefix", default, skip_serializing_if = "Option::is_none")]
        pub namespace_prefix: Option<String>,
        /// What to bind it to. Empty removes it.
        #[serde(rename = "namespaceUri", default, skip_serializing_if = "Option::is_none")]
        pub namespace_uri: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Change a literal's datatype or lexical form
pub mod edit_xacml_value {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/edit-value";
    pub const OPERATION_ID: &str = "editXacmlValue";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// A new datatype URI.
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<String>,
        /// A new lexical form, parsed against that datatype.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lexical: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Rename a variable, and every reference with it
pub mod rename_xacml_variable {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/edit-variable";
    pub const OPERATION_ID: &str = "renameXacmlVariable";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// The new name.
        #[serde(rename = "variableId", default, skip_serializing_if = "Option::is_none")]
        pub variable_id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// One policy as an editable tree, with what may legally be added at each node
pub mod get_xacml_editor {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/xacml/editor";
    pub const OPERATION_ID: &str = "getXacmlEditor";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Policy {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(rename = "isRoot", default, skip_serializing_if = "Option::is_none")]
        pub is_root: Option<bool>,
        #[serde(rename = "policyId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub policy_id: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub kind: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub version: Option<Option<String>>,
        #[serde(rename = "combiningAlgId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub combining_alg_id: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub description: Option<Option<String>>,
        /// The remote PEP route, <pep>/<route>, this policy was generated for
        /// (#1760), or null: a route save or Generate the policy again rewrites it.
        #[serde(rename = "pepRoute", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub pep_route: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TreeItemOptionsAdditionsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub help: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TreeItemOptions {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub removable: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub additions: Option<Vec<Answer200TreeItemOptionsAdditionsItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TreeItemEditNode {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub description: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub version: Option<Option<String>>,
        #[serde(rename = "combiningAlgId", default, skip_serializing_if = "Option::is_none")]
        pub combining_alg_id: Option<String>,
        #[serde(rename = "xpathVersion", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub xpath_version: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub target: Option<()>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub condition: Option<()>,
        #[serde(rename = "maxDelegationDepth", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub max_delegation_depth: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub effect: Option<String>,
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        pub ref_: Option<String>,
        #[serde(rename = "matchId", default, skip_serializing_if = "Option::is_none")]
        pub match_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<sts_model_management_components_4::WithKindTypeLexical2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reference: Option<sts_model_management_components_4::WithKindTypeLexical2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub namespaces: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lexical: Option<String>,
        #[serde(rename = "xpathCategory", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub xpath_category: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub category: Option<Option<String>>,
        #[serde(rename = "attributeId", default, skip_serializing_if = "Option::is_none")]
        pub attribute_id: Option<String>,
        #[serde(rename = "dataType", default, skip_serializing_if = "Option::is_none")]
        pub data_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub issuer: Option<Option<String>>,
        #[serde(rename = "mustBePresent", default, skip_serializing_if = "Option::is_none")]
        pub must_be_present: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        #[serde(rename = "contextSelectorId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub context_selector_id: Option<Option<String>>,
        #[serde(rename = "functionId", default, skip_serializing_if = "Option::is_none")]
        pub function_id: Option<String>,
        #[serde(rename = "variableId", default, skip_serializing_if = "Option::is_none")]
        pub variable_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub on: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TreeItemEditAlgorithmsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub uri: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TreeItemEditScopeItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detail: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TreeItemEdit {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub node: Option<Answer200TreeItemEditNode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub algorithms: Option<Vec<Answer200TreeItemEditAlgorithmsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<Vec<Answer200TreeItemEditScopeItem>>,
        #[serde(rename = "valueShortType", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub value_short_type: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TreeItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub depth: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detail: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub options: Option<Answer200TreeItemOptions>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub edit: Option<Answer200TreeItemEdit>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200MenusTypesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200MenusCategoriesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200MenusFunctionsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200MenusMatchFunctionsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Menus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub types: Option<Vec<Answer200MenusTypesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub categories: Option<Vec<Answer200MenusCategoriesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub functions: Option<Vec<Answer200MenusFunctionsItem>>,
        #[serde(rename = "matchFunctions", default, skip_serializing_if = "Option::is_none")]
        pub match_functions: Option<Vec<Answer200MenusMatchFunctionsItem>>,
        #[serde(rename = "xpathType", default, skip_serializing_if = "Option::is_none")]
        pub xpath_type: Option<String>,
        #[serde(rename = "resourceCategory", default, skip_serializing_if = "Option::is_none")]
        pub resource_category: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub xacml: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policies: Option<Vec<String>>,
        #[serde(rename = "serviceOwn", default, skip_serializing_if = "Option::is_none")]
        pub service_own: Option<sts_model_management_components_4::WithKindTypeLexical>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<Answer200Policy>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub problem: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tree: Option<Vec<Answer200TreeItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub menus: Option<Answer200Menus>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub problems: Option<Vec<Option<String>>>,
        #[serde(rename = "xpathVersionGaps", default, skip_serializing_if = "Option::is_none")]
        pub xpath_version_gaps: Option<Vec<Option<String>>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub document: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub alfa: Option<Option<String>>,
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
    }
}

/// Put a policy back into the decision
pub mod enable_xacml_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/enable";
    pub const OPERATION_ID: &str = "enableXacmlPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The policy's directory entry name.
        pub name: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Nudge a registered remote PEP again
pub mod enable_xacml_pep {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/enable-pep";
    pub const OPERATION_ID: &str = "enableXacmlPep";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name, which is the one its client certificate gave
        /// it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Remove a remote PEP from the register
pub mod forget_xacml_pep {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/forget-pep";
    pub const OPERATION_ID: &str = "forgetXacmlPep";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Generate a cluster route's simple or public policy again
pub mod generate_xacml_pep_cluster_route_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/generate-pep-cluster-route-policy";
    pub const OPERATION_ID: &str = "generateXacmlPepClusterRoutePolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The cluster's name.
        pub cluster: String,
        pub route: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepClusterAnswer;
}

/// Generate a route's simple or public policy again
pub mod generate_xacml_pep_route_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/generate-pep-route-policy";
    pub const OPERATION_ID: &str = "generateXacmlPepRoutePolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name, as GET /admin-api/xacml/peps lists it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        /// The route's id.
        pub route: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepProxyAnswer;
}

/// Create a policy from ALFA
pub mod import_xacml_alfa {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/import-alfa";
    pub const OPERATION_ID: &str = "importXacmlAlfa";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The ALFA source. Parsed, converted and stored as XACML XML — the
        /// repository holds ONE representation.
        pub alfa: String,
        /// Names the directory entry.
        pub name: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Issue a remote PEP the certificate and private key for its HTTPS listener
pub mod issue_xacml_pep_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/issue-pep-certificate";
    pub const OPERATION_ID: &str = "issueXacmlPepCertificate";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyDnsNames {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyIpAddresses {
        V1(Vec<String>),
        String(String),
    }

    /// The key algorithm. Defaults to `ec-p256`. Only the RSA and NIST-curve ECDSA
    /// keys a TLS stack serves are offered.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKeyAlg {
        #[serde(rename = "ec-p256")]
        EcP256,
        #[serde(rename = "ec-p384")]
        EcP384,
        #[serde(rename = "ec-p521")]
        EcP521,
        #[serde(rename = "rsa-2048")]
        Rsa2048,
        #[serde(rename = "rsa-3072")]
        Rsa3072,
        #[serde(rename = "rsa-4096")]
        Rsa4096,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name, as GET /admin-api/xacml/peps lists it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        /// DNS names to ADD to the two derived from the registration. An array, or
        /// one string separated by commas or whitespace. A `*.` wildcard is
        /// accepted in the first label.
        #[serde(rename = "dnsNames", default, skip_serializing_if = "Option::is_none")]
        pub dns_names: Option<BodyDnsNames>,
        /// IPv4 or IPv6 addresses to add, in the same two spellings.
        #[serde(rename = "ipAddresses", default, skip_serializing_if = "Option::is_none")]
        pub ip_addresses: Option<BodyIpAddresses>,
        /// The key algorithm. Defaults to `ec-p256`. Only the RSA and NIST-curve
        /// ECDSA keys a TLS stack serves are offered.
        #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
        pub key_alg: Option<BodyKeyAlg>,
        /// The lifetime. Defaults to `pki.leafLifetimeDays`, and is shortened to
        /// the Issuing CA's own expiry.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub days: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors108;
}

/// Certify a remote PEP's own key as its RFC 7523 assertion key
pub mod issue_xacml_pep_credential {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/issue-pep-credential";
    pub const OPERATION_ID: &str = "issueXacmlPepCredential";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The username of the remote PEP's entry under this realm's ou=users: a
        /// service account in the remote PEPs group.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The same, under the member GET /admin-api/xacml/peps calls it. Send
        /// `pep` or `name`; both, they must name the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        /// The PEP's PKCS #10 certificate request, PEM or base64 DER, signed with
        /// the key to be certified (EC P-256 or RSA of 2048 bits or more). Its
        /// subject and names are ignored.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub csr: Option<String>,
        /// A short name for the key on the entry's key list. Defaults to `remote
        /// PEP`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        /// The lifetime. Defaults to `pki.leafLifetimeDays`, and is shortened to
        /// the Issuing CA's own expiry.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub days: Option<i64>,
        /// Revoke every other valid RFC 7523 key of the entry once this one is
        /// registered. Default false: a running PEP keeps its old key until it is
        /// moved onto this one.
        #[serde(rename = "revokePrevious", default, skip_serializing_if = "Option::is_none")]
        pub revoke_previous: Option<bool>,
        /// An embedded PEP's application (#2025): its identifier in this realm's
        /// registry. The PEP is bound to it once the key is certified, as
        /// set-pep-application binds it; the binding is checked before anything is
        /// certified (STS-XACML-0334 to 0336).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepCredentialAnswer;
}

/// How many authorization decisions are being made, by which enforcement point,
/// and how many are refusals
pub mod get_xacml_monitor {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/xacml/monitor";
    pub const OPERATION_ID: &str = "getXacmlMonitor";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlMonitor;
}

/// The realm's remote PEP clusters: each one's shared configuration and its
/// members
pub mod get_xacml_pep_clusters {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/xacml/pep-clusters";
    pub const OPERATION_ID: &str = "getXacmlPepClusters";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cluster: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub route: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemProxyRoutesItemMatch {
        #[serde(rename = "prefix")]
        Prefix,
        #[serde(rename = "exact")]
        Exact,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemProxyRoutesItemAuthorizationKind {
        #[serde(rename = "policy")]
        Policy,
        #[serde(rename = "simple")]
        Simple,
        #[serde(rename = "public")]
        Public,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemProxyRoutesItemAuthorizationActionModel {
        #[serde(rename = "method")]
        Method,
        #[serde(rename = "crud")]
        Crud,
        #[serde(rename = "read-write")]
        ReadWrite,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemProxyRoutesItemAuthorization {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<Answer200ClustersItemProxyRoutesItemAuthorizationKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(rename = "actionModel", default, skip_serializing_if = "Option::is_none")]
        pub action_model: Option<Answer200ClustersItemProxyRoutesItemAuthorizationActionModel>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub roles: Option<serde_json::Map<String, serde_json::Value>>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemProxyRoutesItemIdentityMode {
        #[serde(rename = "headers")]
        Headers,
        #[serde(rename = "saml")]
        Saml,
        #[serde(rename = "jwt")]
        Jwt,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemProxyRoutesItemIdentityHeadersItemClaim {
        #[serde(rename = "sub")]
        Sub,
        #[serde(rename = "username")]
        Username,
        #[serde(rename = "email")]
        Email,
        #[serde(rename = "name")]
        Name,
        #[serde(rename = "given_name")]
        GivenName,
        #[serde(rename = "family_name")]
        FamilyName,
        #[serde(rename = "groups")]
        Groups,
        #[serde(rename = "mechanism")]
        Mechanism,
        #[serde(rename = "acr")]
        Acr,
        #[serde(rename = "amr")]
        Amr,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemProxyRoutesItemIdentityHeadersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claim: Option<Answer200ClustersItemProxyRoutesItemIdentityHeadersItemClaim>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemProxyRoutesItemIdentity {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<Answer200ClustersItemProxyRoutesItemIdentityMode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub headers: Option<Vec<Answer200ClustersItemProxyRoutesItemIdentityHeadersItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub separator: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemProxyRoutesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        #[serde(rename = "match", default, skip_serializing_if = "Option::is_none")]
        pub match_: Option<Answer200ClustersItemProxyRoutesItemMatch>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub methods: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mechanisms: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorization: Option<Answer200ClustersItemProxyRoutesItemAuthorization>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identity: Option<Answer200ClustersItemProxyRoutesItemIdentity>,
        #[serde(rename = "forwardCredentials", default, skip_serializing_if = "Option::is_none")]
        pub forward_credentials: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signals: Option<bool>,
        #[serde(rename = "multipleAccounts", default, skip_serializing_if = "Option::is_none")]
        pub multiple_accounts: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemProxy {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub upstream: Option<String>,
        #[serde(rename = "publicBaseUrl", default, skip_serializing_if = "Option::is_none")]
        pub public_base_url: Option<String>,
        #[serde(rename = "upstreamTimeoutMs", default, skip_serializing_if = "Option::is_none")]
        pub upstream_timeout_ms: Option<i64>,
        #[serde(rename = "maxBodyBytes", default, skip_serializing_if = "Option::is_none")]
        pub max_body_bytes: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub routes: Option<Vec<Answer200ClustersItemProxyRoutesItem>>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemProxyRoutesItem_2Authorization {
        #[serde(rename = "policy")]
        Policy,
        #[serde(rename = "simple")]
        Simple,
        #[serde(rename = "public")]
        Public,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemProxyRoutesItem_2 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub route: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub usable: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub why: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorization: Option<Answer200ClustersItemProxyRoutesItem_2Authorization>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<String>,
        #[serde(rename = "policyProblem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub policy_problem: Option<Option<String>>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemProxyResourceBaseSource {
        #[serde(rename = "publicBaseUrl")]
        PublicBaseUrl,
        #[serde(rename = "listener")]
        Listener,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemProxyResourceBase {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub base: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200ClustersItemProxyResourceBaseSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemSettingsBias {
        #[serde(rename = "deny-biased")]
        DenyBiased,
        #[serde(rename = "permit-biased")]
        PermitBiased,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemSettingsLogLevel {
        #[serde(rename = "trace")]
        Trace,
        #[serde(rename = "debug")]
        Debug,
        #[serde(rename = "info")]
        Info,
        #[serde(rename = "warn")]
        Warn,
        #[serde(rename = "error")]
        Error,
        #[serde(rename = "fatal")]
        Fatal,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemSettings {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(rename = "notifyUrl", default, skip_serializing_if = "Option::is_none")]
        pub notify_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub bias: Option<Answer200ClustersItemSettingsBias>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pip: Option<bool>,
        #[serde(rename = "pollIntervalMs", default, skip_serializing_if = "Option::is_none")]
        pub poll_interval_ms: Option<i64>,
        #[serde(rename = "heartbeatIntervalMs", default, skip_serializing_if = "Option::is_none")]
        pub heartbeat_interval_ms: Option<i64>,
        #[serde(rename = "backoffMaxMs", default, skip_serializing_if = "Option::is_none")]
        pub backoff_max_ms: Option<i64>,
        #[serde(rename = "timeoutMs", default, skip_serializing_if = "Option::is_none")]
        pub timeout_ms: Option<i64>,
        #[serde(rename = "maxBodyBytes", default, skip_serializing_if = "Option::is_none")]
        pub max_body_bytes: Option<i64>,
        #[serde(rename = "httpsReloadIntervalMs", default, skip_serializing_if = "Option::is_none")]
        pub https_reload_interval_ms: Option<i64>,
        #[serde(rename = "logLevel", default, skip_serializing_if = "Option::is_none")]
        pub log_level: Option<Answer200ClustersItemSettingsLogLevel>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authzen: Option<bool>,
        #[serde(rename = "authzenPdpIdentifier", default, skip_serializing_if = "Option::is_none")]
        pub authzen_pdp_identifier: Option<String>,
        #[serde(rename = "authzenForwardTimeoutMs", default, skip_serializing_if = "Option::is_none")]
        pub authzen_forward_timeout_ms: Option<i64>,
        #[serde(rename = "proxySessionRecheckMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_session_recheck_ms: Option<i64>,
        #[serde(rename = "proxySessionTtlMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_session_ttl_ms: Option<i64>,
        #[serde(rename = "proxyMaxSessions", default, skip_serializing_if = "Option::is_none")]
        pub proxy_max_sessions: Option<i64>,
        #[serde(rename = "proxyMaxAccounts", default, skip_serializing_if = "Option::is_none")]
        pub proxy_max_accounts: Option<i64>,
        #[serde(rename = "proxyJwksTtlMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_jwks_ttl_ms: Option<i64>,
        #[serde(rename = "proxyUpstreamInsecure", default, skip_serializing_if = "Option::is_none")]
        pub proxy_upstream_insecure: Option<bool>,
        #[serde(rename = "proxyRpAllowInsecure", default, skip_serializing_if = "Option::is_none")]
        pub proxy_rp_allow_insecure: Option<bool>,
        #[serde(rename = "proxySignalsPollMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_signals_poll_ms: Option<i64>,
        #[serde(rename = "proxySignalsStaleMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_signals_stale_ms: Option<i64>,
        #[serde(rename = "proxyStripCookies", default, skip_serializing_if = "Option::is_none")]
        pub proxy_strip_cookies: Option<String>,
        #[serde(rename = "auditEnabled", default, skip_serializing_if = "Option::is_none")]
        pub audit_enabled: Option<bool>,
        #[serde(rename = "auditIntervalMs", default, skip_serializing_if = "Option::is_none")]
        pub audit_interval_ms: Option<i64>,
        #[serde(rename = "auditBatch", default, skip_serializing_if = "Option::is_none")]
        pub audit_batch: Option<i64>,
        #[serde(rename = "auditBuffer", default, skip_serializing_if = "Option::is_none")]
        pub audit_buffer: Option<i64>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemListenerRowsItemSource {
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "service")]
        Service,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemListenerRowsItemProtocol {
        #[serde(rename = "http")]
        Http,
        #[serde(rename = "https")]
        Https,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemListenerRowsItemPurpose {
        #[serde(rename = "api")]
        Api,
        #[serde(rename = "proxy")]
        Proxy,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemListenerRowsItemDefinitionProtocol {
        #[serde(rename = "http")]
        Http,
        #[serde(rename = "https")]
        Https,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemListenerRowsItemDefinitionPurpose {
        #[serde(rename = "api")]
        Api,
        #[serde(rename = "proxy")]
        Proxy,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemListenerRowsItemDefinitionTuningMinVersion {
        #[serde(rename = "TLSv1")]
        TlSv1,
        #[serde(rename = "TLSv1.1")]
        TlSv11,
        #[serde(rename = "TLSv1.2")]
        TlSv12,
        #[serde(rename = "TLSv1.3")]
        TlSv13,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemListenerRowsItemDefinitionTuning {
        #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
        pub min_version: Option<Answer200ClustersItemListenerRowsItemDefinitionTuningMinVersion>,
        #[serde(rename = "disableTls12", default, skip_serializing_if = "Option::is_none")]
        pub disable_tls12: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ciphers: Option<String>,
        #[serde(rename = "tls13CipherSuites", default, skip_serializing_if = "Option::is_none")]
        pub tls13_cipher_suites: Option<String>,
        #[serde(rename = "pqcOnly", default, skip_serializing_if = "Option::is_none")]
        pub pqc_only: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<String>,
        #[serde(rename = "signatureAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub signature_algorithms: Option<String>,
        #[serde(rename = "trustAnchorsFile", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors_file: Option<String>,
        #[serde(rename = "trustIssuedClientCertificates", default, skip_serializing_if = "Option::is_none")]
        pub trust_issued_client_certificates: Option<bool>,
        #[serde(rename = "askClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub ask_client_certificate: Option<bool>,
        #[serde(rename = "requireClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub require_client_certificate: Option<bool>,
        #[serde(rename = "sessionTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub session_timeout_s: Option<i64>,
        #[serde(rename = "sessionCacheSize", default, skip_serializing_if = "Option::is_none")]
        pub session_cache_size: Option<i64>,
        #[serde(rename = "keepAliveTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub keep_alive_timeout_s: Option<i64>,
        #[serde(rename = "headersTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub headers_timeout_s: Option<i64>,
        #[serde(rename = "maxRequestsPerSocket", default, skip_serializing_if = "Option::is_none")]
        pub max_requests_per_socket: Option<i64>,
        #[serde(rename = "maxConnections", default, skip_serializing_if = "Option::is_none")]
        pub max_connections: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http2: Option<bool>,
        #[serde(rename = "http2MaxConcurrentStreams", default, skip_serializing_if = "Option::is_none")]
        pub http2_max_concurrent_streams: Option<i64>,
        #[serde(rename = "threadPoolMin", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_min: Option<i64>,
        #[serde(rename = "threadPoolMax", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_max: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemListenerRowsItemDefinition {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<Answer200ClustersItemListenerRowsItemDefinitionProtocol>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purpose: Option<Answer200ClustersItemListenerRowsItemDefinitionPurpose>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub address: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<i64>,
        #[serde(rename = "dnsNames", default, skip_serializing_if = "Option::is_none")]
        pub dns_names: Option<Vec<String>>,
        #[serde(rename = "ipAddresses", default, skip_serializing_if = "Option::is_none")]
        pub ip_addresses: Option<Vec<String>>,
        #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
        pub key_alg: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub renew: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tuning: Option<Answer200ClustersItemListenerRowsItemDefinitionTuning>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemListenerRowsItemReportedSource {
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "service")]
        Service,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemListenerRowsItemReportedProtocol {
        #[serde(rename = "http")]
        Http,
        #[serde(rename = "https")]
        Https,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemListenerRowsItemReportedPurpose {
        #[serde(rename = "api")]
        Api,
        #[serde(rename = "proxy")]
        Proxy,
        #[serde(rename = "crl")]
        Crl,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemListenerRowsItemReportedState {
        #[serde(rename = "listening")]
        Listening,
        #[serde(rename = "waiting")]
        Waiting,
        #[serde(rename = "failed")]
        Failed,
        #[serde(rename = "off")]
        Off,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemListenerRowsItemReportedReason {
        #[serde(rename = "none")]
        None,
        #[serde(rename = "address-in-use")]
        AddressInUse,
        #[serde(rename = "permission-denied")]
        PermissionDenied,
        #[serde(rename = "address-unavailable")]
        AddressUnavailable,
        #[serde(rename = "no-certificate")]
        NoCertificate,
        #[serde(rename = "certificate-refused")]
        CertificateRefused,
        #[serde(rename = "certificate-request-refused")]
        CertificateRequestRefused,
        #[serde(rename = "proxy-off")]
        ProxyOff,
        #[serde(rename = "http-off")]
        HttpOff,
        #[serde(rename = "not-configured")]
        NotConfigured,
        #[serde(rename = "crl-only")]
        CrlOnly,
        #[serde(rename = "other")]
        Other,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemListenerRowsItemReportedCertificate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
        #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
        pub serial_hex: Option<String>,
        #[serde(rename = "subjectAltName", default, skip_serializing_if = "Option::is_none")]
        pub subject_alt_name: Option<String>,
        #[serde(rename = "validFrom", default, skip_serializing_if = "Option::is_none")]
        pub valid_from: Option<String>,
        #[serde(rename = "validTo", default, skip_serializing_if = "Option::is_none")]
        pub valid_to: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fingerprint256: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemListenerRowsItemReportedStatsPool {
        pub min: i64,
        pub max: i64,
        pub current: i64,
        pub busy: i64,
        pub idle: i64,
        pub queued: i64,
        pub completed: i64,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemListenerRowsItemReportedStats {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub accepted: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub open: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refused: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http1: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http2: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub handshakes: Option<i64>,
        #[serde(rename = "handshakeFailures", default, skip_serializing_if = "Option::is_none")]
        pub handshake_failures: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pool: Option<Answer200ClustersItemListenerRowsItemReportedStatsPool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemListenerRowsItemReported {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200ClustersItemListenerRowsItemReportedSource>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<Answer200ClustersItemListenerRowsItemReportedProtocol>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purpose: Option<Answer200ClustersItemListenerRowsItemReportedPurpose>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub address: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<Answer200ClustersItemListenerRowsItemReportedState>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<Answer200ClustersItemListenerRowsItemReportedReason>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub renew: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub certificate: Option<Answer200ClustersItemListenerRowsItemReportedCertificate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub stats: Option<Answer200ClustersItemListenerRowsItemReportedStats>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemListenerRowsItemIssued {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
        pub serial_hex: Option<String>,
        #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
        pub not_before: Option<String>,
        #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
        pub not_after: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expired: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub thumbprint: Option<String>,
        #[serde(rename = "dnsNames", default, skip_serializing_if = "Option::is_none")]
        pub dns_names: Option<Vec<String>>,
        #[serde(rename = "ipAddresses", default, skip_serializing_if = "Option::is_none")]
        pub ip_addresses: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ClustersItemListenerRowsItemTuningMinVersion {
        #[serde(rename = "TLSv1")]
        TlSv1,
        #[serde(rename = "TLSv1.1")]
        TlSv11,
        #[serde(rename = "TLSv1.2")]
        TlSv12,
        #[serde(rename = "TLSv1.3")]
        TlSv13,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemListenerRowsItemTuning {
        #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
        pub min_version: Option<Answer200ClustersItemListenerRowsItemTuningMinVersion>,
        #[serde(rename = "disableTls12", default, skip_serializing_if = "Option::is_none")]
        pub disable_tls12: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ciphers: Option<String>,
        #[serde(rename = "tls13CipherSuites", default, skip_serializing_if = "Option::is_none")]
        pub tls13_cipher_suites: Option<String>,
        #[serde(rename = "pqcOnly", default, skip_serializing_if = "Option::is_none")]
        pub pqc_only: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<String>,
        #[serde(rename = "signatureAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub signature_algorithms: Option<String>,
        #[serde(rename = "trustAnchorsFile", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors_file: Option<String>,
        #[serde(rename = "trustIssuedClientCertificates", default, skip_serializing_if = "Option::is_none")]
        pub trust_issued_client_certificates: Option<bool>,
        #[serde(rename = "askClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub ask_client_certificate: Option<bool>,
        #[serde(rename = "requireClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub require_client_certificate: Option<bool>,
        #[serde(rename = "sessionTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub session_timeout_s: Option<i64>,
        #[serde(rename = "sessionCacheSize", default, skip_serializing_if = "Option::is_none")]
        pub session_cache_size: Option<i64>,
        #[serde(rename = "keepAliveTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub keep_alive_timeout_s: Option<i64>,
        #[serde(rename = "headersTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub headers_timeout_s: Option<i64>,
        #[serde(rename = "maxRequestsPerSocket", default, skip_serializing_if = "Option::is_none")]
        pub max_requests_per_socket: Option<i64>,
        #[serde(rename = "maxConnections", default, skip_serializing_if = "Option::is_none")]
        pub max_connections: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http2: Option<bool>,
        #[serde(rename = "http2MaxConcurrentStreams", default, skip_serializing_if = "Option::is_none")]
        pub http2_max_concurrent_streams: Option<i64>,
        #[serde(rename = "threadPoolMin", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_min: Option<i64>,
        #[serde(rename = "threadPoolMax", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_max: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemListenerRowsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200ClustersItemListenerRowsItemSource>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<Answer200ClustersItemListenerRowsItemProtocol>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purpose: Option<Answer200ClustersItemListenerRowsItemPurpose>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub env: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enable: Option<String>,
        #[serde(rename = "defaultPort", default, skip_serializing_if = "Option::is_none")]
        pub default_port: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub definition: Option<Answer200ClustersItemListenerRowsItemDefinition>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reported: Option<Answer200ClustersItemListenerRowsItemReported>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issued: Option<Answer200ClustersItemListenerRowsItemIssued>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tuning: Option<Answer200ClustersItemListenerRowsItemTuning>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItemMembersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub registered: Option<bool>,
        #[serde(rename = "publicBaseUrl", default, skip_serializing_if = "Option::is_none")]
        pub public_base_url: Option<String>,
        #[serde(rename = "notifyUrl", default, skip_serializing_if = "Option::is_none")]
        pub notify_url: Option<String>,
        /// The member's own listener addresses, by listener id: { address, port,
        /// names }.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub listeners: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "effectivePublicBaseUrl", default, skip_serializing_if = "Option::is_none")]
        pub effective_public_base_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub hostname: Option<String>,
        #[serde(rename = "lastSeen", default, skip_serializing_if = "Option::is_none")]
        pub last_seen: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub stale: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        /// Why a write of the cluster would refuse this member now (its callback,
        /// its listeners' clash, its addresses), with the code; null for none.
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub code: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub why: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClustersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cluster: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub proxy: Option<Answer200ClustersItemProxy>,
        #[serde(rename = "proxyProblem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub proxy_problem: Option<Option<String>>,
        #[serde(rename = "proxyRoutes", default, skip_serializing_if = "Option::is_none")]
        pub proxy_routes: Option<Vec<Answer200ClustersItemProxyRoutesItem_2>>,
        #[serde(rename = "proxyResourceBase", default, skip_serializing_if = "Option::is_none")]
        pub proxy_resource_base: Option<Answer200ClustersItemProxyResourceBase>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<Answer200ClustersItemSettings>,
        #[serde(rename = "settingsProblem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub settings_problem: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub listeners: Option<Option<Vec<serde_json::Value>>>,
        #[serde(rename = "listenersProblem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub listeners_problem: Option<Option<String>>,
        #[serde(rename = "listenerRows", default, skip_serializing_if = "Option::is_none")]
        pub listener_rows: Option<Vec<Answer200ClustersItemListenerRowsItem>>,
        #[serde(rename = "membersProblem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub members_problem: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub members: Option<Vec<Answer200ClustersItemMembersItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub cluster: Option<Option<String>>,
        #[serde(rename = "ownConfiguration", default, skip_serializing_if = "Option::is_none")]
        pub own_configuration: Option<bool>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200SettingsCatalogueSettingsItemType {
        #[serde(rename = "integer")]
        Integer,
        #[serde(rename = "boolean")]
        Boolean,
        #[serde(rename = "enum")]
        Enum,
        #[serde(rename = "text")]
        Text,
        #[serde(rename = "url")]
        Url,
        #[serde(rename = "origin")]
        Origin,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200SettingsCatalogueSettingsItemGroup {
        #[serde(rename = "registration")]
        Registration,
        #[serde(rename = "enforcement")]
        Enforcement,
        #[serde(rename = "sync")]
        Sync,
        #[serde(rename = "listener")]
        Listener,
        #[serde(rename = "logging")]
        Logging,
        #[serde(rename = "authzen")]
        Authzen,
        #[serde(rename = "proxy")]
        Proxy,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200SettingsCatalogueSettingsItemApplies {
        #[serde(rename = "now")]
        Now,
        #[serde(rename = "nextRound")]
        NextRound,
        #[serde(rename = "nextReload")]
        NextReload,
        #[serde(rename = "nextReconcile")]
        NextReconcile,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SettingsCatalogueSettingsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub env: Option<String>,
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<Answer200SettingsCatalogueSettingsItemType>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub group: Option<Answer200SettingsCatalogueSettingsItemGroup>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub default: Option<sts_model_base::unions::BoolOrIntegerOrString>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub min: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub max: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub values: Option<Vec<String>>,
        #[serde(rename = "maxLength", default, skip_serializing_if = "Option::is_none")]
        pub max_length: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub applies: Option<Answer200SettingsCatalogueSettingsItemApplies>,
        #[serde(rename = "refusedInProduct", default, skip_serializing_if = "Option::is_none")]
        pub refused_in_product: Option<bool>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200SettingsCatalogueBootstrapItemReason {
        #[serde(rename = "connect")]
        Connect,
        #[serde(rename = "bind")]
        Bind,
        #[serde(rename = "file")]
        File,
        #[serde(rename = "listeners")]
        Listeners,
        #[serde(rename = "narrowing")]
        Narrowing,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SettingsCatalogueBootstrapItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub env: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<Answer200SettingsCatalogueBootstrapItemReason>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub default: Option<String>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200SettingsCataloguePrecedenceItem {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SettingsCatalogue {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<Vec<Answer200SettingsCatalogueSettingsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub bootstrap: Option<Vec<Answer200SettingsCatalogueBootstrapItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub precedence: Option<Vec<Answer200SettingsCataloguePrecedenceItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ListenersCatalogueBootstrapItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purpose: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub env: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enable: Option<String>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ListenersCatalogueTuningDefaultsApiMinVersion {
        #[serde(rename = "TLSv1")]
        TlSv1,
        #[serde(rename = "TLSv1.1")]
        TlSv11,
        #[serde(rename = "TLSv1.2")]
        TlSv12,
        #[serde(rename = "TLSv1.3")]
        TlSv13,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ListenersCatalogueTuningDefaultsApi {
        #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
        pub min_version: Option<Answer200ListenersCatalogueTuningDefaultsApiMinVersion>,
        #[serde(rename = "disableTls12", default, skip_serializing_if = "Option::is_none")]
        pub disable_tls12: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ciphers: Option<String>,
        #[serde(rename = "tls13CipherSuites", default, skip_serializing_if = "Option::is_none")]
        pub tls13_cipher_suites: Option<String>,
        #[serde(rename = "pqcOnly", default, skip_serializing_if = "Option::is_none")]
        pub pqc_only: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<String>,
        #[serde(rename = "signatureAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub signature_algorithms: Option<String>,
        #[serde(rename = "trustAnchorsFile", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors_file: Option<String>,
        #[serde(rename = "trustIssuedClientCertificates", default, skip_serializing_if = "Option::is_none")]
        pub trust_issued_client_certificates: Option<bool>,
        #[serde(rename = "askClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub ask_client_certificate: Option<bool>,
        #[serde(rename = "requireClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub require_client_certificate: Option<bool>,
        #[serde(rename = "sessionTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub session_timeout_s: Option<i64>,
        #[serde(rename = "sessionCacheSize", default, skip_serializing_if = "Option::is_none")]
        pub session_cache_size: Option<i64>,
        #[serde(rename = "keepAliveTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub keep_alive_timeout_s: Option<i64>,
        #[serde(rename = "headersTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub headers_timeout_s: Option<i64>,
        #[serde(rename = "maxRequestsPerSocket", default, skip_serializing_if = "Option::is_none")]
        pub max_requests_per_socket: Option<i64>,
        #[serde(rename = "maxConnections", default, skip_serializing_if = "Option::is_none")]
        pub max_connections: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http2: Option<bool>,
        #[serde(rename = "http2MaxConcurrentStreams", default, skip_serializing_if = "Option::is_none")]
        pub http2_max_concurrent_streams: Option<i64>,
        #[serde(rename = "threadPoolMin", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_min: Option<i64>,
        #[serde(rename = "threadPoolMax", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_max: Option<i64>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ListenersCatalogueTuningDefaultsProxyMinVersion {
        #[serde(rename = "TLSv1")]
        TlSv1,
        #[serde(rename = "TLSv1.1")]
        TlSv11,
        #[serde(rename = "TLSv1.2")]
        TlSv12,
        #[serde(rename = "TLSv1.3")]
        TlSv13,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ListenersCatalogueTuningDefaultsProxy {
        #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
        pub min_version: Option<Answer200ListenersCatalogueTuningDefaultsProxyMinVersion>,
        #[serde(rename = "disableTls12", default, skip_serializing_if = "Option::is_none")]
        pub disable_tls12: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ciphers: Option<String>,
        #[serde(rename = "tls13CipherSuites", default, skip_serializing_if = "Option::is_none")]
        pub tls13_cipher_suites: Option<String>,
        #[serde(rename = "pqcOnly", default, skip_serializing_if = "Option::is_none")]
        pub pqc_only: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<String>,
        #[serde(rename = "signatureAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub signature_algorithms: Option<String>,
        #[serde(rename = "trustAnchorsFile", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors_file: Option<String>,
        #[serde(rename = "trustIssuedClientCertificates", default, skip_serializing_if = "Option::is_none")]
        pub trust_issued_client_certificates: Option<bool>,
        #[serde(rename = "askClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub ask_client_certificate: Option<bool>,
        #[serde(rename = "requireClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub require_client_certificate: Option<bool>,
        #[serde(rename = "sessionTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub session_timeout_s: Option<i64>,
        #[serde(rename = "sessionCacheSize", default, skip_serializing_if = "Option::is_none")]
        pub session_cache_size: Option<i64>,
        #[serde(rename = "keepAliveTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub keep_alive_timeout_s: Option<i64>,
        #[serde(rename = "headersTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub headers_timeout_s: Option<i64>,
        #[serde(rename = "maxRequestsPerSocket", default, skip_serializing_if = "Option::is_none")]
        pub max_requests_per_socket: Option<i64>,
        #[serde(rename = "maxConnections", default, skip_serializing_if = "Option::is_none")]
        pub max_connections: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http2: Option<bool>,
        #[serde(rename = "http2MaxConcurrentStreams", default, skip_serializing_if = "Option::is_none")]
        pub http2_max_concurrent_streams: Option<i64>,
        #[serde(rename = "threadPoolMin", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_min: Option<i64>,
        #[serde(rename = "threadPoolMax", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_max: Option<i64>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ListenersCatalogueTuningDefaultsCrlMinVersion {
        #[serde(rename = "TLSv1")]
        TlSv1,
        #[serde(rename = "TLSv1.1")]
        TlSv11,
        #[serde(rename = "TLSv1.2")]
        TlSv12,
        #[serde(rename = "TLSv1.3")]
        TlSv13,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ListenersCatalogueTuningDefaultsCrl {
        #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
        pub min_version: Option<Answer200ListenersCatalogueTuningDefaultsCrlMinVersion>,
        #[serde(rename = "disableTls12", default, skip_serializing_if = "Option::is_none")]
        pub disable_tls12: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ciphers: Option<String>,
        #[serde(rename = "tls13CipherSuites", default, skip_serializing_if = "Option::is_none")]
        pub tls13_cipher_suites: Option<String>,
        #[serde(rename = "pqcOnly", default, skip_serializing_if = "Option::is_none")]
        pub pqc_only: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<String>,
        #[serde(rename = "signatureAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub signature_algorithms: Option<String>,
        #[serde(rename = "trustAnchorsFile", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors_file: Option<String>,
        #[serde(rename = "trustIssuedClientCertificates", default, skip_serializing_if = "Option::is_none")]
        pub trust_issued_client_certificates: Option<bool>,
        #[serde(rename = "askClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub ask_client_certificate: Option<bool>,
        #[serde(rename = "requireClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub require_client_certificate: Option<bool>,
        #[serde(rename = "sessionTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub session_timeout_s: Option<i64>,
        #[serde(rename = "sessionCacheSize", default, skip_serializing_if = "Option::is_none")]
        pub session_cache_size: Option<i64>,
        #[serde(rename = "keepAliveTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub keep_alive_timeout_s: Option<i64>,
        #[serde(rename = "headersTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub headers_timeout_s: Option<i64>,
        #[serde(rename = "maxRequestsPerSocket", default, skip_serializing_if = "Option::is_none")]
        pub max_requests_per_socket: Option<i64>,
        #[serde(rename = "maxConnections", default, skip_serializing_if = "Option::is_none")]
        pub max_connections: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http2: Option<bool>,
        #[serde(rename = "http2MaxConcurrentStreams", default, skip_serializing_if = "Option::is_none")]
        pub http2_max_concurrent_streams: Option<i64>,
        #[serde(rename = "threadPoolMin", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_min: Option<i64>,
        #[serde(rename = "threadPoolMax", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_max: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ListenersCatalogueTuningDefaults {
        pub api: Answer200ListenersCatalogueTuningDefaultsApi,
        pub proxy: Answer200ListenersCatalogueTuningDefaultsProxy,
        pub crl: Answer200ListenersCatalogueTuningDefaultsCrl,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ListenersCatalogue {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub bootstrap: Option<Vec<Answer200ListenersCatalogueBootstrapItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocols: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purposes: Option<Vec<String>>,
        #[serde(rename = "keyAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub key_algorithms: Option<Vec<String>>,
        #[serde(rename = "defaultKeyAlg", default, skip_serializing_if = "Option::is_none")]
        pub default_key_alg: Option<String>,
        #[serde(rename = "maxListeners", default, skip_serializing_if = "Option::is_none")]
        pub max_listeners: Option<i64>,
        #[serde(rename = "plainHttpProxyAllowed", default, skip_serializing_if = "Option::is_none")]
        pub plain_http_proxy_allowed: Option<bool>,
        #[serde(rename = "minVersions", default, skip_serializing_if = "Option::is_none")]
        pub min_versions: Option<Vec<String>>,
        #[serde(rename = "tls13CipherSuites", default, skip_serializing_if = "Option::is_none")]
        pub tls13_cipher_suites: Option<Vec<String>>,
        #[serde(rename = "tuningDefaults", default, skip_serializing_if = "Option::is_none")]
        pub tuning_defaults: Option<Answer200ListenersCatalogueTuningDefaults>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ApplicationChoicesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RouteDetailRouteMatch {
        #[serde(rename = "prefix")]
        Prefix,
        #[serde(rename = "exact")]
        Exact,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RouteDetailRouteAuthorizationKind {
        #[serde(rename = "policy")]
        Policy,
        #[serde(rename = "simple")]
        Simple,
        #[serde(rename = "public")]
        Public,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RouteDetailRouteAuthorizationActionModel {
        #[serde(rename = "method")]
        Method,
        #[serde(rename = "crud")]
        Crud,
        #[serde(rename = "read-write")]
        ReadWrite,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailRouteAuthorization {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<Answer200RouteDetailRouteAuthorizationKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(rename = "actionModel", default, skip_serializing_if = "Option::is_none")]
        pub action_model: Option<Answer200RouteDetailRouteAuthorizationActionModel>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub roles: Option<serde_json::Map<String, serde_json::Value>>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RouteDetailRouteIdentityMode {
        #[serde(rename = "headers")]
        Headers,
        #[serde(rename = "saml")]
        Saml,
        #[serde(rename = "jwt")]
        Jwt,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RouteDetailRouteIdentityHeadersItemClaim {
        #[serde(rename = "sub")]
        Sub,
        #[serde(rename = "username")]
        Username,
        #[serde(rename = "email")]
        Email,
        #[serde(rename = "name")]
        Name,
        #[serde(rename = "given_name")]
        GivenName,
        #[serde(rename = "family_name")]
        FamilyName,
        #[serde(rename = "groups")]
        Groups,
        #[serde(rename = "mechanism")]
        Mechanism,
        #[serde(rename = "acr")]
        Acr,
        #[serde(rename = "amr")]
        Amr,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailRouteIdentityHeadersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claim: Option<Answer200RouteDetailRouteIdentityHeadersItemClaim>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailRouteIdentity {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<Answer200RouteDetailRouteIdentityMode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub headers: Option<Vec<Answer200RouteDetailRouteIdentityHeadersItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub separator: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailRoute {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        #[serde(rename = "match", default, skip_serializing_if = "Option::is_none")]
        pub match_: Option<Answer200RouteDetailRouteMatch>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub methods: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mechanisms: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorization: Option<Answer200RouteDetailRouteAuthorization>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identity: Option<Answer200RouteDetailRouteIdentity>,
        #[serde(rename = "forwardCredentials", default, skip_serializing_if = "Option::is_none")]
        pub forward_credentials: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signals: Option<bool>,
        #[serde(rename = "multipleAccounts", default, skip_serializing_if = "Option::is_none")]
        pub multiple_accounts: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailApplication {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub found: Option<bool>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RouteDetailServedByItemSource {
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "service")]
        Service,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RouteDetailServedByItemProtocol {
        #[serde(rename = "http")]
        Http,
        #[serde(rename = "https")]
        Https,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailServedByItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200RouteDetailServedByItemSource>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<Answer200RouteDetailServedByItemProtocol>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub state: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub reason: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailAuthorizationPolicy {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub found: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub generated: Option<bool>,
        #[serde(rename = "generatedFor", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub generated_for: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub withheld: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub problem: Option<Option<String>>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RouteDetailAuthorizationDefaultSource {
        #[serde(rename = "publicBaseUrl")]
        PublicBaseUrl,
        #[serde(rename = "listener")]
        Listener,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailAuthorizationApplicationUrl {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attribute: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mismatch: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailAuthorization {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<Answer200RouteDetailAuthorizationPolicy>,
        #[serde(rename = "defaultResource", default, skip_serializing_if = "Option::is_none")]
        pub default_resource: Option<String>,
        #[serde(rename = "defaultSource", default, skip_serializing_if = "Option::is_none")]
        pub default_source: Option<Answer200RouteDetailAuthorizationDefaultSource>,
        #[serde(rename = "applicationUrl", default, skip_serializing_if = "Option::is_none")]
        pub application_url: Option<Answer200RouteDetailAuthorizationApplicationUrl>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetail {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub found: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub route: Option<Option<Answer200RouteDetailRoute>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub position: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub count: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub usable: Option<Option<bool>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub why: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<Answer200RouteDetailApplication>,
        #[serde(rename = "servedBy", default, skip_serializing_if = "Option::is_none")]
        pub served_by: Option<Vec<Answer200RouteDetailServedByItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorization: Option<Answer200RouteDetailAuthorization>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub xacml: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub clusters: Option<Vec<Answer200ClustersItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub peps: Option<Vec<Answer200PepsItem>>,
        #[serde(rename = "settingsCatalogue", default, skip_serializing_if = "Option::is_none")]
        pub settings_catalogue: Option<Answer200SettingsCatalogue>,
        #[serde(rename = "listenersCatalogue", default, skip_serializing_if = "Option::is_none")]
        pub listeners_catalogue: Option<Answer200ListenersCatalogue>,
        #[serde(rename = "applicationChoices", default, skip_serializing_if = "Option::is_none")]
        pub application_choices: Option<Vec<Answer200ApplicationChoicesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cluster: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub found: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub route: Option<String>,
        #[serde(rename = "routeDetail", default, skip_serializing_if = "Option::is_none")]
        pub route_detail: Option<Answer200RouteDetail>,
    }
}

/// The REMOTE Policy Enforcement Points that pull this repository, and whether
/// they are deciding with the same policy this service holds
pub mod get_xacml_peps {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/xacml/peps";
    pub const OPERATION_ID: &str = "getXacmlPeps";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub route: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepAuthentication {
        #[serde(rename = "certificate")]
        Certificate,
        #[serde(rename = "token")]
        Token,
        #[serde(rename = "either")]
        Either,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200NotifyTransport {
        #[serde(rename = "allowHttp", default, skip_serializing_if = "Option::is_none")]
        pub allow_http: Option<bool>,
        #[serde(rename = "skipTlsVerificationSet", default, skip_serializing_if = "Option::is_none")]
        pub skip_tls_verification_set: Option<bool>,
        #[serde(rename = "skipTlsVerification", default, skip_serializing_if = "Option::is_none")]
        pub skip_tls_verification: Option<bool>,
        #[serde(rename = "caFile", default, skip_serializing_if = "Option::is_none")]
        pub ca_file: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Notify {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub on: Option<bool>,
        #[serde(rename = "allowedHosts", default, skip_serializing_if = "Option::is_none")]
        pub allowed_hosts: Option<Vec<String>>,
        #[serde(rename = "timeoutMs", default, skip_serializing_if = "Option::is_none")]
        pub timeout_ms: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub transport: Option<Answer200NotifyTransport>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemListenerCertificate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
        pub serial_hex: Option<String>,
        #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
        pub not_before: Option<String>,
        #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
        pub not_after: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expired: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub thumbprint: Option<String>,
        #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
        pub key_alg: Option<String>,
        #[serde(rename = "signatureAlg", default, skip_serializing_if = "Option::is_none")]
        pub signature_alg: Option<String>,
        #[serde(rename = "dnsNames", default, skip_serializing_if = "Option::is_none")]
        pub dns_names: Option<Vec<String>>,
        #[serde(rename = "ipAddresses", default, skip_serializing_if = "Option::is_none")]
        pub ip_addresses: Option<Vec<String>>,
        #[serde(rename = "issuedAt", default, skip_serializing_if = "Option::is_none")]
        pub issued_at: Option<String>,
        #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
        pub certificate_pem: Option<String>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemProxyRoutesItemMatch {
        #[serde(rename = "prefix")]
        Prefix,
        #[serde(rename = "exact")]
        Exact,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemProxyRoutesItemAuthorizationKind {
        #[serde(rename = "policy")]
        Policy,
        #[serde(rename = "simple")]
        Simple,
        #[serde(rename = "public")]
        Public,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemProxyRoutesItemAuthorizationActionModel {
        #[serde(rename = "method")]
        Method,
        #[serde(rename = "crud")]
        Crud,
        #[serde(rename = "read-write")]
        ReadWrite,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemProxyRoutesItemAuthorization {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<Answer200PepsItemProxyRoutesItemAuthorizationKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(rename = "actionModel", default, skip_serializing_if = "Option::is_none")]
        pub action_model: Option<Answer200PepsItemProxyRoutesItemAuthorizationActionModel>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub roles: Option<serde_json::Map<String, serde_json::Value>>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemProxyRoutesItemIdentityMode {
        #[serde(rename = "headers")]
        Headers,
        #[serde(rename = "saml")]
        Saml,
        #[serde(rename = "jwt")]
        Jwt,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemProxyRoutesItemIdentityHeadersItemClaim {
        #[serde(rename = "sub")]
        Sub,
        #[serde(rename = "username")]
        Username,
        #[serde(rename = "email")]
        Email,
        #[serde(rename = "name")]
        Name,
        #[serde(rename = "given_name")]
        GivenName,
        #[serde(rename = "family_name")]
        FamilyName,
        #[serde(rename = "groups")]
        Groups,
        #[serde(rename = "mechanism")]
        Mechanism,
        #[serde(rename = "acr")]
        Acr,
        #[serde(rename = "amr")]
        Amr,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemProxyRoutesItemIdentityHeadersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claim: Option<Answer200PepsItemProxyRoutesItemIdentityHeadersItemClaim>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemProxyRoutesItemIdentity {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<Answer200PepsItemProxyRoutesItemIdentityMode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub headers: Option<Vec<Answer200PepsItemProxyRoutesItemIdentityHeadersItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub separator: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemProxyRoutesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        #[serde(rename = "match", default, skip_serializing_if = "Option::is_none")]
        pub match_: Option<Answer200PepsItemProxyRoutesItemMatch>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub methods: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mechanisms: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorization: Option<Answer200PepsItemProxyRoutesItemAuthorization>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identity: Option<Answer200PepsItemProxyRoutesItemIdentity>,
        #[serde(rename = "forwardCredentials", default, skip_serializing_if = "Option::is_none")]
        pub forward_credentials: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signals: Option<bool>,
        #[serde(rename = "multipleAccounts", default, skip_serializing_if = "Option::is_none")]
        pub multiple_accounts: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemProxy {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub upstream: Option<String>,
        #[serde(rename = "publicBaseUrl", default, skip_serializing_if = "Option::is_none")]
        pub public_base_url: Option<String>,
        #[serde(rename = "upstreamTimeoutMs", default, skip_serializing_if = "Option::is_none")]
        pub upstream_timeout_ms: Option<i64>,
        #[serde(rename = "maxBodyBytes", default, skip_serializing_if = "Option::is_none")]
        pub max_body_bytes: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub routes: Option<Vec<Answer200PepsItemProxyRoutesItem>>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemProxyRoutesItem_2Authorization {
        #[serde(rename = "policy")]
        Policy,
        #[serde(rename = "simple")]
        Simple,
        #[serde(rename = "public")]
        Public,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemProxyRoutesItem_2 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub route: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub usable: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub why: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorization: Option<Answer200PepsItemProxyRoutesItem_2Authorization>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<String>,
        #[serde(rename = "policyProblem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub policy_problem: Option<Option<String>>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemProxyResourceBaseSource {
        #[serde(rename = "publicBaseUrl")]
        PublicBaseUrl,
        #[serde(rename = "listener")]
        Listener,
    }

    /// Where a simple or public route with no resource of its own is sent from
    /// (#1760): the proxy's public base URL, else the PEP's HTTPS proxy listener as
    /// https://<hostname>:<port>; the route's path follows it.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemProxyResourceBase {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub base: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemProxyResourceBaseSource>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSignalsLibrarySessions {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub held: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub max: Option<i64>,
        #[serde(rename = "ttlSec", default, skip_serializing_if = "Option::is_none")]
        pub ttl_sec: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evicted: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expired: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSignalsStreamsItem {
        #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none")]
        pub client_id: Option<String>,
        #[serde(rename = "streamId", default, skip_serializing_if = "Option::is_none")]
        pub stream_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub running: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub healthy: Option<bool>,
        #[serde(rename = "startedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub started_at: Option<Option<String>>,
        #[serde(rename = "lastPollAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_poll_at: Option<Option<String>>,
        #[serde(rename = "lastSuccessAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_success_at: Option<Option<String>>,
        #[serde(rename = "consecutiveFailures", default, skip_serializing_if = "Option::is_none")]
        pub consecutive_failures: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub polls: Option<i64>,
        #[serde(rename = "failedPolls", default, skip_serializing_if = "Option::is_none")]
        pub failed_polls: Option<i64>,
        #[serde(rename = "setsAccepted", default, skip_serializing_if = "Option::is_none")]
        pub sets_accepted: Option<i64>,
        #[serde(rename = "setsRefused", default, skip_serializing_if = "Option::is_none")]
        pub sets_refused: Option<i64>,
        #[serde(rename = "sessionsEnded", default, skip_serializing_if = "Option::is_none")]
        pub sessions_ended: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub routes: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub applications: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSignals {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub receivers: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub healthy: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub stale: Option<i64>,
        #[serde(rename = "staleAfterMs", default, skip_serializing_if = "Option::is_none")]
        pub stale_after_ms: Option<i64>,
        #[serde(rename = "pollIntervalMs", default, skip_serializing_if = "Option::is_none")]
        pub poll_interval_ms: Option<i64>,
        #[serde(rename = "oldestSuccessAgeMs", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub oldest_success_age_ms: Option<Option<i64>>,
        #[serde(rename = "mostConsecutiveFailures", default, skip_serializing_if = "Option::is_none")]
        pub most_consecutive_failures: Option<i64>,
        #[serde(rename = "setsAccepted", default, skip_serializing_if = "Option::is_none")]
        pub sets_accepted: Option<i64>,
        #[serde(rename = "setsRefused", default, skip_serializing_if = "Option::is_none")]
        pub sets_refused: Option<i64>,
        #[serde(rename = "sessionsEnded", default, skip_serializing_if = "Option::is_none")]
        pub sessions_ended: Option<i64>,
        #[serde(rename = "librarySessions", default, skip_serializing_if = "Option::is_none")]
        pub library_sessions: Option<Answer200PepsItemSignalsLibrarySessions>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub streams: Option<Vec<Answer200PepsItemSignalsStreamsItem>>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsBias {
        #[serde(rename = "deny-biased")]
        DenyBiased,
        #[serde(rename = "permit-biased")]
        PermitBiased,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsLogLevel {
        #[serde(rename = "trace")]
        Trace,
        #[serde(rename = "debug")]
        Debug,
        #[serde(rename = "info")]
        Info,
        #[serde(rename = "warn")]
        Warn,
        #[serde(rename = "error")]
        Error,
        #[serde(rename = "fatal")]
        Fatal,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettings {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(rename = "notifyUrl", default, skip_serializing_if = "Option::is_none")]
        pub notify_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub bias: Option<Answer200PepsItemSettingsBias>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pip: Option<bool>,
        #[serde(rename = "pollIntervalMs", default, skip_serializing_if = "Option::is_none")]
        pub poll_interval_ms: Option<i64>,
        #[serde(rename = "heartbeatIntervalMs", default, skip_serializing_if = "Option::is_none")]
        pub heartbeat_interval_ms: Option<i64>,
        #[serde(rename = "backoffMaxMs", default, skip_serializing_if = "Option::is_none")]
        pub backoff_max_ms: Option<i64>,
        #[serde(rename = "timeoutMs", default, skip_serializing_if = "Option::is_none")]
        pub timeout_ms: Option<i64>,
        #[serde(rename = "maxBodyBytes", default, skip_serializing_if = "Option::is_none")]
        pub max_body_bytes: Option<i64>,
        #[serde(rename = "httpsReloadIntervalMs", default, skip_serializing_if = "Option::is_none")]
        pub https_reload_interval_ms: Option<i64>,
        #[serde(rename = "logLevel", default, skip_serializing_if = "Option::is_none")]
        pub log_level: Option<Answer200PepsItemSettingsLogLevel>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authzen: Option<bool>,
        #[serde(rename = "authzenPdpIdentifier", default, skip_serializing_if = "Option::is_none")]
        pub authzen_pdp_identifier: Option<String>,
        #[serde(rename = "authzenForwardTimeoutMs", default, skip_serializing_if = "Option::is_none")]
        pub authzen_forward_timeout_ms: Option<i64>,
        #[serde(rename = "proxySessionRecheckMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_session_recheck_ms: Option<i64>,
        #[serde(rename = "proxySessionTtlMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_session_ttl_ms: Option<i64>,
        #[serde(rename = "proxyMaxSessions", default, skip_serializing_if = "Option::is_none")]
        pub proxy_max_sessions: Option<i64>,
        #[serde(rename = "proxyMaxAccounts", default, skip_serializing_if = "Option::is_none")]
        pub proxy_max_accounts: Option<i64>,
        #[serde(rename = "proxyJwksTtlMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_jwks_ttl_ms: Option<i64>,
        #[serde(rename = "proxyUpstreamInsecure", default, skip_serializing_if = "Option::is_none")]
        pub proxy_upstream_insecure: Option<bool>,
        #[serde(rename = "proxyRpAllowInsecure", default, skip_serializing_if = "Option::is_none")]
        pub proxy_rp_allow_insecure: Option<bool>,
        #[serde(rename = "proxySignalsPollMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_signals_poll_ms: Option<i64>,
        #[serde(rename = "proxySignalsStaleMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_signals_stale_ms: Option<i64>,
        #[serde(rename = "proxyStripCookies", default, skip_serializing_if = "Option::is_none")]
        pub proxy_strip_cookies: Option<String>,
        #[serde(rename = "auditEnabled", default, skip_serializing_if = "Option::is_none")]
        pub audit_enabled: Option<bool>,
        #[serde(rename = "auditIntervalMs", default, skip_serializing_if = "Option::is_none")]
        pub audit_interval_ms: Option<i64>,
        #[serde(rename = "auditBatch", default, skip_serializing_if = "Option::is_none")]
        pub audit_batch: Option<i64>,
        #[serde(rename = "auditBuffer", default, skip_serializing_if = "Option::is_none")]
        pub audit_buffer: Option<i64>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesDescriptionSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesDescription {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesDescriptionSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesResourceSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesResource {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesResourceSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesNotifyUrlSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "derived")]
        Derived,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesNotifyUrl {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesNotifyUrlSource>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rejected: Option<bool>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesBiasValue {
        #[serde(rename = "deny-biased")]
        DenyBiased,
        #[serde(rename = "permit-biased")]
        PermitBiased,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesBiasSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesBias {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<Answer200PepsItemSettingsInUseValuesBiasValue>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesBiasSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesPipSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesPip {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesPipSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesPollIntervalMsSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesPollIntervalMs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesPollIntervalMsSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesHeartbeatIntervalMsSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesHeartbeatIntervalMs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesHeartbeatIntervalMsSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesBackoffMaxMsSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesBackoffMaxMs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesBackoffMaxMsSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesTimeoutMsSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesTimeoutMs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesTimeoutMsSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesMaxBodyBytesSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesMaxBodyBytes {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesMaxBodyBytesSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesHttpsReloadIntervalMsSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesHttpsReloadIntervalMs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesHttpsReloadIntervalMsSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesLogLevelValue {
        #[serde(rename = "trace")]
        Trace,
        #[serde(rename = "debug")]
        Debug,
        #[serde(rename = "info")]
        Info,
        #[serde(rename = "warn")]
        Warn,
        #[serde(rename = "error")]
        Error,
        #[serde(rename = "fatal")]
        Fatal,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesLogLevelSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesLogLevel {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<Answer200PepsItemSettingsInUseValuesLogLevelValue>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesLogLevelSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesAuthzenSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesAuthzen {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesAuthzenSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesAuthzenPdpIdentifierSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesAuthzenPdpIdentifier {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesAuthzenPdpIdentifierSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesAuthzenForwardTimeoutMsSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesAuthzenForwardTimeoutMs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesAuthzenForwardTimeoutMsSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesProxySessionRecheckMsSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesProxySessionRecheckMs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesProxySessionRecheckMsSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesProxySessionTtlMsSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesProxySessionTtlMs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesProxySessionTtlMsSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesProxyMaxSessionsSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesProxyMaxSessions {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesProxyMaxSessionsSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesProxyMaxAccountsSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesProxyMaxAccounts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesProxyMaxAccountsSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesProxyJwksTtlMsSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesProxyJwksTtlMs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesProxyJwksTtlMsSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesProxyUpstreamInsecureSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesProxyUpstreamInsecure {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesProxyUpstreamInsecureSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesProxyRpAllowInsecureSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesProxyRpAllowInsecure {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesProxyRpAllowInsecureSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesProxySignalsPollMsSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesProxySignalsPollMs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesProxySignalsPollMsSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesProxySignalsStaleMsSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesProxySignalsStaleMs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesProxySignalsStaleMsSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesProxyStripCookiesSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesProxyStripCookies {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesProxyStripCookiesSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesAuditEnabledSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesAuditEnabled {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesAuditEnabledSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesAuditIntervalMsSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesAuditIntervalMs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesAuditIntervalMsSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesAuditBatchSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesAuditBatch {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesAuditBatchSource>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemSettingsInUseValuesAuditBufferSource {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValuesAuditBuffer {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemSettingsInUseValuesAuditBufferSource>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUseValues {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<Answer200PepsItemSettingsInUseValuesDescription>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<Answer200PepsItemSettingsInUseValuesResource>,
        #[serde(rename = "notifyUrl", default, skip_serializing_if = "Option::is_none")]
        pub notify_url: Option<Answer200PepsItemSettingsInUseValuesNotifyUrl>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub bias: Option<Answer200PepsItemSettingsInUseValuesBias>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pip: Option<Answer200PepsItemSettingsInUseValuesPip>,
        #[serde(rename = "pollIntervalMs", default, skip_serializing_if = "Option::is_none")]
        pub poll_interval_ms: Option<Answer200PepsItemSettingsInUseValuesPollIntervalMs>,
        #[serde(rename = "heartbeatIntervalMs", default, skip_serializing_if = "Option::is_none")]
        pub heartbeat_interval_ms: Option<Answer200PepsItemSettingsInUseValuesHeartbeatIntervalMs>,
        #[serde(rename = "backoffMaxMs", default, skip_serializing_if = "Option::is_none")]
        pub backoff_max_ms: Option<Answer200PepsItemSettingsInUseValuesBackoffMaxMs>,
        #[serde(rename = "timeoutMs", default, skip_serializing_if = "Option::is_none")]
        pub timeout_ms: Option<Answer200PepsItemSettingsInUseValuesTimeoutMs>,
        #[serde(rename = "maxBodyBytes", default, skip_serializing_if = "Option::is_none")]
        pub max_body_bytes: Option<Answer200PepsItemSettingsInUseValuesMaxBodyBytes>,
        #[serde(rename = "httpsReloadIntervalMs", default, skip_serializing_if = "Option::is_none")]
        pub https_reload_interval_ms: Option<Answer200PepsItemSettingsInUseValuesHttpsReloadIntervalMs>,
        #[serde(rename = "logLevel", default, skip_serializing_if = "Option::is_none")]
        pub log_level: Option<Answer200PepsItemSettingsInUseValuesLogLevel>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authzen: Option<Answer200PepsItemSettingsInUseValuesAuthzen>,
        #[serde(rename = "authzenPdpIdentifier", default, skip_serializing_if = "Option::is_none")]
        pub authzen_pdp_identifier: Option<Answer200PepsItemSettingsInUseValuesAuthzenPdpIdentifier>,
        #[serde(rename = "authzenForwardTimeoutMs", default, skip_serializing_if = "Option::is_none")]
        pub authzen_forward_timeout_ms: Option<Answer200PepsItemSettingsInUseValuesAuthzenForwardTimeoutMs>,
        #[serde(rename = "proxySessionRecheckMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_session_recheck_ms: Option<Answer200PepsItemSettingsInUseValuesProxySessionRecheckMs>,
        #[serde(rename = "proxySessionTtlMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_session_ttl_ms: Option<Answer200PepsItemSettingsInUseValuesProxySessionTtlMs>,
        #[serde(rename = "proxyMaxSessions", default, skip_serializing_if = "Option::is_none")]
        pub proxy_max_sessions: Option<Answer200PepsItemSettingsInUseValuesProxyMaxSessions>,
        #[serde(rename = "proxyMaxAccounts", default, skip_serializing_if = "Option::is_none")]
        pub proxy_max_accounts: Option<Answer200PepsItemSettingsInUseValuesProxyMaxAccounts>,
        #[serde(rename = "proxyJwksTtlMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_jwks_ttl_ms: Option<Answer200PepsItemSettingsInUseValuesProxyJwksTtlMs>,
        #[serde(rename = "proxyUpstreamInsecure", default, skip_serializing_if = "Option::is_none")]
        pub proxy_upstream_insecure: Option<Answer200PepsItemSettingsInUseValuesProxyUpstreamInsecure>,
        #[serde(rename = "proxyRpAllowInsecure", default, skip_serializing_if = "Option::is_none")]
        pub proxy_rp_allow_insecure: Option<Answer200PepsItemSettingsInUseValuesProxyRpAllowInsecure>,
        #[serde(rename = "proxySignalsPollMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_signals_poll_ms: Option<Answer200PepsItemSettingsInUseValuesProxySignalsPollMs>,
        #[serde(rename = "proxySignalsStaleMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_signals_stale_ms: Option<Answer200PepsItemSettingsInUseValuesProxySignalsStaleMs>,
        #[serde(rename = "proxyStripCookies", default, skip_serializing_if = "Option::is_none")]
        pub proxy_strip_cookies: Option<Answer200PepsItemSettingsInUseValuesProxyStripCookies>,
        #[serde(rename = "auditEnabled", default, skip_serializing_if = "Option::is_none")]
        pub audit_enabled: Option<Answer200PepsItemSettingsInUseValuesAuditEnabled>,
        #[serde(rename = "auditIntervalMs", default, skip_serializing_if = "Option::is_none")]
        pub audit_interval_ms: Option<Answer200PepsItemSettingsInUseValuesAuditIntervalMs>,
        #[serde(rename = "auditBatch", default, skip_serializing_if = "Option::is_none")]
        pub audit_batch: Option<Answer200PepsItemSettingsInUseValuesAuditBatch>,
        #[serde(rename = "auditBuffer", default, skip_serializing_if = "Option::is_none")]
        pub audit_buffer: Option<Answer200PepsItemSettingsInUseValuesAuditBuffer>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemSettingsInUse {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub values: Option<Answer200PepsItemSettingsInUseValues>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemListenersInUseListenersItemSource {
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "service")]
        Service,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemListenersInUseListenersItemProtocol {
        #[serde(rename = "http")]
        Http,
        #[serde(rename = "https")]
        Https,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemListenersInUseListenersItemPurpose {
        #[serde(rename = "api")]
        Api,
        #[serde(rename = "proxy")]
        Proxy,
        #[serde(rename = "crl")]
        Crl,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemListenersInUseListenersItemState {
        #[serde(rename = "listening")]
        Listening,
        #[serde(rename = "waiting")]
        Waiting,
        #[serde(rename = "failed")]
        Failed,
        #[serde(rename = "off")]
        Off,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemListenersInUseListenersItemReason {
        #[serde(rename = "none")]
        None,
        #[serde(rename = "address-in-use")]
        AddressInUse,
        #[serde(rename = "permission-denied")]
        PermissionDenied,
        #[serde(rename = "address-unavailable")]
        AddressUnavailable,
        #[serde(rename = "no-certificate")]
        NoCertificate,
        #[serde(rename = "certificate-refused")]
        CertificateRefused,
        #[serde(rename = "certificate-request-refused")]
        CertificateRequestRefused,
        #[serde(rename = "proxy-off")]
        ProxyOff,
        #[serde(rename = "http-off")]
        HttpOff,
        #[serde(rename = "not-configured")]
        NotConfigured,
        #[serde(rename = "crl-only")]
        CrlOnly,
        #[serde(rename = "other")]
        Other,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemListenersInUseListenersItemCertificate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
        #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
        pub serial_hex: Option<String>,
        #[serde(rename = "subjectAltName", default, skip_serializing_if = "Option::is_none")]
        pub subject_alt_name: Option<String>,
        #[serde(rename = "validFrom", default, skip_serializing_if = "Option::is_none")]
        pub valid_from: Option<String>,
        #[serde(rename = "validTo", default, skip_serializing_if = "Option::is_none")]
        pub valid_to: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fingerprint256: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemListenersInUseListenersItemStatsPool {
        pub min: i64,
        pub max: i64,
        pub current: i64,
        pub busy: i64,
        pub idle: i64,
        pub queued: i64,
        pub completed: i64,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemListenersInUseListenersItemStats {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub accepted: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub open: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refused: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http1: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http2: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub handshakes: Option<i64>,
        #[serde(rename = "handshakeFailures", default, skip_serializing_if = "Option::is_none")]
        pub handshake_failures: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pool: Option<Answer200PepsItemListenersInUseListenersItemStatsPool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemListenersInUseListenersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemListenersInUseListenersItemSource>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<Answer200PepsItemListenersInUseListenersItemProtocol>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purpose: Option<Answer200PepsItemListenersInUseListenersItemPurpose>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub address: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<Answer200PepsItemListenersInUseListenersItemState>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<Answer200PepsItemListenersInUseListenersItemReason>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub renew: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub certificate: Option<Answer200PepsItemListenersInUseListenersItemCertificate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub stats: Option<Answer200PepsItemListenersInUseListenersItemStats>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemListenersInUseMemory {
        #[serde(rename = "rssBytes", default, skip_serializing_if = "Option::is_none")]
        pub rss_bytes: Option<i64>,
        #[serde(rename = "virtualBytes", default, skip_serializing_if = "Option::is_none")]
        pub virtual_bytes: Option<i64>,
        #[serde(rename = "dataBytes", default, skip_serializing_if = "Option::is_none")]
        pub data_bytes: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub threads: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemListenersInUsePathsItem {
        pub method: String,
        pub path: String,
        pub count: i64,
        pub refused: i64,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemListenersInUse {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub listeners: Option<Vec<Answer200PepsItemListenersInUseListenersItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub memory: Option<Answer200PepsItemListenersInUseMemory>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paths: Option<Vec<Answer200PepsItemListenersInUsePathsItem>>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemListenerRowsItemSource {
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "service")]
        Service,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemListenerRowsItemProtocol {
        #[serde(rename = "http")]
        Http,
        #[serde(rename = "https")]
        Https,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemListenerRowsItemPurpose {
        #[serde(rename = "api")]
        Api,
        #[serde(rename = "proxy")]
        Proxy,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemListenerRowsItemDefinitionProtocol {
        #[serde(rename = "http")]
        Http,
        #[serde(rename = "https")]
        Https,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemListenerRowsItemDefinitionPurpose {
        #[serde(rename = "api")]
        Api,
        #[serde(rename = "proxy")]
        Proxy,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemListenerRowsItemDefinitionTuningMinVersion {
        #[serde(rename = "TLSv1")]
        TlSv1,
        #[serde(rename = "TLSv1.1")]
        TlSv11,
        #[serde(rename = "TLSv1.2")]
        TlSv12,
        #[serde(rename = "TLSv1.3")]
        TlSv13,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemListenerRowsItemDefinitionTuning {
        #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
        pub min_version: Option<Answer200PepsItemListenerRowsItemDefinitionTuningMinVersion>,
        #[serde(rename = "disableTls12", default, skip_serializing_if = "Option::is_none")]
        pub disable_tls12: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ciphers: Option<String>,
        #[serde(rename = "tls13CipherSuites", default, skip_serializing_if = "Option::is_none")]
        pub tls13_cipher_suites: Option<String>,
        #[serde(rename = "pqcOnly", default, skip_serializing_if = "Option::is_none")]
        pub pqc_only: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<String>,
        #[serde(rename = "signatureAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub signature_algorithms: Option<String>,
        #[serde(rename = "trustAnchorsFile", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors_file: Option<String>,
        #[serde(rename = "trustIssuedClientCertificates", default, skip_serializing_if = "Option::is_none")]
        pub trust_issued_client_certificates: Option<bool>,
        #[serde(rename = "askClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub ask_client_certificate: Option<bool>,
        #[serde(rename = "requireClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub require_client_certificate: Option<bool>,
        #[serde(rename = "sessionTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub session_timeout_s: Option<i64>,
        #[serde(rename = "sessionCacheSize", default, skip_serializing_if = "Option::is_none")]
        pub session_cache_size: Option<i64>,
        #[serde(rename = "keepAliveTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub keep_alive_timeout_s: Option<i64>,
        #[serde(rename = "headersTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub headers_timeout_s: Option<i64>,
        #[serde(rename = "maxRequestsPerSocket", default, skip_serializing_if = "Option::is_none")]
        pub max_requests_per_socket: Option<i64>,
        #[serde(rename = "maxConnections", default, skip_serializing_if = "Option::is_none")]
        pub max_connections: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http2: Option<bool>,
        #[serde(rename = "http2MaxConcurrentStreams", default, skip_serializing_if = "Option::is_none")]
        pub http2_max_concurrent_streams: Option<i64>,
        #[serde(rename = "threadPoolMin", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_min: Option<i64>,
        #[serde(rename = "threadPoolMax", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_max: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemListenerRowsItemDefinition {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<Answer200PepsItemListenerRowsItemDefinitionProtocol>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purpose: Option<Answer200PepsItemListenerRowsItemDefinitionPurpose>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub address: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<i64>,
        #[serde(rename = "dnsNames", default, skip_serializing_if = "Option::is_none")]
        pub dns_names: Option<Vec<String>>,
        #[serde(rename = "ipAddresses", default, skip_serializing_if = "Option::is_none")]
        pub ip_addresses: Option<Vec<String>>,
        #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
        pub key_alg: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub renew: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tuning: Option<Answer200PepsItemListenerRowsItemDefinitionTuning>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemListenerRowsItemReportedSource {
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "service")]
        Service,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemListenerRowsItemReportedProtocol {
        #[serde(rename = "http")]
        Http,
        #[serde(rename = "https")]
        Https,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemListenerRowsItemReportedPurpose {
        #[serde(rename = "api")]
        Api,
        #[serde(rename = "proxy")]
        Proxy,
        #[serde(rename = "crl")]
        Crl,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemListenerRowsItemReportedState {
        #[serde(rename = "listening")]
        Listening,
        #[serde(rename = "waiting")]
        Waiting,
        #[serde(rename = "failed")]
        Failed,
        #[serde(rename = "off")]
        Off,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemListenerRowsItemReportedReason {
        #[serde(rename = "none")]
        None,
        #[serde(rename = "address-in-use")]
        AddressInUse,
        #[serde(rename = "permission-denied")]
        PermissionDenied,
        #[serde(rename = "address-unavailable")]
        AddressUnavailable,
        #[serde(rename = "no-certificate")]
        NoCertificate,
        #[serde(rename = "certificate-refused")]
        CertificateRefused,
        #[serde(rename = "certificate-request-refused")]
        CertificateRequestRefused,
        #[serde(rename = "proxy-off")]
        ProxyOff,
        #[serde(rename = "http-off")]
        HttpOff,
        #[serde(rename = "not-configured")]
        NotConfigured,
        #[serde(rename = "crl-only")]
        CrlOnly,
        #[serde(rename = "other")]
        Other,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemListenerRowsItemReportedCertificate {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
        #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
        pub serial_hex: Option<String>,
        #[serde(rename = "subjectAltName", default, skip_serializing_if = "Option::is_none")]
        pub subject_alt_name: Option<String>,
        #[serde(rename = "validFrom", default, skip_serializing_if = "Option::is_none")]
        pub valid_from: Option<String>,
        #[serde(rename = "validTo", default, skip_serializing_if = "Option::is_none")]
        pub valid_to: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fingerprint256: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemListenerRowsItemReportedStatsPool {
        pub min: i64,
        pub max: i64,
        pub current: i64,
        pub busy: i64,
        pub idle: i64,
        pub queued: i64,
        pub completed: i64,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemListenerRowsItemReportedStats {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub accepted: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub open: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refused: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http1: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http2: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub handshakes: Option<i64>,
        #[serde(rename = "handshakeFailures", default, skip_serializing_if = "Option::is_none")]
        pub handshake_failures: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pool: Option<Answer200PepsItemListenerRowsItemReportedStatsPool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemListenerRowsItemReported {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemListenerRowsItemReportedSource>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<Answer200PepsItemListenerRowsItemReportedProtocol>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purpose: Option<Answer200PepsItemListenerRowsItemReportedPurpose>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub address: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<Answer200PepsItemListenerRowsItemReportedState>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<Answer200PepsItemListenerRowsItemReportedReason>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub renew: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub certificate: Option<Answer200PepsItemListenerRowsItemReportedCertificate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub stats: Option<Answer200PepsItemListenerRowsItemReportedStats>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemListenerRowsItemIssued {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
        pub serial_hex: Option<String>,
        #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
        pub not_before: Option<String>,
        #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
        pub not_after: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expired: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub thumbprint: Option<String>,
        #[serde(rename = "dnsNames", default, skip_serializing_if = "Option::is_none")]
        pub dns_names: Option<Vec<String>>,
        #[serde(rename = "ipAddresses", default, skip_serializing_if = "Option::is_none")]
        pub ip_addresses: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemListenerRowsItemTuningMinVersion {
        #[serde(rename = "TLSv1")]
        TlSv1,
        #[serde(rename = "TLSv1.1")]
        TlSv11,
        #[serde(rename = "TLSv1.2")]
        TlSv12,
        #[serde(rename = "TLSv1.3")]
        TlSv13,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemListenerRowsItemTuning {
        #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
        pub min_version: Option<Answer200PepsItemListenerRowsItemTuningMinVersion>,
        #[serde(rename = "disableTls12", default, skip_serializing_if = "Option::is_none")]
        pub disable_tls12: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ciphers: Option<String>,
        #[serde(rename = "tls13CipherSuites", default, skip_serializing_if = "Option::is_none")]
        pub tls13_cipher_suites: Option<String>,
        #[serde(rename = "pqcOnly", default, skip_serializing_if = "Option::is_none")]
        pub pqc_only: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<String>,
        #[serde(rename = "signatureAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub signature_algorithms: Option<String>,
        #[serde(rename = "trustAnchorsFile", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors_file: Option<String>,
        #[serde(rename = "trustIssuedClientCertificates", default, skip_serializing_if = "Option::is_none")]
        pub trust_issued_client_certificates: Option<bool>,
        #[serde(rename = "askClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub ask_client_certificate: Option<bool>,
        #[serde(rename = "requireClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub require_client_certificate: Option<bool>,
        #[serde(rename = "sessionTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub session_timeout_s: Option<i64>,
        #[serde(rename = "sessionCacheSize", default, skip_serializing_if = "Option::is_none")]
        pub session_cache_size: Option<i64>,
        #[serde(rename = "keepAliveTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub keep_alive_timeout_s: Option<i64>,
        #[serde(rename = "headersTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub headers_timeout_s: Option<i64>,
        #[serde(rename = "maxRequestsPerSocket", default, skip_serializing_if = "Option::is_none")]
        pub max_requests_per_socket: Option<i64>,
        #[serde(rename = "maxConnections", default, skip_serializing_if = "Option::is_none")]
        pub max_connections: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http2: Option<bool>,
        #[serde(rename = "http2MaxConcurrentStreams", default, skip_serializing_if = "Option::is_none")]
        pub http2_max_concurrent_streams: Option<i64>,
        #[serde(rename = "threadPoolMin", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_min: Option<i64>,
        #[serde(rename = "threadPoolMax", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_max: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemListenerRowsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200PepsItemListenerRowsItemSource>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<Answer200PepsItemListenerRowsItemProtocol>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purpose: Option<Answer200PepsItemListenerRowsItemPurpose>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub env: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enable: Option<String>,
        #[serde(rename = "defaultPort", default, skip_serializing_if = "Option::is_none")]
        pub default_port: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub definition: Option<Answer200PepsItemListenerRowsItemDefinition>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reported: Option<Answer200PepsItemListenerRowsItemReported>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issued: Option<Answer200PepsItemListenerRowsItemIssued>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tuning: Option<Answer200PepsItemListenerRowsItemTuning>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemIdentityAccountOwnersItemKind {
        #[serde(rename = "person")]
        Person,
        #[serde(rename = "group")]
        Group,
        #[serde(rename = "")]
        Empty,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemIdentityAccountOwnersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<Answer200PepsItemIdentityAccountOwnersItemKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
    }

    /// The person entry the PEP's certificate resolves to, read as a service
    /// account (#1760): a remote PEP's identity is made one, owned by the realm's
    /// Admin Write group or its bootstrap administrator, when it joins the
    /// REMOTE_PEPS group. Null where no person entry answers to `identity`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemIdentityAccount {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dn: Option<String>,
        #[serde(rename = "serviceAccount", default, skip_serializing_if = "Option::is_none")]
        pub service_account: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub owners: Option<Vec<Answer200PepsItemIdentityAccountOwnersItem>>,
    }

    /// What kind of remote PEP registered (#2026): container (the xacml-pep image;
    /// every PEP that sends no kind) or embedded (a PEP inside an authentication
    /// library).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemKind {
        #[serde(rename = "container")]
        Container,
        #[serde(rename = "embedded")]
        Embedded,
    }

    /// An embedded PEP's mode (#2026): central (it asks POST /access/v1/evaluation
    /// for every decision) or local (it pulls its application's policies and
    /// decides in process); empty for a container.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemMode {
        #[serde(rename = "")]
        Empty,
        #[serde(rename = "central")]
        Central,
        #[serde(rename = "local")]
        Local,
    }

    /// An embedded PEP's report on its heartbeat (#2026, D4 of #1206): whether its
    /// application's stream can carry pep-policies-changed. none, requested,
    /// excluded or down; empty until reported, and for a container.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemPolicyEvents {
        #[serde(rename = "")]
        Empty,
        #[serde(rename = "none")]
        None,
        #[serde(rename = "requested")]
        Requested,
        #[serde(rename = "excluded")]
        Excluded,
        #[serde(rename = "down")]
        Down,
    }

    /// What the PEP last pulled from GET /xacml/pep/policies (#2027): repository
    /// (every enabled policy but those withheld) or bound-application (a local
    /// embedded PEP's: its application's own policy, or the realm root, and the
    /// reference closure); empty until it pulled.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PepsItemPullScope {
        #[serde(rename = "")]
        Empty,
        #[serde(rename = "repository")]
        Repository,
        #[serde(rename = "bound-application")]
        BoundApplication,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItemClusterMember {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        #[serde(rename = "publicBaseUrl", default, skip_serializing_if = "Option::is_none")]
        pub public_base_url: Option<String>,
        #[serde(rename = "notifyUrl", default, skip_serializing_if = "Option::is_none")]
        pub notify_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub listeners: Option<serde_json::Map<String, serde_json::Value>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PepsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identity: Option<String>,
        #[serde(rename = "certificateSubject", default, skip_serializing_if = "Option::is_none")]
        pub certificate_subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub thumbprint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authenticated: Option<bool>,
        #[serde(rename = "notifyUrl", default, skip_serializing_if = "Option::is_none")]
        pub notify_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub bias: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub version: Option<String>,
        /// The hostname the PEP reports on its registration and heartbeat (#1760),
        /// a DNS name; empty from a PEP that reports none. The realm's default
        /// listener certificate names it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub hostname: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(rename = "registeredAt", default, skip_serializing_if = "Option::is_none")]
        pub registered_at: Option<String>,
        #[serde(rename = "lastSeen", default, skip_serializing_if = "Option::is_none")]
        pub last_seen: Option<String>,
        #[serde(rename = "syncToken", default, skip_serializing_if = "Option::is_none")]
        pub sync_token: Option<String>,
        #[serde(rename = "policyCount", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub policy_count: Option<Option<f64>>,
        /// The policy repository revision the PEP last reported holding (#2352);
        /// null when it never reported one, and then it is current by its sync
        /// token alone.
        #[serde(rename = "policyRevision", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub policy_revision: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub decisions: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub allowed: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub refused: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub undischargeable: Option<Option<f64>>,
        #[serde(rename = "lastNotify", default, skip_serializing_if = "Option::is_none")]
        pub last_notify: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub current: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub stale: Option<bool>,
        #[serde(rename = "notifyProblem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub notify_problem: Option<Option<String>>,
        #[serde(rename = "listenerCertificate", default, skip_serializing_if = "Option::is_none")]
        pub listener_certificate: Option<Answer200PepsItemListenerCertificate>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub proxy: Option<Answer200PepsItemProxy>,
        #[serde(rename = "proxyProblem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub proxy_problem: Option<Option<String>>,
        #[serde(rename = "proxyRoutes", default, skip_serializing_if = "Option::is_none")]
        pub proxy_routes: Option<Vec<Answer200PepsItemProxyRoutesItem_2>>,
        /// Where a simple or public route with no resource of its own is sent from
        /// (#1760): the proxy's public base URL, else the PEP's HTTPS proxy
        /// listener as https://<hostname>:<port>; the route's path follows it.
        #[serde(rename = "proxyResourceBase", default, skip_serializing_if = "Option::is_none")]
        pub proxy_resource_base: Option<Answer200PepsItemProxyResourceBase>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signals: Option<Answer200PepsItemSignals>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<Answer200PepsItemSettings>,
        #[serde(rename = "settingsProblem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub settings_problem: Option<Option<String>>,
        #[serde(rename = "settingsCurrent", default, skip_serializing_if = "Option::is_none")]
        pub settings_current: Option<bool>,
        #[serde(rename = "settingsInUse", default, skip_serializing_if = "Option::is_none")]
        pub settings_in_use: Option<Answer200PepsItemSettingsInUse>,
        #[serde(rename = "effectiveNotifyUrl", default, skip_serializing_if = "Option::is_none")]
        pub effective_notify_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub listeners: Option<Option<Vec<serde_json::Value>>>,
        #[serde(rename = "listenersProblem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub listeners_problem: Option<Option<String>>,
        #[serde(rename = "listenersInUse", default, skip_serializing_if = "Option::is_none")]
        pub listeners_in_use: Option<Answer200PepsItemListenersInUse>,
        #[serde(rename = "listenerRows", default, skip_serializing_if = "Option::is_none")]
        pub listener_rows: Option<Vec<Answer200PepsItemListenerRowsItem>>,
        /// The person entry the PEP's certificate resolves to, read as a service
        /// account (#1760): a remote PEP's identity is made one, owned by the
        /// realm's Admin Write group or its bootstrap administrator, when it joins
        /// the REMOTE_PEPS group. Null where no person entry answers to `identity`.
        #[serde(rename = "identityAccount", default, skip_serializing_if = "Option::is_none")]
        pub identity_account: Option<Answer200PepsItemIdentityAccount>,
        /// The application an embedded PEP's entry is bound to (#2025),
        /// stsPepApplication; empty when it is bound to none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        /// What kind of remote PEP registered (#2026): container (the xacml-pep
        /// image; every PEP that sends no kind) or embedded (a PEP inside an
        /// authentication library).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<Answer200PepsItemKind>,
        /// The application an embedded PEP registered as embedded in (#2026), which
        /// had to be its binding (`application`); empty for a container.
        #[serde(rename = "registeredApplication", default, skip_serializing_if = "Option::is_none")]
        pub registered_application: Option<String>,
        /// An embedded PEP's mode (#2026): central (it asks POST
        /// /access/v1/evaluation for every decision) or local (it pulls its
        /// application's policies and decides in process); empty for a container.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<Answer200PepsItemMode>,
        /// The PEP protocol version its package speaks (#2026); null when it sent
        /// none.
        #[serde(rename = "protocolVersion", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub protocol_version: Option<Option<f64>>,
        /// An embedded PEP's report on its heartbeat (#2026, D4 of #1206): whether
        /// its application's stream can carry pep-policies-changed. none,
        /// requested, excluded or down; empty until reported, and for a container.
        #[serde(rename = "policyEvents", default, skip_serializing_if = "Option::is_none")]
        pub policy_events: Option<Answer200PepsItemPolicyEvents>,
        /// What the PEP last pulled from GET /xacml/pep/policies (#2027):
        /// repository (every enabled policy but those withheld) or
        /// bound-application (a local embedded PEP's: its application's own policy,
        /// or the realm root, and the reference closure); empty until it pulled.
        #[serde(rename = "pullScope", default, skip_serializing_if = "Option::is_none")]
        pub pull_scope: Option<Answer200PepsItemPullScope>,
        /// The remote PEP cluster this PEP is a member of (#1760), present only on
        /// a member: its proxy, settings and listeners are then the cluster's, with
        /// its own addresses.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cluster: Option<String>,
        /// A member's own addresses in its cluster (#1760): { publicBaseUrl,
        /// notifyUrl, listeners }.
        #[serde(rename = "clusterMember", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub cluster_member: Option<Option<Answer200PepsItemClusterMember>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ElsewhereItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub name: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub count: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ListenerCertificates {
        #[serde(rename = "useCase", default, skip_serializing_if = "Option::is_none")]
        pub use_case: Option<String>,
        #[serde(rename = "keyAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub key_algorithms: Option<Vec<String>>,
        #[serde(rename = "defaultKeyAlg", default, skip_serializing_if = "Option::is_none")]
        pub default_key_alg: Option<String>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200SettingsCatalogueSettingsItemType {
        #[serde(rename = "integer")]
        Integer,
        #[serde(rename = "boolean")]
        Boolean,
        #[serde(rename = "enum")]
        Enum,
        #[serde(rename = "text")]
        Text,
        #[serde(rename = "url")]
        Url,
        #[serde(rename = "origin")]
        Origin,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200SettingsCatalogueSettingsItemGroup {
        #[serde(rename = "registration")]
        Registration,
        #[serde(rename = "enforcement")]
        Enforcement,
        #[serde(rename = "sync")]
        Sync,
        #[serde(rename = "listener")]
        Listener,
        #[serde(rename = "logging")]
        Logging,
        #[serde(rename = "authzen")]
        Authzen,
        #[serde(rename = "proxy")]
        Proxy,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200SettingsCatalogueSettingsItemApplies {
        #[serde(rename = "now")]
        Now,
        #[serde(rename = "nextRound")]
        NextRound,
        #[serde(rename = "nextReload")]
        NextReload,
        #[serde(rename = "nextReconcile")]
        NextReconcile,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SettingsCatalogueSettingsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub env: Option<String>,
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<Answer200SettingsCatalogueSettingsItemType>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub group: Option<Answer200SettingsCatalogueSettingsItemGroup>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub default: Option<sts_model_base::unions::BoolOrIntegerOrString>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub min: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub max: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub values: Option<Vec<String>>,
        #[serde(rename = "maxLength", default, skip_serializing_if = "Option::is_none")]
        pub max_length: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub applies: Option<Answer200SettingsCatalogueSettingsItemApplies>,
        #[serde(rename = "refusedInProduct", default, skip_serializing_if = "Option::is_none")]
        pub refused_in_product: Option<bool>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200SettingsCatalogueBootstrapItemReason {
        #[serde(rename = "connect")]
        Connect,
        #[serde(rename = "bind")]
        Bind,
        #[serde(rename = "file")]
        File,
        #[serde(rename = "listeners")]
        Listeners,
        #[serde(rename = "narrowing")]
        Narrowing,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SettingsCatalogueBootstrapItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub env: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<Answer200SettingsCatalogueBootstrapItemReason>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub default: Option<String>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200SettingsCataloguePrecedenceItem {
        #[serde(rename = "service")]
        Service,
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "default")]
        Default,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SettingsCatalogue {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<Vec<Answer200SettingsCatalogueSettingsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub bootstrap: Option<Vec<Answer200SettingsCatalogueBootstrapItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub precedence: Option<Vec<Answer200SettingsCataloguePrecedenceItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ListenersCatalogueBootstrapItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purpose: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub env: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enable: Option<String>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ListenersCatalogueTuningDefaultsApiMinVersion {
        #[serde(rename = "TLSv1")]
        TlSv1,
        #[serde(rename = "TLSv1.1")]
        TlSv11,
        #[serde(rename = "TLSv1.2")]
        TlSv12,
        #[serde(rename = "TLSv1.3")]
        TlSv13,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ListenersCatalogueTuningDefaultsApi {
        #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
        pub min_version: Option<Answer200ListenersCatalogueTuningDefaultsApiMinVersion>,
        #[serde(rename = "disableTls12", default, skip_serializing_if = "Option::is_none")]
        pub disable_tls12: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ciphers: Option<String>,
        #[serde(rename = "tls13CipherSuites", default, skip_serializing_if = "Option::is_none")]
        pub tls13_cipher_suites: Option<String>,
        #[serde(rename = "pqcOnly", default, skip_serializing_if = "Option::is_none")]
        pub pqc_only: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<String>,
        #[serde(rename = "signatureAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub signature_algorithms: Option<String>,
        #[serde(rename = "trustAnchorsFile", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors_file: Option<String>,
        #[serde(rename = "trustIssuedClientCertificates", default, skip_serializing_if = "Option::is_none")]
        pub trust_issued_client_certificates: Option<bool>,
        #[serde(rename = "askClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub ask_client_certificate: Option<bool>,
        #[serde(rename = "requireClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub require_client_certificate: Option<bool>,
        #[serde(rename = "sessionTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub session_timeout_s: Option<i64>,
        #[serde(rename = "sessionCacheSize", default, skip_serializing_if = "Option::is_none")]
        pub session_cache_size: Option<i64>,
        #[serde(rename = "keepAliveTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub keep_alive_timeout_s: Option<i64>,
        #[serde(rename = "headersTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub headers_timeout_s: Option<i64>,
        #[serde(rename = "maxRequestsPerSocket", default, skip_serializing_if = "Option::is_none")]
        pub max_requests_per_socket: Option<i64>,
        #[serde(rename = "maxConnections", default, skip_serializing_if = "Option::is_none")]
        pub max_connections: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http2: Option<bool>,
        #[serde(rename = "http2MaxConcurrentStreams", default, skip_serializing_if = "Option::is_none")]
        pub http2_max_concurrent_streams: Option<i64>,
        #[serde(rename = "threadPoolMin", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_min: Option<i64>,
        #[serde(rename = "threadPoolMax", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_max: Option<i64>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ListenersCatalogueTuningDefaultsProxyMinVersion {
        #[serde(rename = "TLSv1")]
        TlSv1,
        #[serde(rename = "TLSv1.1")]
        TlSv11,
        #[serde(rename = "TLSv1.2")]
        TlSv12,
        #[serde(rename = "TLSv1.3")]
        TlSv13,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ListenersCatalogueTuningDefaultsProxy {
        #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
        pub min_version: Option<Answer200ListenersCatalogueTuningDefaultsProxyMinVersion>,
        #[serde(rename = "disableTls12", default, skip_serializing_if = "Option::is_none")]
        pub disable_tls12: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ciphers: Option<String>,
        #[serde(rename = "tls13CipherSuites", default, skip_serializing_if = "Option::is_none")]
        pub tls13_cipher_suites: Option<String>,
        #[serde(rename = "pqcOnly", default, skip_serializing_if = "Option::is_none")]
        pub pqc_only: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<String>,
        #[serde(rename = "signatureAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub signature_algorithms: Option<String>,
        #[serde(rename = "trustAnchorsFile", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors_file: Option<String>,
        #[serde(rename = "trustIssuedClientCertificates", default, skip_serializing_if = "Option::is_none")]
        pub trust_issued_client_certificates: Option<bool>,
        #[serde(rename = "askClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub ask_client_certificate: Option<bool>,
        #[serde(rename = "requireClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub require_client_certificate: Option<bool>,
        #[serde(rename = "sessionTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub session_timeout_s: Option<i64>,
        #[serde(rename = "sessionCacheSize", default, skip_serializing_if = "Option::is_none")]
        pub session_cache_size: Option<i64>,
        #[serde(rename = "keepAliveTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub keep_alive_timeout_s: Option<i64>,
        #[serde(rename = "headersTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub headers_timeout_s: Option<i64>,
        #[serde(rename = "maxRequestsPerSocket", default, skip_serializing_if = "Option::is_none")]
        pub max_requests_per_socket: Option<i64>,
        #[serde(rename = "maxConnections", default, skip_serializing_if = "Option::is_none")]
        pub max_connections: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http2: Option<bool>,
        #[serde(rename = "http2MaxConcurrentStreams", default, skip_serializing_if = "Option::is_none")]
        pub http2_max_concurrent_streams: Option<i64>,
        #[serde(rename = "threadPoolMin", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_min: Option<i64>,
        #[serde(rename = "threadPoolMax", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_max: Option<i64>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200ListenersCatalogueTuningDefaultsCrlMinVersion {
        #[serde(rename = "TLSv1")]
        TlSv1,
        #[serde(rename = "TLSv1.1")]
        TlSv11,
        #[serde(rename = "TLSv1.2")]
        TlSv12,
        #[serde(rename = "TLSv1.3")]
        TlSv13,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ListenersCatalogueTuningDefaultsCrl {
        #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
        pub min_version: Option<Answer200ListenersCatalogueTuningDefaultsCrlMinVersion>,
        #[serde(rename = "disableTls12", default, skip_serializing_if = "Option::is_none")]
        pub disable_tls12: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ciphers: Option<String>,
        #[serde(rename = "tls13CipherSuites", default, skip_serializing_if = "Option::is_none")]
        pub tls13_cipher_suites: Option<String>,
        #[serde(rename = "pqcOnly", default, skip_serializing_if = "Option::is_none")]
        pub pqc_only: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<String>,
        #[serde(rename = "signatureAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub signature_algorithms: Option<String>,
        #[serde(rename = "trustAnchorsFile", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors_file: Option<String>,
        #[serde(rename = "trustIssuedClientCertificates", default, skip_serializing_if = "Option::is_none")]
        pub trust_issued_client_certificates: Option<bool>,
        #[serde(rename = "askClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub ask_client_certificate: Option<bool>,
        #[serde(rename = "requireClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub require_client_certificate: Option<bool>,
        #[serde(rename = "sessionTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub session_timeout_s: Option<i64>,
        #[serde(rename = "sessionCacheSize", default, skip_serializing_if = "Option::is_none")]
        pub session_cache_size: Option<i64>,
        #[serde(rename = "keepAliveTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub keep_alive_timeout_s: Option<i64>,
        #[serde(rename = "headersTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub headers_timeout_s: Option<i64>,
        #[serde(rename = "maxRequestsPerSocket", default, skip_serializing_if = "Option::is_none")]
        pub max_requests_per_socket: Option<i64>,
        #[serde(rename = "maxConnections", default, skip_serializing_if = "Option::is_none")]
        pub max_connections: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http2: Option<bool>,
        #[serde(rename = "http2MaxConcurrentStreams", default, skip_serializing_if = "Option::is_none")]
        pub http2_max_concurrent_streams: Option<i64>,
        #[serde(rename = "threadPoolMin", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_min: Option<i64>,
        #[serde(rename = "threadPoolMax", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_max: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ListenersCatalogueTuningDefaults {
        pub api: Answer200ListenersCatalogueTuningDefaultsApi,
        pub proxy: Answer200ListenersCatalogueTuningDefaultsProxy,
        pub crl: Answer200ListenersCatalogueTuningDefaultsCrl,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ListenersCatalogue {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub bootstrap: Option<Vec<Answer200ListenersCatalogueBootstrapItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocols: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purposes: Option<Vec<String>>,
        #[serde(rename = "keyAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub key_algorithms: Option<Vec<String>>,
        #[serde(rename = "defaultKeyAlg", default, skip_serializing_if = "Option::is_none")]
        pub default_key_alg: Option<String>,
        #[serde(rename = "maxListeners", default, skip_serializing_if = "Option::is_none")]
        pub max_listeners: Option<i64>,
        #[serde(rename = "plainHttpProxyAllowed", default, skip_serializing_if = "Option::is_none")]
        pub plain_http_proxy_allowed: Option<bool>,
        #[serde(rename = "minVersions", default, skip_serializing_if = "Option::is_none")]
        pub min_versions: Option<Vec<String>>,
        #[serde(rename = "tls13CipherSuites", default, skip_serializing_if = "Option::is_none")]
        pub tls13_cipher_suites: Option<Vec<String>>,
        #[serde(rename = "tuningDefaults", default, skip_serializing_if = "Option::is_none")]
        pub tuning_defaults: Option<Answer200ListenersCatalogueTuningDefaults>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ApplicationChoicesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RouteDetailRouteMatch {
        #[serde(rename = "prefix")]
        Prefix,
        #[serde(rename = "exact")]
        Exact,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RouteDetailRouteAuthorizationKind {
        #[serde(rename = "policy")]
        Policy,
        #[serde(rename = "simple")]
        Simple,
        #[serde(rename = "public")]
        Public,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RouteDetailRouteAuthorizationActionModel {
        #[serde(rename = "method")]
        Method,
        #[serde(rename = "crud")]
        Crud,
        #[serde(rename = "read-write")]
        ReadWrite,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailRouteAuthorization {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<Answer200RouteDetailRouteAuthorizationKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(rename = "actionModel", default, skip_serializing_if = "Option::is_none")]
        pub action_model: Option<Answer200RouteDetailRouteAuthorizationActionModel>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub roles: Option<serde_json::Map<String, serde_json::Value>>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RouteDetailRouteIdentityMode {
        #[serde(rename = "headers")]
        Headers,
        #[serde(rename = "saml")]
        Saml,
        #[serde(rename = "jwt")]
        Jwt,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RouteDetailRouteIdentityHeadersItemClaim {
        #[serde(rename = "sub")]
        Sub,
        #[serde(rename = "username")]
        Username,
        #[serde(rename = "email")]
        Email,
        #[serde(rename = "name")]
        Name,
        #[serde(rename = "given_name")]
        GivenName,
        #[serde(rename = "family_name")]
        FamilyName,
        #[serde(rename = "groups")]
        Groups,
        #[serde(rename = "mechanism")]
        Mechanism,
        #[serde(rename = "acr")]
        Acr,
        #[serde(rename = "amr")]
        Amr,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailRouteIdentityHeadersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claim: Option<Answer200RouteDetailRouteIdentityHeadersItemClaim>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailRouteIdentity {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<Answer200RouteDetailRouteIdentityMode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub headers: Option<Vec<Answer200RouteDetailRouteIdentityHeadersItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub separator: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailRoute {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        #[serde(rename = "match", default, skip_serializing_if = "Option::is_none")]
        pub match_: Option<Answer200RouteDetailRouteMatch>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub methods: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mechanisms: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorization: Option<Answer200RouteDetailRouteAuthorization>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identity: Option<Answer200RouteDetailRouteIdentity>,
        #[serde(rename = "forwardCredentials", default, skip_serializing_if = "Option::is_none")]
        pub forward_credentials: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signals: Option<bool>,
        #[serde(rename = "multipleAccounts", default, skip_serializing_if = "Option::is_none")]
        pub multiple_accounts: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailApplication {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub found: Option<bool>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RouteDetailServedByItemSource {
        #[serde(rename = "environment")]
        Environment,
        #[serde(rename = "service")]
        Service,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RouteDetailServedByItemProtocol {
        #[serde(rename = "http")]
        Http,
        #[serde(rename = "https")]
        Https,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailServedByItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<Answer200RouteDetailServedByItemSource>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<Answer200RouteDetailServedByItemProtocol>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub state: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub reason: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailAuthorizationPolicy {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub found: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub generated: Option<bool>,
        #[serde(rename = "generatedFor", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub generated_for: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub withheld: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub problem: Option<Option<String>>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RouteDetailAuthorizationDefaultSource {
        #[serde(rename = "publicBaseUrl")]
        PublicBaseUrl,
        #[serde(rename = "listener")]
        Listener,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailAuthorizationApplicationUrl {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attribute: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mismatch: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetailAuthorization {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<Answer200RouteDetailAuthorizationPolicy>,
        #[serde(rename = "defaultResource", default, skip_serializing_if = "Option::is_none")]
        pub default_resource: Option<String>,
        #[serde(rename = "defaultSource", default, skip_serializing_if = "Option::is_none")]
        pub default_source: Option<Answer200RouteDetailAuthorizationDefaultSource>,
        #[serde(rename = "applicationUrl", default, skip_serializing_if = "Option::is_none")]
        pub application_url: Option<Answer200RouteDetailAuthorizationApplicationUrl>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RouteDetail {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub found: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub route: Option<Option<Answer200RouteDetailRoute>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub position: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub count: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub usable: Option<Option<bool>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub why: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<Answer200RouteDetailApplication>,
        #[serde(rename = "servedBy", default, skip_serializing_if = "Option::is_none")]
        pub served_by: Option<Vec<Answer200RouteDetailServedByItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorization: Option<Answer200RouteDetailAuthorization>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub xacml: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(rename = "syncToken", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub sync_token: Option<Option<String>>,
        /// The policy repository's revision (#2352): the highest revision assigned
        /// to a change of this realm's policies.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revision: Option<i64>,
        #[serde(rename = "staleAfterS", default, skip_serializing_if = "Option::is_none")]
        pub stale_after_s: Option<f64>,
        #[serde(rename = "requiresCertificate", default, skip_serializing_if = "Option::is_none")]
        pub requires_certificate: Option<bool>,
        #[serde(rename = "pepAuthentication", default, skip_serializing_if = "Option::is_none")]
        pub pep_authentication: Option<Answer200PepAuthentication>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub notify: Option<Answer200Notify>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub peps: Option<Vec<Answer200PepsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub elsewhere: Option<Vec<Answer200ElsewhereItem>>,
        #[serde(rename = "listenerCertificates", default, skip_serializing_if = "Option::is_none")]
        pub listener_certificates: Option<Answer200ListenerCertificates>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub current: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub stale: Option<i64>,
        #[serde(rename = "settingsCatalogue", default, skip_serializing_if = "Option::is_none")]
        pub settings_catalogue: Option<Answer200SettingsCatalogue>,
        #[serde(rename = "listenersCatalogue", default, skip_serializing_if = "Option::is_none")]
        pub listeners_catalogue: Option<Answer200ListenersCatalogue>,
        #[serde(rename = "applicationChoices", default, skip_serializing_if = "Option::is_none")]
        pub application_choices: Option<Vec<Answer200ApplicationChoicesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub found: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub route: Option<String>,
        #[serde(rename = "routeDetail", default, skip_serializing_if = "Option::is_none")]
        pub route_detail: Option<Answer200RouteDetail>,
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
    }
}

/// The policy repository, with the type-check problems of each
pub mod get_xacml_policies {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/xacml/policies";
    pub const OPERATION_ID: &str = "getXacmlPolicies";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryRoutable {
        #[serde(rename = "true")]
        True,
        #[serde(rename = "false")]
        False,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub routable: Option<QueryRoutable>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PoliciesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(rename = "policyId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub policy_id: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub version: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(rename = "isRoot", default, skip_serializing_if = "Option::is_none")]
        pub is_root: Option<bool>,
        #[serde(rename = "combiningAlgId", default, skip_serializing_if = "Option::is_none")]
        pub combining_alg_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub application: Option<Option<String>>,
        /// The dynamic role whose eligibility this policy decides (#1072), or null.
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub role: Option<Option<String>>,
        #[serde(rename = "orphanedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub orphaned_at: Option<Option<String>>,
        /// The remote PEP route, <pep>/<route>, this policy was generated for
        /// (#1760), or null.
        #[serde(rename = "pepRoute", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub pep_route: Option<Option<String>>,
        /// Whether a reverse-proxy route may choose it: enabled, and sent to a
        /// remote PEP (#1760).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub routable: Option<bool>,
        /// The repository revision at which this policy last changed (#2352),
        /// assigned by the service; null until numbered.
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub revision: Option<Option<i64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub problems: Option<Vec<String>>,
    }

    /// A search's: what was asked.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub routable: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ApplicationPoliciesItemPoliciesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(rename = "policyId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub policy_id: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub version: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(rename = "orphanedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub orphaned_at: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub referenced: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ApplicationPoliciesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub known: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enforced: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policies: Option<Vec<Answer200ApplicationPoliciesItemPoliciesItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TemplatesItemParametersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub help: Option<Option<String>>,
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub dflt: Option<Option<sts_model_base::unions::BoolOrNumberOrString>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TemplatesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub blurb: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub parameters: Option<Vec<Answer200TemplatesItemParametersItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub xacml: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub root: Option<Option<String>>,
        /// The policy repository's revision (#2352): the highest revision assigned
        /// to a change of this realm's policies.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revision: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policies: Option<Vec<Answer200PoliciesItem>>,
        /// A search's: how many policies matched.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub matched: Option<i64>,
        /// A search's: the page these rows are, clamped.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        /// A search's: how many pages the match has.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pages: Option<i64>,
        /// A search's: what was asked.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub query: Option<Answer200Query>,
        #[serde(rename = "applicationPolicies", default, skip_serializing_if = "Option::is_none")]
        pub application_policies: Option<Vec<Answer200ApplicationPoliciesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub templates: Option<Vec<Answer200TemplatesItem>>,
        #[serde(rename = "serviceOwn", default, skip_serializing_if = "Option::is_none")]
        pub service_own: Option<sts_model_management_components_4::WithKindTypeLexical>,
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
    }
}

/// Remove any node from a policy
pub mod remove_xacml_node {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/remove";
    pub const OPERATION_ID: &str = "removeXacmlNode";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Remove one listener of a remote PEP cluster
pub mod remove_xacml_pep_cluster_listener {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/remove-pep-cluster-listener";
    pub const OPERATION_ID: &str = "removeXacmlPepClusterListener";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The cluster's name.
        pub cluster: String,
        pub listener: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepClusterAnswer;
}

/// Remove a member from a remote PEP cluster
pub mod remove_xacml_pep_cluster_member {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/remove-pep-cluster-member";
    pub const OPERATION_ID: &str = "removeXacmlPepClusterMember";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The cluster's name.
        pub cluster: String,
        /// The member's name: a registered PEP's, or one not registered yet.
        pub pep: String,
        /// Whether the member keeps a copy; true by default.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub keep: Option<sts_model_base::unions::BoolOrString>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepClusterAnswer;
}

/// Remove one route of a remote PEP cluster's reverse proxy
pub mod remove_xacml_pep_cluster_route {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/remove-pep-cluster-route";
    pub const OPERATION_ID: &str = "removeXacmlPepClusterRoute";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The cluster's name.
        pub cluster: String,
        pub route: String,
        #[serde(rename = "removePolicy", default, skip_serializing_if = "Option::is_none")]
        pub remove_policy: Option<sts_model_base::unions::BoolOrString>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepClusterAnswer;
}

/// Remove one of a remote PEP's defined listeners
pub mod remove_xacml_pep_listener {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/remove-pep-listener";
    pub const OPERATION_ID: &str = "removeXacmlPepListener";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name, as GET /admin-api/xacml/peps lists it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        /// The listener's id.
        pub listener: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepListenersAnswer;
}

/// Remove one route of a remote PEP's reverse proxy
pub mod remove_xacml_pep_route {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/remove-pep-route";
    pub const OPERATION_ID: &str = "removeXacmlPepRoute";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name, as GET /admin-api/xacml/peps lists it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        /// The route's id.
        pub route: String,
        /// true confirms that the policy generated for the route (a simple or
        /// public choice) is removed with it; without it such a route is refused
        /// (STS-XACML-0268).
        #[serde(rename = "removePolicy", default, skip_serializing_if = "Option::is_none")]
        pub remove_policy: Option<sts_model_base::unions::BoolOrString>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepProxyAnswer;
}

/// Have a remote PEP renew a defined HTTPS listener's certificate
pub mod renew_xacml_pep_listener_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/renew-pep-listener-certificate";
    pub const OPERATION_ID: &str = "renewXacmlPepListenerCertificate";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name, as GET /admin-api/xacml/peps lists it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        /// The listener's id.
        pub listener: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepListenersAnswer;
}

/// Make an expression a function call
pub mod set_xacml_apply {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-expression-apply";
    pub const OPERATION_ID: &str = "setXacmlApply";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// The function to apply. Its arguments are PRE-BUILT to the declared arity
        /// and types, so the expression typechecks the moment it exists.
        #[serde(rename = "functionId", default, skip_serializing_if = "Option::is_none")]
        pub function_id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Make an expression an attribute reference
pub mod set_xacml_designator {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-expression-designator";
    pub const OPERATION_ID: &str = "setXacmlDesignator";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// The attribute category. Defaults to access-subject.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub category: Option<String>,
        /// The attribute to read.
        #[serde(rename = "attributeId", default, skip_serializing_if = "Option::is_none")]
        pub attribute_id: Option<String>,
        /// The datatype URI. Defaults to xs:string.
        #[serde(rename = "dataType", default, skip_serializing_if = "Option::is_none")]
        pub data_type: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Replace an expression with a Function reference
pub mod set_xacml_expression_function {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-expression-function";
    pub const OPERATION_ID: &str = "setXacmlExpressionFunction";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// The function to name. Defaults to string-equal.
        #[serde(rename = "functionId", default, skip_serializing_if = "Option::is_none")]
        pub function_id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Replace an expression with an AttributeSelector
pub mod set_xacml_expression_selector {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-expression-selector";
    pub const OPERATION_ID: &str = "setXacmlExpressionSelector";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// The request category whose content the path runs over. Defaults to
        /// resource.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub category: Option<String>,
        /// Sent as `path` — but `path` is already the node address on this
        /// endpoint, so set the XPath with edit-selector immediately afterwards.
        /// The selector arrives with `//*`, which is complete and valid.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path_xpath: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Make an expression a literal
pub mod set_xacml_value {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-expression-value";
    pub const OPERATION_ID: &str = "setXacmlValue";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// The datatype URI. Defaults to xs:string.
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<String>,
        /// The value, in that datatype's lexical form.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lexical: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Make an expression a variable reference
pub mod set_xacml_variable {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-expression-variable";
    pub const OPERATION_ID: &str = "setXacmlVariable";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The directory entry name of the policy to edit — the `cn` under
        /// ou=policies, not the PolicyId inside the document.
        pub policy: String,
        /// The node's address, from GET /admin-api/xacml/editor. ONLY VALID AGAINST
        /// THE DOCUMENT IT WAS READ FROM: remove rule 0 and every path naming rule
        /// 1 now means rule 0.
        pub path: String,
        /// The VariableDefinition to reference. It must exist in the same policy —
        /// the reference is checked at write time.
        #[serde(rename = "variableId", default, skip_serializing_if = "Option::is_none")]
        pub variable_id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Bind an embedded remote PEP to the application it is embedded in
pub mod set_xacml_pep_application {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-pep-application";
    pub const OPERATION_ID: &str = "setXacmlPepApplication";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The username of the PEP's entry under this realm's ou=users: a service
        /// account in the remote PEPs group.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The same, under the member GET /admin-api/xacml/peps calls it. Send
        /// `pep` or `name`; both, they must name the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        /// The application the PEP is embedded in: its identifier in this realm's
        /// registry.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepBindingAnswer;
}

/// Define or replace one listener of a remote PEP cluster
pub mod set_xacml_pep_cluster_listener {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-pep-cluster-listener";
    pub const OPERATION_ID: &str = "setXacmlPepClusterListener";

    /// http or https.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyProtocol {
        #[serde(rename = "http")]
        Http,
        #[serde(rename = "https")]
        Https,
    }

    /// api or proxy.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyPurpose {
        #[serde(rename = "api")]
        Api,
        #[serde(rename = "proxy")]
        Proxy,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyDnsNames {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyIpAddresses {
        V1(Vec<String>),
        String(String),
    }

    /// HTTPS only: the key the PEP generates, ec-p256 by default.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKeyAlg {
        #[serde(rename = "ec-p256")]
        EcP256,
        #[serde(rename = "ec-p384")]
        EcP384,
        #[serde(rename = "rsa-2048")]
        Rsa2048,
        #[serde(rename = "rsa-3072")]
        Rsa3072,
    }

    /// The minimum TLS version. disableTls12 or pqcOnly forces TLSv1.3.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyMinVersion {
        #[serde(rename = "TLSv1")]
        TlSv1,
        #[serde(rename = "TLSv1.1")]
        TlSv11,
        #[serde(rename = "TLSv1.2")]
        TlSv12,
        #[serde(rename = "TLSv1.3")]
        TlSv13,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The cluster's name.
        pub cluster: String,
        /// One listener object, or its JSON; or the console form's members.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub listener: Option<sts_model_base::unions::StringOrObject>,
        /// The listener's id: 1 to 64 letters, digits, dots, dashes or underscores,
        /// not one of the environment's four. An id already defined is replaced.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        /// http or https.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<BodyProtocol>,
        /// api or proxy.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purpose: Option<BodyPurpose>,
        /// The IPv4 or IPv6 address to bind; 0.0.0.0 or :: for every one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub address: Option<String>,
        /// The port, 1 to 65535.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<i64>,
        /// HTTPS only: DNS names the certificate carries; at most 16.
        #[serde(rename = "dnsNames", default, skip_serializing_if = "Option::is_none")]
        pub dns_names: Option<BodyDnsNames>,
        /// HTTPS only: IP addresses the certificate carries; at most 16.
        #[serde(rename = "ipAddresses", default, skip_serializing_if = "Option::is_none")]
        pub ip_addresses: Option<BodyIpAddresses>,
        /// HTTPS only: the key the PEP generates, ec-p256 by default.
        #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
        pub key_alg: Option<BodyKeyAlg>,
        /// The minimum TLS version. disableTls12 or pqcOnly forces TLSv1.3.
        #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
        pub min_version: Option<BodyMinVersion>,
        /// Refuse TLS 1.2. On by default, which forces TLSv1.3.
        #[serde(rename = "disableTls12", default, skip_serializing_if = "Option::is_none")]
        pub disable_tls12: Option<bool>,
        /// TLS 1.2 ciphers, OpenSSL colon-separated. Empty uses the built-in list.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ciphers: Option<String>,
        /// TLS 1.3 cipher suites, comma-separated. Empty uses the built-in list.
        #[serde(rename = "tls13CipherSuites", default, skip_serializing_if = "Option::is_none")]
        pub tls13_cipher_suites: Option<String>,
        /// Only post-quantum groups and the two 256-bit TLS 1.3 suites. Refused
        /// (STS-XACML-0281) when the chosen lists contain none.
        #[serde(rename = "pqcOnly", default, skip_serializing_if = "Option::is_none")]
        pub pqc_only: Option<bool>,
        /// Key-exchange groups, OpenSSL colon-separated. Empty uses the built-in
        /// list.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<String>,
        /// Signature algorithms, colon-separated. Empty uses the built-in list.
        #[serde(rename = "signatureAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub signature_algorithms: Option<String>,
        /// PEM file of client trust anchors on the PEP. Empty uses the PEP's own.
        #[serde(rename = "trustAnchorsFile", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors_file: Option<String>,
        /// Trust client certificates this realm's CA issued.
        #[serde(rename = "trustIssuedClientCertificates", default, skip_serializing_if = "Option::is_none")]
        pub trust_issued_client_certificates: Option<bool>,
        /// Request a client certificate. Forced off for plain HTTP.
        #[serde(rename = "askClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub ask_client_certificate: Option<bool>,
        /// Refuse a handshake with no client certificate. Forced off for plain
        /// HTTP.
        #[serde(rename = "requireClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub require_client_certificate: Option<bool>,
        /// TLS session lifetime in seconds.
        #[serde(rename = "sessionTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub session_timeout_s: Option<i64>,
        /// TLS session cache entries. 0 keeps none.
        #[serde(rename = "sessionCacheSize", default, skip_serializing_if = "Option::is_none")]
        pub session_cache_size: Option<i64>,
        /// Idle keep-alive seconds before the connection closes.
        #[serde(rename = "keepAliveTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub keep_alive_timeout_s: Option<i64>,
        /// Seconds to receive request headers. 0 means the keep-alive timeout plus
        /// one.
        #[serde(rename = "headersTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub headers_timeout_s: Option<i64>,
        /// Requests on one connection before it closes. 0 is unlimited.
        #[serde(rename = "maxRequestsPerSocket", default, skip_serializing_if = "Option::is_none")]
        pub max_requests_per_socket: Option<i64>,
        /// Open connections before further ones are refused. 0 is unlimited.
        #[serde(rename = "maxConnections", default, skip_serializing_if = "Option::is_none")]
        pub max_connections: Option<i64>,
        /// Speak HTTP/2. Forced off for plain HTTP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http2: Option<bool>,
        /// Concurrent HTTP/2 streams on one connection.
        #[serde(rename = "http2MaxConcurrentStreams", default, skip_serializing_if = "Option::is_none")]
        pub http2_max_concurrent_streams: Option<i64>,
        /// Workers this listener starts with. At least 1. The reverse proxy's
        /// default is 16.
        #[serde(rename = "threadPoolMin", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_min: Option<i64>,
        /// Workers this listener may grow to. At least the minimum. The reverse
        /// proxy's default is 128.
        #[serde(rename = "threadPoolMax", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_max: Option<i64>,
        /// The same knobs as one object. Flat members win when both are sent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tuning: Option<serde_json::Map<String, serde_json::Value>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepClusterAnswer;
}

/// Set a member's own addresses
pub mod set_xacml_pep_cluster_member {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-pep-cluster-member";
    pub const OPERATION_ID: &str = "setXacmlPepClusterMember";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The cluster's name.
        pub cluster: String,
        /// The member's name: a registered PEP's, or one not registered yet.
        pub pep: String,
        /// The member's own public base URL, the origin a browser reaches it at;
        /// empty for the cluster's.
        #[serde(rename = "publicBaseUrl", default, skip_serializing_if = "Option::is_none")]
        pub public_base_url: Option<String>,
        /// The member's own notify URL, which the nudge dials; empty for the one it
        /// registered with.
        #[serde(rename = "notifyUrl", default, skip_serializing_if = "Option::is_none")]
        pub notify_url: Option<String>,
        /// The member's own listener addresses: { <listener id>: { address, port,
        /// names } }, its JSON, or the console's lines of `<id> <address>:<port>
        /// <name> ...`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub listeners: Option<sts_model_base::unions::StringOrObject>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepClusterAnswer;
}

/// Set a remote PEP cluster's reverse-proxy configuration
pub mod set_xacml_pep_cluster_proxy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-pep-cluster-proxy";
    pub const OPERATION_ID: &str = "setXacmlPepClusterProxy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The cluster's name.
        pub cluster: String,
        /// The configuration document, or its JSON: set-pep-proxy's.
        pub proxy: sts_model_base::unions::StringOrObject,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepClusterAnswer;
}

/// Add or replace one route of a remote PEP cluster's reverse proxy
pub mod set_xacml_pep_cluster_route {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-pep-cluster-route";
    pub const OPERATION_ID: &str = "setXacmlPepClusterRoute";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The cluster's name.
        pub cluster: String,
        /// One route object, or its JSON; or the console form's members.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub route: Option<sts_model_base::unions::StringOrObject>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub from: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub part: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub position: Option<sts_model_base::unions::IntegerOrString>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepClusterAnswer;
}

/// Set a remote PEP cluster's managed settings
pub mod set_xacml_pep_cluster_settings {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-pep-cluster-settings";
    pub const OPERATION_ID: &str = "setXacmlPepClusterSettings";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The cluster's name.
        pub cluster: String,
        /// The settings, as set-pep-settings takes them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_base::unions::StringOrObject>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepClusterAnswer;
}

/// Set the TLS, HTTP and thread-pool tuning of one environment listener
pub mod set_xacml_pep_environment_tuning {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-pep-environment-tuning";
    pub const OPERATION_ID: &str = "setXacmlPepEnvironmentTuning";

    /// The minimum TLS version. disableTls12 or pqcOnly forces TLSv1.3.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyMinVersion {
        #[serde(rename = "TLSv1")]
        TlSv1,
        #[serde(rename = "TLSv1.1")]
        TlSv11,
        #[serde(rename = "TLSv1.2")]
        TlSv12,
        #[serde(rename = "TLSv1.3")]
        TlSv13,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name, as GET /admin-api/xacml/peps lists it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep=. Send `pep` or `name`; both, they must name the same
        /// PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        /// One of the environment's four: api-http, api-https, proxy-http or
        /// proxy-https.
        pub listener: String,
        /// The minimum TLS version. disableTls12 or pqcOnly forces TLSv1.3.
        #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
        pub min_version: Option<BodyMinVersion>,
        /// Refuse TLS 1.2. On by default, which forces TLSv1.3.
        #[serde(rename = "disableTls12", default, skip_serializing_if = "Option::is_none")]
        pub disable_tls12: Option<bool>,
        /// TLS 1.2 ciphers, OpenSSL colon-separated. Empty uses the built-in list.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ciphers: Option<String>,
        /// TLS 1.3 cipher suites, comma-separated. Empty uses the built-in list.
        #[serde(rename = "tls13CipherSuites", default, skip_serializing_if = "Option::is_none")]
        pub tls13_cipher_suites: Option<String>,
        /// Only post-quantum groups and the two 256-bit TLS 1.3 suites. Refused
        /// (STS-XACML-0281) when the chosen lists contain none.
        #[serde(rename = "pqcOnly", default, skip_serializing_if = "Option::is_none")]
        pub pqc_only: Option<bool>,
        /// Key-exchange groups, OpenSSL colon-separated. Empty uses the built-in
        /// list.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<String>,
        /// Signature algorithms, colon-separated. Empty uses the built-in list.
        #[serde(rename = "signatureAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub signature_algorithms: Option<String>,
        /// PEM file of client trust anchors on the PEP. Empty uses the PEP's own.
        #[serde(rename = "trustAnchorsFile", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors_file: Option<String>,
        /// Trust client certificates this realm's CA issued.
        #[serde(rename = "trustIssuedClientCertificates", default, skip_serializing_if = "Option::is_none")]
        pub trust_issued_client_certificates: Option<bool>,
        /// Request a client certificate. Forced off for plain HTTP.
        #[serde(rename = "askClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub ask_client_certificate: Option<bool>,
        /// Refuse a handshake with no client certificate. Forced off for plain
        /// HTTP.
        #[serde(rename = "requireClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub require_client_certificate: Option<bool>,
        /// TLS session lifetime in seconds.
        #[serde(rename = "sessionTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub session_timeout_s: Option<i64>,
        /// TLS session cache entries. 0 keeps none.
        #[serde(rename = "sessionCacheSize", default, skip_serializing_if = "Option::is_none")]
        pub session_cache_size: Option<i64>,
        /// Idle keep-alive seconds before the connection closes.
        #[serde(rename = "keepAliveTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub keep_alive_timeout_s: Option<i64>,
        /// Seconds to receive request headers. 0 means the keep-alive timeout plus
        /// one.
        #[serde(rename = "headersTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub headers_timeout_s: Option<i64>,
        /// Requests on one connection before it closes. 0 is unlimited.
        #[serde(rename = "maxRequestsPerSocket", default, skip_serializing_if = "Option::is_none")]
        pub max_requests_per_socket: Option<i64>,
        /// Open connections before further ones are refused. 0 is unlimited.
        #[serde(rename = "maxConnections", default, skip_serializing_if = "Option::is_none")]
        pub max_connections: Option<i64>,
        /// Speak HTTP/2. Forced off for plain HTTP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http2: Option<bool>,
        /// Concurrent HTTP/2 streams on one connection.
        #[serde(rename = "http2MaxConcurrentStreams", default, skip_serializing_if = "Option::is_none")]
        pub http2_max_concurrent_streams: Option<i64>,
        /// Workers this listener starts with. At least 1. The reverse proxy's
        /// default is 16.
        #[serde(rename = "threadPoolMin", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_min: Option<i64>,
        /// Workers this listener may grow to. At least the minimum. The reverse
        /// proxy's default is 128.
        #[serde(rename = "threadPoolMax", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_max: Option<i64>,
        /// The same knobs as one object. Flat members win when both are sent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tuning: Option<serde_json::Map<String, serde_json::Value>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepListenersAnswer;
}

/// Define or replace one of a remote PEP's listeners
pub mod set_xacml_pep_listener {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-pep-listener";
    pub const OPERATION_ID: &str = "setXacmlPepListener";

    /// http or https.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyProtocol {
        #[serde(rename = "http")]
        Http,
        #[serde(rename = "https")]
        Https,
    }

    /// api (the PEP's decision API: /protected, GET / and the AuthZEN endpoints) or
    /// proxy (the reverse proxy).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyPurpose {
        #[serde(rename = "api")]
        Api,
        #[serde(rename = "proxy")]
        Proxy,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyDnsNames {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyIpAddresses {
        V1(Vec<String>),
        String(String),
    }

    /// HTTPS only: the key the PEP generates, ec-p256 by default.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKeyAlg {
        #[serde(rename = "ec-p256")]
        EcP256,
        #[serde(rename = "ec-p384")]
        EcP384,
        #[serde(rename = "rsa-2048")]
        Rsa2048,
        #[serde(rename = "rsa-3072")]
        Rsa3072,
    }

    /// The minimum TLS version. disableTls12 or pqcOnly forces TLSv1.3.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyMinVersion {
        #[serde(rename = "TLSv1")]
        TlSv1,
        #[serde(rename = "TLSv1.1")]
        TlSv11,
        #[serde(rename = "TLSv1.2")]
        TlSv12,
        #[serde(rename = "TLSv1.3")]
        TlSv13,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name, as GET /admin-api/xacml/peps lists it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        /// The listener as one object (id, protocol, purpose, address, port,
        /// dnsNames, ipAddresses, keyAlg), in place of the members below. Validated
        /// whole by the handler.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub listener: Option<serde_json::Map<String, serde_json::Value>>,
        /// The listener's id: 1 to 64 letters, digits, dots, dashes or underscores,
        /// not one of the environment's four (api-http, api-https, proxy-http,
        /// proxy-https). An id already defined is replaced.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        /// http or https.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<BodyProtocol>,
        /// api (the PEP's decision API: /protected, GET / and the AuthZEN
        /// endpoints) or proxy (the reverse proxy).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purpose: Option<BodyPurpose>,
        /// The IPv4 or IPv6 address to bind; 0.0.0.0 (the default) or :: for every
        /// one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub address: Option<String>,
        /// The port, 1 to 65535.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<i64>,
        /// HTTPS only: DNS names the certificate carries beside the PEP's own name
        /// and its notify host; at most 16. A string is one per line or separated
        /// by commas.
        #[serde(rename = "dnsNames", default, skip_serializing_if = "Option::is_none")]
        pub dns_names: Option<BodyDnsNames>,
        /// HTTPS only: IP addresses the certificate carries; at most 16.
        #[serde(rename = "ipAddresses", default, skip_serializing_if = "Option::is_none")]
        pub ip_addresses: Option<BodyIpAddresses>,
        /// HTTPS only: the key the PEP generates, ec-p256 by default.
        #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
        pub key_alg: Option<BodyKeyAlg>,
        /// The minimum TLS version. disableTls12 or pqcOnly forces TLSv1.3.
        #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
        pub min_version: Option<BodyMinVersion>,
        /// Refuse TLS 1.2. On by default, which forces TLSv1.3.
        #[serde(rename = "disableTls12", default, skip_serializing_if = "Option::is_none")]
        pub disable_tls12: Option<bool>,
        /// TLS 1.2 ciphers, OpenSSL colon-separated. Empty uses the built-in list.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ciphers: Option<String>,
        /// TLS 1.3 cipher suites, comma-separated. Empty uses the built-in list.
        #[serde(rename = "tls13CipherSuites", default, skip_serializing_if = "Option::is_none")]
        pub tls13_cipher_suites: Option<String>,
        /// Only post-quantum groups and the two 256-bit TLS 1.3 suites. Refused
        /// (STS-XACML-0281) when the chosen lists contain none.
        #[serde(rename = "pqcOnly", default, skip_serializing_if = "Option::is_none")]
        pub pqc_only: Option<bool>,
        /// Key-exchange groups, OpenSSL colon-separated. Empty uses the built-in
        /// list.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<String>,
        /// Signature algorithms, colon-separated. Empty uses the built-in list.
        #[serde(rename = "signatureAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub signature_algorithms: Option<String>,
        /// PEM file of client trust anchors on the PEP. Empty uses the PEP's own.
        #[serde(rename = "trustAnchorsFile", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors_file: Option<String>,
        /// Trust client certificates this realm's CA issued.
        #[serde(rename = "trustIssuedClientCertificates", default, skip_serializing_if = "Option::is_none")]
        pub trust_issued_client_certificates: Option<bool>,
        /// Request a client certificate. Forced off for plain HTTP.
        #[serde(rename = "askClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub ask_client_certificate: Option<bool>,
        /// Refuse a handshake with no client certificate. Forced off for plain
        /// HTTP.
        #[serde(rename = "requireClientCertificate", default, skip_serializing_if = "Option::is_none")]
        pub require_client_certificate: Option<bool>,
        /// TLS session lifetime in seconds.
        #[serde(rename = "sessionTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub session_timeout_s: Option<i64>,
        /// TLS session cache entries. 0 keeps none.
        #[serde(rename = "sessionCacheSize", default, skip_serializing_if = "Option::is_none")]
        pub session_cache_size: Option<i64>,
        /// Idle keep-alive seconds before the connection closes.
        #[serde(rename = "keepAliveTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub keep_alive_timeout_s: Option<i64>,
        /// Seconds to receive request headers. 0 means the keep-alive timeout plus
        /// one.
        #[serde(rename = "headersTimeoutS", default, skip_serializing_if = "Option::is_none")]
        pub headers_timeout_s: Option<i64>,
        /// Requests on one connection before it closes. 0 is unlimited.
        #[serde(rename = "maxRequestsPerSocket", default, skip_serializing_if = "Option::is_none")]
        pub max_requests_per_socket: Option<i64>,
        /// Open connections before further ones are refused. 0 is unlimited.
        #[serde(rename = "maxConnections", default, skip_serializing_if = "Option::is_none")]
        pub max_connections: Option<i64>,
        /// Speak HTTP/2. Forced off for plain HTTP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http2: Option<bool>,
        /// Concurrent HTTP/2 streams on one connection.
        #[serde(rename = "http2MaxConcurrentStreams", default, skip_serializing_if = "Option::is_none")]
        pub http2_max_concurrent_streams: Option<i64>,
        /// Workers this listener starts with. At least 1. The reverse proxy's
        /// default is 16.
        #[serde(rename = "threadPoolMin", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_min: Option<i64>,
        /// Workers this listener may grow to. At least the minimum. The reverse
        /// proxy's default is 128.
        #[serde(rename = "threadPoolMax", default, skip_serializing_if = "Option::is_none")]
        pub thread_pool_max: Option<i64>,
        /// The same knobs as one object. Flat members win when both are sent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tuning: Option<serde_json::Map<String, serde_json::Value>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepListenersAnswer;
}

/// Configure a registered remote PEP as a reverse proxy in front of an
/// application
pub mod set_xacml_pep_proxy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-pep-proxy";
    pub const OPERATION_ID: &str = "setXacmlPepProxy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name, as GET /admin-api/xacml/peps lists it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        /// The configuration document. Validated whole by the handler, which
        /// refuses a member it does not name, so this schema leaves its shape to
        /// that refusal.
        pub proxy: serde_json::Map<String, serde_json::Value>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepProxyAnswer;
}

/// Add or replace one route of a remote PEP's reverse proxy
pub mod set_xacml_pep_route {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-pep-route";
    pub const OPERATION_ID: &str = "setXacmlPepRoute";

    /// prefix (the default) or exact.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyMatch {
        #[serde(rename = "prefix")]
        Prefix,
        #[serde(rename = "exact")]
        Exact,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyMethods {
        V1(Vec<String>),
        String(String),
    }

    /// The form's authorization choice: an existing policy, a simple generated
    /// policy, or Public (anyone, a generated policy too). Empty is no choice,
    /// refused on a new route (STS-XACML-0263).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyAuthzKind {
        #[serde(rename = "policy")]
        Policy,
        #[serde(rename = "simple")]
        Simple,
        #[serde(rename = "public")]
        Public,
    }

    /// kind policy: what the PEP sends as the action-id; the method by default.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyAuthzPolicyActionModel {
        #[serde(rename = "method")]
        Method,
        #[serde(rename = "crud")]
        Crud,
        #[serde(rename = "read-write")]
        ReadWrite,
    }

    /// kind simple: the action model.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyAuthzActionModel {
        #[serde(rename = "crud")]
        Crud,
        #[serde(rename = "read-write")]
        ReadWrite,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyAuthzActions {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyAuthzRoleRead {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyAuthzRoleCreate {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyAuthzRoleUpdate {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyAuthzRoleDelete {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyAuthzRoleWrite {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyMechanisms {
        V1(Vec<String>),
        String(String),
    }

    /// With the form members and an existing route: the route page's tab the form
    /// is (2026-11-15). Only that part's members are read — settings: id, path,
    /// match, application and position; authentication: mechanisms, signals,
    /// multipleAccounts; authorization: methods and the authz members; identity:
    /// forwardCredentials and the identity members — and every other member keeps
    /// the stored route's value. A route that does not exist is STS-XACML-0230,
    /// another value STS-XACML-0256. Empty or absent: the members are the whole
    /// route.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyPart {
        #[serde(rename = "settings")]
        Settings,
        #[serde(rename = "authentication")]
        Authentication,
        #[serde(rename = "authorization")]
        Authorization,
        #[serde(rename = "identity")]
        Identity,
    }

    /// With the form members: the route's identity mode, which then replaces its
    /// identity (headers with `headerName`, `headerClaim` and `separator`). Without
    /// it, an edit keeps the identity.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyMode {
        #[serde(rename = "headers")]
        Headers,
        #[serde(rename = "saml")]
        Saml,
        #[serde(rename = "jwt")]
        Jwt,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyHeaderName {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyHeaderClaim {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name, as GET /admin-api/xacml/peps lists it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        /// The route as one object (id, path, match, methods, mechanisms,
        /// application, authorization, identity, forwardCredentials, signals,
        /// multipleAccounts), or its JSON, in place of the members below. `methods`
        /// and `authorization` are required (STS-XACML-0262, 0263).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub route: Option<sts_model_base::unions::StringOrObject>,
        /// The route's id; one already in the list is replaced where it stands,
        /// keeping its identity.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        /// The path the route matches.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        /// prefix (the default) or exact.
        #[serde(rename = "match", default, skip_serializing_if = "Option::is_none")]
        pub match_: Option<BodyMatch>,
        /// The methods it allows, from GET, HEAD, POST, PUT, PATCH, DELETE and
        /// OPTIONS: all seven for any, none for deny-all (every request on it is
        /// refused). Absent with no `methodsGiven` is not stated, which is refused
        /// (STS-XACML-0262).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub methods: Option<BodyMethods>,
        /// "true" when the form drew the method boxes, so that no `methods` is the
        /// empty list (deny-all) rather than not stated.
        #[serde(rename = "methodsGiven", default, skip_serializing_if = "Option::is_none")]
        pub methods_given: Option<sts_model_base::unions::BoolOrString>,
        /// The route's authorization as one object, { kind: policy | simple |
        /// public, policy, resource, actionModel: method | crud | read-write,
        /// roles: { action: [role] } }, in place of the authz members below. On an
        /// edit, absent keeps the route's own.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorization: Option<sts_model_base::unions::StringOrObject>,
        /// The form's authorization choice: an existing policy, a simple generated
        /// policy, or Public (anyone, a generated policy too). Empty is no choice,
        /// refused on a new route (STS-XACML-0263).
        #[serde(rename = "authzKind", default, skip_serializing_if = "Option::is_none")]
        pub authz_kind: Option<BodyAuthzKind>,
        /// kind policy: the existing policy's name in this realm's repository.
        #[serde(rename = "authzPolicy", default, skip_serializing_if = "Option::is_none")]
        pub authz_policy: Option<String>,
        /// kind policy: what the PEP sends as the action-id; the method by default.
        #[serde(rename = "authzPolicyActionModel", default, skip_serializing_if = "Option::is_none")]
        pub authz_policy_action_model: Option<BodyAuthzPolicyActionModel>,
        /// The resource-id sent, an absolute URI. Empty: for a simple or public
        /// route the proxy's base URL and the path; for an existing policy the
        /// request's path.
        #[serde(rename = "authzResource", default, skip_serializing_if = "Option::is_none")]
        pub authz_resource: Option<String>,
        /// kind simple: the action model.
        #[serde(rename = "authzActionModel", default, skip_serializing_if = "Option::is_none")]
        pub authz_action_model: Option<BodyAuthzActionModel>,
        /// kind simple: the actions permitted, each of the model's: create, read,
        /// update, delete, or read, write.
        #[serde(rename = "authzActions", default, skip_serializing_if = "Option::is_none")]
        pub authz_actions: Option<BodyAuthzActions>,
        /// kind simple: the configured roles that may take `read` (any of them),
        /// one to eight; the same for `authzRole.create`, `.update`, `.delete` and
        /// `.write`.
        #[serde(rename = "authzRole.read", default, skip_serializing_if = "Option::is_none")]
        pub authz_role_read: Option<BodyAuthzRoleRead>,
        /// kind simple: the roles that may create.
        #[serde(rename = "authzRole.create", default, skip_serializing_if = "Option::is_none")]
        pub authz_role_create: Option<BodyAuthzRoleCreate>,
        /// kind simple: the roles that may update.
        #[serde(rename = "authzRole.update", default, skip_serializing_if = "Option::is_none")]
        pub authz_role_update: Option<BodyAuthzRoleUpdate>,
        /// kind simple: the roles that may delete.
        #[serde(rename = "authzRole.delete", default, skip_serializing_if = "Option::is_none")]
        pub authz_role_delete: Option<BodyAuthzRoleDelete>,
        /// kind simple: the roles that may write.
        #[serde(rename = "authzRole.write", default, skip_serializing_if = "Option::is_none")]
        pub authz_role_write: Option<BodyAuthzRoleWrite>,
        /// How a caller is authenticated: session, oauth2, saml2, basic.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mechanisms: Option<BodyMechanisms>,
        /// The identifier of the application in this realm's registry the route
        /// fronts.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        /// Whether the caller's own credential is forwarded upstream.
        #[serde(rename = "forwardCredentials", default, skip_serializing_if = "Option::is_none")]
        pub forward_credentials: Option<sts_model_base::unions::BoolOrString>,
        /// Whether a session route's sign-out reaches the proxy by CAEP/RISC (true,
        /// the default) or by POST /xacml/pep/session.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signals: Option<sts_model_base::unions::BoolOrString>,
        /// true lets one browser hold several signed-in accounts on this session
        /// route and switch the active one at /.iya-pep/accounts; false (the
        /// default) is one sign-in per browser. Only on a route whose mechanisms
        /// include session (STS-XACML-0257).
        #[serde(rename = "multipleAccounts", default, skip_serializing_if = "Option::is_none")]
        pub multiple_accounts: Option<sts_model_base::unions::BoolOrString>,
        /// Where the route goes in the list, from 0; the first route that matches
        /// wins. A replaced route keeps its place unless this is given.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub position: Option<i64>,
        /// With the form members and an existing route: the route page's tab the
        /// form is (2026-11-15). Only that part's members are read — settings: id,
        /// path, match, application and position; authentication: mechanisms,
        /// signals, multipleAccounts; authorization: methods and the authz members;
        /// identity: forwardCredentials and the identity members — and every other
        /// member keeps the stored route's value. A route that does not exist is
        /// STS-XACML-0230, another value STS-XACML-0256. Empty or absent: the
        /// members are the whole route.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub part: Option<BodyPart>,
        /// The route being edited, when it is not `id`: the route's own page
        /// renames a route by sending its current id here and the new one as `id`.
        /// An unknown route is STS-XACML-0230, and a new id another route holds is
        /// STS-XACML-0192.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub from: Option<String>,
        /// With the form members: the route's identity mode, which then replaces
        /// its identity (headers with `headerName`, `headerClaim` and `separator`).
        /// Without it, an edit keeps the identity.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<BodyMode>,
        /// mode headers: the header names, paired by position with `headerClaim`; a
        /// row with no name is left out.
        #[serde(rename = "headerName", default, skip_serializing_if = "Option::is_none")]
        pub header_name: Option<BodyHeaderName>,
        /// mode headers: the claim each header carries: sub, username, email, name,
        /// given_name, family_name, groups, mechanism, acr or amr.
        #[serde(rename = "headerClaim", default, skip_serializing_if = "Option::is_none")]
        pub header_claim: Option<BodyHeaderClaim>,
        /// mode headers: the one character that joins a claim's several values; ,
        /// when empty.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub separator: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepProxyAnswer;
}

/// Map an application to one route of a remote PEP's reverse proxy
pub mod set_xacml_pep_route_application {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-pep-route-application";
    pub const OPERATION_ID: &str = "setXacmlPepRouteApplication";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name, as GET /admin-api/xacml/peps lists it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        /// The route's id.
        pub route: String,
        /// The application's identifier in this realm's registry.
        pub application: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepProxyAnswer;
}

/// Set one route's authorization: an existing policy, a simple generated
/// policy, or Public
pub mod set_xacml_pep_route_authorization {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-pep-route-authorization";
    pub const OPERATION_ID: &str = "setXacmlPepRouteAuthorization";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name, as GET /admin-api/xacml/peps lists it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        /// The route's id.
        pub route: String,
        /// { kind: policy | simple | public, policy, resource, actionModel: method
        /// | crud | read-write, roles: { action: [role] } }, or its JSON. The
        /// console's form members (authzKind, authzPolicy, authzPolicyActionModel,
        /// authzResource, authzActionModel, authzActions, authzRole.<action>) are
        /// read in its place.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorization: Option<sts_model_base::unions::StringOrObject>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepProxyAnswer;
}

/// Set how one reverse-proxy route forwards the identity to its application
pub mod set_xacml_pep_route_identity {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-pep-route-identity";
    pub const OPERATION_ID: &str = "setXacmlPepRouteIdentity";

    /// How the identity reaches the application.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyMode {
        #[serde(rename = "headers")]
        Headers,
        #[serde(rename = "saml")]
        Saml,
        #[serde(rename = "jwt")]
        Jwt,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name, as GET /admin-api/xacml/peps lists it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        /// The route's `id` in that PEP's configuration.
        pub route: String,
        /// How the identity reaches the application.
        pub mode: BodyMode,
        /// Mode headers: the header names, one per row of the console's table.
        #[serde(rename = "headerName", default, skip_serializing_if = "Option::is_none")]
        pub header_name: Option<Vec<String>>,
        /// Mode headers: the claim each row's header carries, by position.
        #[serde(rename = "headerClaim", default, skip_serializing_if = "Option::is_none")]
        pub header_claim: Option<Vec<String>>,
        /// Mode headers: the one character a list claim (groups, amr) is joined
        /// with.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub separator: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepProxyAnswer;
}

/// Set a remote PEP's managed settings, over its environment
pub mod set_xacml_pep_settings {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-pep-settings";
    pub const OPERATION_ID: &str = "setXacmlPepSettings";

    /// Sets `bias` at the PEP; absent, null or empty is not set, so the PEP uses
    /// its environment variable or its default.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyBias {
        #[serde(rename = "deny-biased")]
        DenyBiased,
        #[serde(rename = "permit-biased")]
        PermitBiased,
    }

    /// Sets `logLevel` at the PEP; absent, null or empty is not set, so the PEP
    /// uses its environment variable or its default.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyLogLevel {
        #[serde(rename = "trace")]
        Trace,
        #[serde(rename = "debug")]
        Debug,
        #[serde(rename = "info")]
        Info,
        #[serde(rename = "warn")]
        Warn,
        #[serde(rename = "error")]
        Error,
        #[serde(rename = "fatal")]
        Fatal,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name, as GET /admin-api/xacml/peps lists it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
        /// The settings as one object, in place of the members below. Validated
        /// whole by the handler, which refuses a member that is not a setting by
        /// name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<serde_json::Map<String, serde_json::Value>>,
        /// Sets `description` at the PEP; absent, null or empty is not set, so the
        /// PEP uses its environment variable or its default.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        /// Sets `resource` at the PEP; absent, null or empty is not set, so the PEP
        /// uses its environment variable or its default.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        /// Sets `notifyUrl` at the PEP; absent, null or empty is not set, so the
        /// PEP uses its environment variable or its default.
        #[serde(rename = "notifyUrl", default, skip_serializing_if = "Option::is_none")]
        pub notify_url: Option<String>,
        /// Sets `bias` at the PEP; absent, null or empty is not set, so the PEP
        /// uses its environment variable or its default.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub bias: Option<BodyBias>,
        /// Sets `pip` at the PEP; absent, null or empty is not set, so the PEP uses
        /// its environment variable or its default.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pip: Option<bool>,
        /// Sets `pollIntervalMs` at the PEP; absent, null or empty is not set, so
        /// the PEP uses its environment variable or its default.
        #[serde(rename = "pollIntervalMs", default, skip_serializing_if = "Option::is_none")]
        pub poll_interval_ms: Option<i64>,
        /// Sets `heartbeatIntervalMs` at the PEP; absent, null or empty is not set,
        /// so the PEP uses its environment variable or its default.
        #[serde(rename = "heartbeatIntervalMs", default, skip_serializing_if = "Option::is_none")]
        pub heartbeat_interval_ms: Option<i64>,
        /// Sets `backoffMaxMs` at the PEP; absent, null or empty is not set, so the
        /// PEP uses its environment variable or its default.
        #[serde(rename = "backoffMaxMs", default, skip_serializing_if = "Option::is_none")]
        pub backoff_max_ms: Option<i64>,
        /// Sets `timeoutMs` at the PEP; absent, null or empty is not set, so the
        /// PEP uses its environment variable or its default.
        #[serde(rename = "timeoutMs", default, skip_serializing_if = "Option::is_none")]
        pub timeout_ms: Option<i64>,
        /// Sets `maxBodyBytes` at the PEP; absent, null or empty is not set, so the
        /// PEP uses its environment variable or its default.
        #[serde(rename = "maxBodyBytes", default, skip_serializing_if = "Option::is_none")]
        pub max_body_bytes: Option<i64>,
        /// Sets `httpsReloadIntervalMs` at the PEP; absent, null or empty is not
        /// set, so the PEP uses its environment variable or its default.
        #[serde(rename = "httpsReloadIntervalMs", default, skip_serializing_if = "Option::is_none")]
        pub https_reload_interval_ms: Option<i64>,
        /// Sets `logLevel` at the PEP; absent, null or empty is not set, so the PEP
        /// uses its environment variable or its default.
        #[serde(rename = "logLevel", default, skip_serializing_if = "Option::is_none")]
        pub log_level: Option<BodyLogLevel>,
        /// Sets `authzen` at the PEP; absent, null or empty is not set, so the PEP
        /// uses its environment variable or its default.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authzen: Option<bool>,
        /// Sets `authzenPdpIdentifier` at the PEP; absent, null or empty is not
        /// set, so the PEP uses its environment variable or its default.
        #[serde(rename = "authzenPdpIdentifier", default, skip_serializing_if = "Option::is_none")]
        pub authzen_pdp_identifier: Option<String>,
        /// Sets `authzenForwardTimeoutMs` at the PEP; absent, null or empty is not
        /// set, so the PEP uses its environment variable or its default.
        #[serde(rename = "authzenForwardTimeoutMs", default, skip_serializing_if = "Option::is_none")]
        pub authzen_forward_timeout_ms: Option<i64>,
        /// Sets `proxySessionRecheckMs` at the PEP; absent, null or empty is not
        /// set, so the PEP uses its environment variable or its default.
        #[serde(rename = "proxySessionRecheckMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_session_recheck_ms: Option<i64>,
        /// Sets `proxySessionTtlMs` at the PEP; absent, null or empty is not set,
        /// so the PEP uses its environment variable or its default.
        #[serde(rename = "proxySessionTtlMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_session_ttl_ms: Option<i64>,
        /// Sets `proxyMaxSessions` at the PEP; absent, null or empty is not set, so
        /// the PEP uses its environment variable or its default.
        #[serde(rename = "proxyMaxSessions", default, skip_serializing_if = "Option::is_none")]
        pub proxy_max_sessions: Option<i64>,
        /// Sets `proxyMaxAccounts` at the PEP: the most accounts one browser holds
        /// on a route with `multipleAccounts`; absent, null or empty is not set, so
        /// the PEP uses PEP_PROXY_MAX_ACCOUNTS or its default, 5.
        #[serde(rename = "proxyMaxAccounts", default, skip_serializing_if = "Option::is_none")]
        pub proxy_max_accounts: Option<i64>,
        /// Sets `proxyJwksTtlMs` at the PEP; absent, null or empty is not set, so
        /// the PEP uses its environment variable or its default.
        #[serde(rename = "proxyJwksTtlMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_jwks_ttl_ms: Option<i64>,
        /// Sets `proxyUpstreamInsecure` at the PEP; absent, null or empty is not
        /// set, so the PEP uses its environment variable or its default.
        #[serde(rename = "proxyUpstreamInsecure", default, skip_serializing_if = "Option::is_none")]
        pub proxy_upstream_insecure: Option<bool>,
        /// Sets `proxyRpAllowInsecure` at the PEP; absent, null or empty is not
        /// set, so the PEP uses its environment variable or its default.
        #[serde(rename = "proxyRpAllowInsecure", default, skip_serializing_if = "Option::is_none")]
        pub proxy_rp_allow_insecure: Option<bool>,
        /// Sets `proxySignalsPollMs` at the PEP; absent, null or empty is not set,
        /// so the PEP uses its environment variable or its default.
        #[serde(rename = "proxySignalsPollMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_signals_poll_ms: Option<i64>,
        /// Sets `proxySignalsStaleMs` at the PEP; absent, null or empty is not set,
        /// so the PEP uses its environment variable or its default.
        #[serde(rename = "proxySignalsStaleMs", default, skip_serializing_if = "Option::is_none")]
        pub proxy_signals_stale_ms: Option<i64>,
        /// Sets `proxyStripCookies` at the PEP: more cookie names the reverse proxy
        /// never forwards upstream, beside this service's own, separated by commas,
        /// a trailing `*` a prefix; absent, null or empty is not set, so the PEP
        /// uses PEP_PROXY_STRIP_COOKIES or its default, none.
        #[serde(rename = "proxyStripCookies", default, skip_serializing_if = "Option::is_none")]
        pub proxy_strip_cookies: Option<String>,
        /// Sets `auditEnabled` at the PEP: whether it sends its decision records to
        /// this service's audit log (#1827); absent, null or empty is not set, so
        /// the PEP uses PEP_AUDIT or its default, true.
        #[serde(rename = "auditEnabled", default, skip_serializing_if = "Option::is_none")]
        pub audit_enabled: Option<bool>,
        /// Sets `auditIntervalMs` at the PEP: how often its queued decision records
        /// are sent; absent, null or empty is not set, so the PEP uses
        /// PEP_AUDIT_INTERVAL_MS or its default, 5000.
        #[serde(rename = "auditIntervalMs", default, skip_serializing_if = "Option::is_none")]
        pub audit_interval_ms: Option<i64>,
        /// Sets `auditBatch` at the PEP: the most decision records in one request;
        /// absent, null or empty is not set, so the PEP uses PEP_AUDIT_BATCH or its
        /// default, 200.
        #[serde(rename = "auditBatch", default, skip_serializing_if = "Option::is_none")]
        pub audit_batch: Option<i64>,
        /// Sets `auditBuffer` at the PEP: the most decision records queued, a lower
        /// value applying to new records; absent, null or empty is not set, so the
        /// PEP uses PEP_AUDIT_BUFFER or its default, 10000.
        #[serde(rename = "auditBuffer", default, skip_serializing_if = "Option::is_none")]
        pub audit_buffer: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepSettingsAnswer;
}

/// Choose the policy the PDP starts from
pub mod set_xacml_root_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/set-root";
    pub const OPERATION_ID: &str = "setXacmlRootPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The policy's directory entry name.
        pub name: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors107;
}

/// Tell one remote PEP to pull everything again now
pub mod sync_xacml_pep {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/xacml/sync-pep";
    pub const OPERATION_ID: &str = "syncXacmlPep";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The registered PEP's name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// The registered PEP's name under the member GET /admin-api/xacml/peps
        /// calls it, ?pep= (2026-11-14). Send `pep` or `name`; both, they must name
        /// the same PEP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pep: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::XacmlPepSyncAnswer;
}

/// Reads `value` as the JSON body of `operation_id`; `None` when the
/// operation takes no JSON body.
pub fn read_body(operation_id: &str, value: &serde_json::Value)
    -> Option<Result<(), serde_json::Error>> {
    match operation_id {
        "clearConditionalAccess" => Some(serde_json::from_value::<clear_conditional_access::Body>(value.clone()).map(|_| ())),
        "exportConditionalAccess" => Some(serde_json::from_value::<export_conditional_access::Body>(value.clone()).map(|_| ())),
        "historyConditionalAccess" => Some(serde_json::from_value::<history_conditional_access::Body>(value.clone()).map(|_| ())),
        "importConditionalAccess" => Some(serde_json::from_value::<import_conditional_access::Body>(value.clone()).map(|_| ())),
        "removeConditionalAccess" => Some(serde_json::from_value::<remove_conditional_access::Body>(value.clone()).map(|_| ())),
        "saveConditionalAccess" => Some(serde_json::from_value::<save_conditional_access::Body>(value.clone()).map(|_| ())),
        "simulateConditionalAccess" => Some(serde_json::from_value::<simulate_conditional_access::Body>(value.clone()).map(|_| ())),
        "reportPepDecisions" => Some(serde_json::from_value::<report_pep_decisions::Body>(value.clone()).map(|_| ())),
        "addXacmlAlternative" => Some(serde_json::from_value::<add_xacml_alternative::Body>(value.clone()).map(|_| ())),
        "addXacmlArgument" => Some(serde_json::from_value::<add_xacml_argument::Body>(value.clone()).map(|_| ())),
        "addXacmlAssignment" => Some(serde_json::from_value::<add_xacml_assignment::Body>(value.clone()).map(|_| ())),
        "addXacmlCondition" => Some(serde_json::from_value::<add_xacml_condition::Body>(value.clone()).map(|_| ())),
        "addXacmlMatch" => Some(serde_json::from_value::<add_xacml_match::Body>(value.clone()).map(|_| ())),
        "addXacmlPepClusterMember" => Some(serde_json::from_value::<add_xacml_pep_cluster_member::Body>(value.clone()).map(|_| ())),
        "addXacmlPolicyToSet" => Some(serde_json::from_value::<add_xacml_policy_to_set::Body>(value.clone()).map(|_| ())),
        "addXacmlPolicyAdvice" => Some(serde_json::from_value::<add_xacml_policy_advice::Body>(value.clone()).map(|_| ())),
        "addXacmlPolicyObligation" => Some(serde_json::from_value::<add_xacml_policy_obligation::Body>(value.clone()).map(|_| ())),
        "addXacmlPolicyReference" => Some(serde_json::from_value::<add_xacml_policy_reference::Body>(value.clone()).map(|_| ())),
        "addXacmlPolicySetToSet" => Some(serde_json::from_value::<add_xacml_policy_set_to_set::Body>(value.clone()).map(|_| ())),
        "addXacmlPolicySetReference" => Some(serde_json::from_value::<add_xacml_policy_set_reference::Body>(value.clone()).map(|_| ())),
        "addXacmlRule" => Some(serde_json::from_value::<add_xacml_rule::Body>(value.clone()).map(|_| ())),
        "addXacmlRuleAdvice" => Some(serde_json::from_value::<add_xacml_rule_advice::Body>(value.clone()).map(|_| ())),
        "addXacmlRuleObligation" => Some(serde_json::from_value::<add_xacml_rule_obligation::Body>(value.clone()).map(|_| ())),
        "addXacmlTargetClause" => Some(serde_json::from_value::<add_xacml_target_clause::Body>(value.clone()).map(|_| ())),
        "addXacmlVariable" => Some(serde_json::from_value::<add_xacml_variable::Body>(value.clone()).map(|_| ())),
        "approveAuthzenAccessRequest" => Some(serde_json::from_value::<approve_authzen_access_request::Body>(value.clone()).map(|_| ())),
        "cancelAuthzenAccessRequest" => Some(serde_json::from_value::<cancel_authzen_access_request::Body>(value.clone()).map(|_| ())),
        "denyAuthzenAccessRequest" => Some(serde_json::from_value::<deny_authzen_access_request::Body>(value.clone()).map(|_| ())),
        "removeAuthzenAttribute" => Some(serde_json::from_value::<remove_authzen_attribute::Body>(value.clone()).map(|_| ())),
        "revokeAuthzenAccessRequest" => Some(serde_json::from_value::<revoke_authzen_access_request::Body>(value.clone()).map(|_| ())),
        "setAuthzenAttribute" => Some(serde_json::from_value::<set_authzen_attribute::Body>(value.clone()).map(|_| ())),
        "setAuthzenCallbacks" => Some(serde_json::from_value::<set_authzen_callbacks::Body>(value.clone()).map(|_| ())),
        "setAuthzenScope" => Some(serde_json::from_value::<set_authzen_scope::Body>(value.clone()).map(|_| ())),
        "clearXacmlPepApplication" => Some(serde_json::from_value::<clear_xacml_pep_application::Body>(value.clone()).map(|_| ())),
        "clearXacmlPepProxy" => Some(serde_json::from_value::<clear_xacml_pep_proxy::Body>(value.clone()).map(|_| ())),
        "clearXacmlPepSettings" => Some(serde_json::from_value::<clear_xacml_pep_settings::Body>(value.clone()).map(|_| ())),
        "createXacmlPolicy" => Some(serde_json::from_value::<create_xacml_policy::Body>(value.clone()).map(|_| ())),
        "createXacmlPepCluster" => Some(serde_json::from_value::<create_xacml_pep_cluster::Body>(value.clone()).map(|_| ())),
        "deleteXacmlPolicy" => Some(serde_json::from_value::<delete_xacml_policy::Body>(value.clone()).map(|_| ())),
        "deleteXacmlPepCluster" => Some(serde_json::from_value::<delete_xacml_pep_cluster::Body>(value.clone()).map(|_| ())),
        "disableXacmlPolicy" => Some(serde_json::from_value::<disable_xacml_policy::Body>(value.clone()).map(|_| ())),
        "disableXacmlPep" => Some(serde_json::from_value::<disable_xacml_pep::Body>(value.clone()).map(|_| ())),
        "editXacmlApply" => Some(serde_json::from_value::<edit_xacml_apply::Body>(value.clone()).map(|_| ())),
        "editXacmlAssignment" => Some(serde_json::from_value::<edit_xacml_assignment::Body>(value.clone()).map(|_| ())),
        "editXacmlDesignator" => Some(serde_json::from_value::<edit_xacml_designator::Body>(value.clone()).map(|_| ())),
        "editXacmlFunctionReference" => Some(serde_json::from_value::<edit_xacml_function_reference::Body>(value.clone()).map(|_| ())),
        "editXacmlMatch" => Some(serde_json::from_value::<edit_xacml_match::Body>(value.clone()).map(|_| ())),
        "editXacmlObligation" => Some(serde_json::from_value::<edit_xacml_obligation::Body>(value.clone()).map(|_| ())),
        "editXacmlPolicy" => Some(serde_json::from_value::<edit_xacml_policy::Body>(value.clone()).map(|_| ())),
        "editXacmlReference" => Some(serde_json::from_value::<edit_xacml_reference::Body>(value.clone()).map(|_| ())),
        "editXacmlRule" => Some(serde_json::from_value::<edit_xacml_rule::Body>(value.clone()).map(|_| ())),
        "editXacmlSelector" => Some(serde_json::from_value::<edit_xacml_selector::Body>(value.clone()).map(|_| ())),
        "editXacmlValue" => Some(serde_json::from_value::<edit_xacml_value::Body>(value.clone()).map(|_| ())),
        "renameXacmlVariable" => Some(serde_json::from_value::<rename_xacml_variable::Body>(value.clone()).map(|_| ())),
        "enableXacmlPolicy" => Some(serde_json::from_value::<enable_xacml_policy::Body>(value.clone()).map(|_| ())),
        "enableXacmlPep" => Some(serde_json::from_value::<enable_xacml_pep::Body>(value.clone()).map(|_| ())),
        "forgetXacmlPep" => Some(serde_json::from_value::<forget_xacml_pep::Body>(value.clone()).map(|_| ())),
        "generateXacmlPepClusterRoutePolicy" => Some(serde_json::from_value::<generate_xacml_pep_cluster_route_policy::Body>(value.clone()).map(|_| ())),
        "generateXacmlPepRoutePolicy" => Some(serde_json::from_value::<generate_xacml_pep_route_policy::Body>(value.clone()).map(|_| ())),
        "importXacmlAlfa" => Some(serde_json::from_value::<import_xacml_alfa::Body>(value.clone()).map(|_| ())),
        "issueXacmlPepCertificate" => Some(serde_json::from_value::<issue_xacml_pep_certificate::Body>(value.clone()).map(|_| ())),
        "issueXacmlPepCredential" => Some(serde_json::from_value::<issue_xacml_pep_credential::Body>(value.clone()).map(|_| ())),
        "removeXacmlNode" => Some(serde_json::from_value::<remove_xacml_node::Body>(value.clone()).map(|_| ())),
        "removeXacmlPepClusterListener" => Some(serde_json::from_value::<remove_xacml_pep_cluster_listener::Body>(value.clone()).map(|_| ())),
        "removeXacmlPepClusterMember" => Some(serde_json::from_value::<remove_xacml_pep_cluster_member::Body>(value.clone()).map(|_| ())),
        "removeXacmlPepClusterRoute" => Some(serde_json::from_value::<remove_xacml_pep_cluster_route::Body>(value.clone()).map(|_| ())),
        "removeXacmlPepListener" => Some(serde_json::from_value::<remove_xacml_pep_listener::Body>(value.clone()).map(|_| ())),
        "removeXacmlPepRoute" => Some(serde_json::from_value::<remove_xacml_pep_route::Body>(value.clone()).map(|_| ())),
        "renewXacmlPepListenerCertificate" => Some(serde_json::from_value::<renew_xacml_pep_listener_certificate::Body>(value.clone()).map(|_| ())),
        "setXacmlApply" => Some(serde_json::from_value::<set_xacml_apply::Body>(value.clone()).map(|_| ())),
        "setXacmlDesignator" => Some(serde_json::from_value::<set_xacml_designator::Body>(value.clone()).map(|_| ())),
        "setXacmlExpressionFunction" => Some(serde_json::from_value::<set_xacml_expression_function::Body>(value.clone()).map(|_| ())),
        "setXacmlExpressionSelector" => Some(serde_json::from_value::<set_xacml_expression_selector::Body>(value.clone()).map(|_| ())),
        "setXacmlValue" => Some(serde_json::from_value::<set_xacml_value::Body>(value.clone()).map(|_| ())),
        "setXacmlVariable" => Some(serde_json::from_value::<set_xacml_variable::Body>(value.clone()).map(|_| ())),
        "setXacmlPepApplication" => Some(serde_json::from_value::<set_xacml_pep_application::Body>(value.clone()).map(|_| ())),
        "setXacmlPepClusterListener" => Some(serde_json::from_value::<set_xacml_pep_cluster_listener::Body>(value.clone()).map(|_| ())),
        "setXacmlPepClusterMember" => Some(serde_json::from_value::<set_xacml_pep_cluster_member::Body>(value.clone()).map(|_| ())),
        "setXacmlPepClusterProxy" => Some(serde_json::from_value::<set_xacml_pep_cluster_proxy::Body>(value.clone()).map(|_| ())),
        "setXacmlPepClusterRoute" => Some(serde_json::from_value::<set_xacml_pep_cluster_route::Body>(value.clone()).map(|_| ())),
        "setXacmlPepClusterSettings" => Some(serde_json::from_value::<set_xacml_pep_cluster_settings::Body>(value.clone()).map(|_| ())),
        "setXacmlPepEnvironmentTuning" => Some(serde_json::from_value::<set_xacml_pep_environment_tuning::Body>(value.clone()).map(|_| ())),
        "setXacmlPepListener" => Some(serde_json::from_value::<set_xacml_pep_listener::Body>(value.clone()).map(|_| ())),
        "setXacmlPepProxy" => Some(serde_json::from_value::<set_xacml_pep_proxy::Body>(value.clone()).map(|_| ())),
        "setXacmlPepRoute" => Some(serde_json::from_value::<set_xacml_pep_route::Body>(value.clone()).map(|_| ())),
        "setXacmlPepRouteApplication" => Some(serde_json::from_value::<set_xacml_pep_route_application::Body>(value.clone()).map(|_| ())),
        "setXacmlPepRouteAuthorization" => Some(serde_json::from_value::<set_xacml_pep_route_authorization::Body>(value.clone()).map(|_| ())),
        "setXacmlPepRouteIdentity" => Some(serde_json::from_value::<set_xacml_pep_route_identity::Body>(value.clone()).map(|_| ())),
        "setXacmlPepSettings" => Some(serde_json::from_value::<set_xacml_pep_settings::Body>(value.clone()).map(|_| ())),
        "setXacmlRootPolicy" => Some(serde_json::from_value::<set_xacml_root_policy::Body>(value.clone()).map(|_| ())),
        "syncXacmlPep" => Some(serde_json::from_value::<sync_xacml_pep::Body>(value.clone()).map(|_| ())),
        _ => None,
    }
}

/// Reads `value` as the JSON answer of `operation_id` for `status`;
/// `None` when the model gives that status no JSON answer.
pub fn read_answer(operation_id: &str, status: u16, value: &serde_json::Value)
    -> Option<Result<(), serde_json::Error>> {
    match (operation_id, status) {
        ("getConditionalAccess", 200) => Some(serde_json::from_value::<get_conditional_access::Answer200>(value.clone()).map(|_| ())),
        ("clearConditionalAccess", 200) => Some(serde_json::from_value::<clear_conditional_access::Answer200>(value.clone()).map(|_| ())),
        ("exportConditionalAccess", 200) => Some(serde_json::from_value::<export_conditional_access::Answer200>(value.clone()).map(|_| ())),
        ("historyConditionalAccess", 200) => Some(serde_json::from_value::<history_conditional_access::Answer200>(value.clone()).map(|_| ())),
        ("importConditionalAccess", 200) => Some(serde_json::from_value::<import_conditional_access::Answer200>(value.clone()).map(|_| ())),
        ("removeConditionalAccess", 200) => Some(serde_json::from_value::<remove_conditional_access::Answer200>(value.clone()).map(|_| ())),
        ("saveConditionalAccess", 200) => Some(serde_json::from_value::<save_conditional_access::Answer200>(value.clone()).map(|_| ())),
        ("simulateConditionalAccess", 200) => Some(serde_json::from_value::<simulate_conditional_access::Answer200>(value.clone()).map(|_| ())),
        ("reportPepDecisions", 200) => Some(serde_json::from_value::<report_pep_decisions::Answer200>(value.clone()).map(|_| ())),
        ("getXacml", 200) => Some(serde_json::from_value::<get_xacml::Answer200>(value.clone()).map(|_| ())),
        ("addXacmlAlternative", 200) => Some(serde_json::from_value::<add_xacml_alternative::Answer200>(value.clone()).map(|_| ())),
        ("addXacmlArgument", 200) => Some(serde_json::from_value::<add_xacml_argument::Answer200>(value.clone()).map(|_| ())),
        ("addXacmlAssignment", 200) => Some(serde_json::from_value::<add_xacml_assignment::Answer200>(value.clone()).map(|_| ())),
        ("addXacmlCondition", 200) => Some(serde_json::from_value::<add_xacml_condition::Answer200>(value.clone()).map(|_| ())),
        ("addXacmlMatch", 200) => Some(serde_json::from_value::<add_xacml_match::Answer200>(value.clone()).map(|_| ())),
        ("addXacmlPepClusterMember", 200) => Some(serde_json::from_value::<add_xacml_pep_cluster_member::Answer200>(value.clone()).map(|_| ())),
        ("addXacmlPolicyToSet", 200) => Some(serde_json::from_value::<add_xacml_policy_to_set::Answer200>(value.clone()).map(|_| ())),
        ("addXacmlPolicyAdvice", 200) => Some(serde_json::from_value::<add_xacml_policy_advice::Answer200>(value.clone()).map(|_| ())),
        ("addXacmlPolicyObligation", 200) => Some(serde_json::from_value::<add_xacml_policy_obligation::Answer200>(value.clone()).map(|_| ())),
        ("addXacmlPolicyReference", 200) => Some(serde_json::from_value::<add_xacml_policy_reference::Answer200>(value.clone()).map(|_| ())),
        ("addXacmlPolicySetToSet", 200) => Some(serde_json::from_value::<add_xacml_policy_set_to_set::Answer200>(value.clone()).map(|_| ())),
        ("addXacmlPolicySetReference", 200) => Some(serde_json::from_value::<add_xacml_policy_set_reference::Answer200>(value.clone()).map(|_| ())),
        ("addXacmlRule", 200) => Some(serde_json::from_value::<add_xacml_rule::Answer200>(value.clone()).map(|_| ())),
        ("addXacmlRuleAdvice", 200) => Some(serde_json::from_value::<add_xacml_rule_advice::Answer200>(value.clone()).map(|_| ())),
        ("addXacmlRuleObligation", 200) => Some(serde_json::from_value::<add_xacml_rule_obligation::Answer200>(value.clone()).map(|_| ())),
        ("addXacmlTargetClause", 200) => Some(serde_json::from_value::<add_xacml_target_clause::Answer200>(value.clone()).map(|_| ())),
        ("addXacmlVariable", 200) => Some(serde_json::from_value::<add_xacml_variable::Answer200>(value.clone()).map(|_| ())),
        ("getXacmlAuthzen", 200) => Some(serde_json::from_value::<get_xacml_authzen::Answer200>(value.clone()).map(|_| ())),
        ("approveAuthzenAccessRequest", 200) => Some(serde_json::from_value::<approve_authzen_access_request::Answer200>(value.clone()).map(|_| ())),
        ("cancelAuthzenAccessRequest", 200) => Some(serde_json::from_value::<cancel_authzen_access_request::Answer200>(value.clone()).map(|_| ())),
        ("denyAuthzenAccessRequest", 200) => Some(serde_json::from_value::<deny_authzen_access_request::Answer200>(value.clone()).map(|_| ())),
        ("removeAuthzenAttribute", 200) => Some(serde_json::from_value::<remove_authzen_attribute::Answer200>(value.clone()).map(|_| ())),
        ("revokeAuthzenAccessRequest", 200) => Some(serde_json::from_value::<revoke_authzen_access_request::Answer200>(value.clone()).map(|_| ())),
        ("setAuthzenAttribute", 200) => Some(serde_json::from_value::<set_authzen_attribute::Answer200>(value.clone()).map(|_| ())),
        ("setAuthzenCallbacks", 200) => Some(serde_json::from_value::<set_authzen_callbacks::Answer200>(value.clone()).map(|_| ())),
        ("setAuthzenScope", 200) => Some(serde_json::from_value::<set_authzen_scope::Answer200>(value.clone()).map(|_| ())),
        ("clearXacmlPepApplication", 200) => Some(serde_json::from_value::<clear_xacml_pep_application::Answer200>(value.clone()).map(|_| ())),
        ("clearXacmlPepProxy", 200) => Some(serde_json::from_value::<clear_xacml_pep_proxy::Answer200>(value.clone()).map(|_| ())),
        ("clearXacmlPepSettings", 200) => Some(serde_json::from_value::<clear_xacml_pep_settings::Answer200>(value.clone()).map(|_| ())),
        ("createXacmlPolicy", 200) => Some(serde_json::from_value::<create_xacml_policy::Answer200>(value.clone()).map(|_| ())),
        ("createXacmlPepCluster", 200) => Some(serde_json::from_value::<create_xacml_pep_cluster::Answer200>(value.clone()).map(|_| ())),
        ("getXacmlDecision", 200) => Some(serde_json::from_value::<get_xacml_decision::Answer200>(value.clone()).map(|_| ())),
        ("deleteXacmlPolicy", 200) => Some(serde_json::from_value::<delete_xacml_policy::Answer200>(value.clone()).map(|_| ())),
        ("deleteXacmlPepCluster", 200) => Some(serde_json::from_value::<delete_xacml_pep_cluster::Answer200>(value.clone()).map(|_| ())),
        ("disableXacmlPolicy", 200) => Some(serde_json::from_value::<disable_xacml_policy::Answer200>(value.clone()).map(|_| ())),
        ("disableXacmlPep", 200) => Some(serde_json::from_value::<disable_xacml_pep::Answer200>(value.clone()).map(|_| ())),
        ("editXacmlApply", 200) => Some(serde_json::from_value::<edit_xacml_apply::Answer200>(value.clone()).map(|_| ())),
        ("editXacmlAssignment", 200) => Some(serde_json::from_value::<edit_xacml_assignment::Answer200>(value.clone()).map(|_| ())),
        ("editXacmlDesignator", 200) => Some(serde_json::from_value::<edit_xacml_designator::Answer200>(value.clone()).map(|_| ())),
        ("editXacmlFunctionReference", 200) => Some(serde_json::from_value::<edit_xacml_function_reference::Answer200>(value.clone()).map(|_| ())),
        ("editXacmlMatch", 200) => Some(serde_json::from_value::<edit_xacml_match::Answer200>(value.clone()).map(|_| ())),
        ("editXacmlObligation", 200) => Some(serde_json::from_value::<edit_xacml_obligation::Answer200>(value.clone()).map(|_| ())),
        ("editXacmlPolicy", 200) => Some(serde_json::from_value::<edit_xacml_policy::Answer200>(value.clone()).map(|_| ())),
        ("editXacmlReference", 200) => Some(serde_json::from_value::<edit_xacml_reference::Answer200>(value.clone()).map(|_| ())),
        ("editXacmlRule", 200) => Some(serde_json::from_value::<edit_xacml_rule::Answer200>(value.clone()).map(|_| ())),
        ("editXacmlSelector", 200) => Some(serde_json::from_value::<edit_xacml_selector::Answer200>(value.clone()).map(|_| ())),
        ("editXacmlValue", 200) => Some(serde_json::from_value::<edit_xacml_value::Answer200>(value.clone()).map(|_| ())),
        ("renameXacmlVariable", 200) => Some(serde_json::from_value::<rename_xacml_variable::Answer200>(value.clone()).map(|_| ())),
        ("getXacmlEditor", 200) => Some(serde_json::from_value::<get_xacml_editor::Answer200>(value.clone()).map(|_| ())),
        ("enableXacmlPolicy", 200) => Some(serde_json::from_value::<enable_xacml_policy::Answer200>(value.clone()).map(|_| ())),
        ("enableXacmlPep", 200) => Some(serde_json::from_value::<enable_xacml_pep::Answer200>(value.clone()).map(|_| ())),
        ("forgetXacmlPep", 200) => Some(serde_json::from_value::<forget_xacml_pep::Answer200>(value.clone()).map(|_| ())),
        ("generateXacmlPepClusterRoutePolicy", 200) => Some(serde_json::from_value::<generate_xacml_pep_cluster_route_policy::Answer200>(value.clone()).map(|_| ())),
        ("generateXacmlPepRoutePolicy", 200) => Some(serde_json::from_value::<generate_xacml_pep_route_policy::Answer200>(value.clone()).map(|_| ())),
        ("importXacmlAlfa", 200) => Some(serde_json::from_value::<import_xacml_alfa::Answer200>(value.clone()).map(|_| ())),
        ("issueXacmlPepCertificate", 200) => Some(serde_json::from_value::<issue_xacml_pep_certificate::Answer200>(value.clone()).map(|_| ())),
        ("issueXacmlPepCredential", 200) => Some(serde_json::from_value::<issue_xacml_pep_credential::Answer200>(value.clone()).map(|_| ())),
        ("getXacmlMonitor", 200) => Some(serde_json::from_value::<get_xacml_monitor::Answer200>(value.clone()).map(|_| ())),
        ("getXacmlPepClusters", 200) => Some(serde_json::from_value::<get_xacml_pep_clusters::Answer200>(value.clone()).map(|_| ())),
        ("getXacmlPeps", 200) => Some(serde_json::from_value::<get_xacml_peps::Answer200>(value.clone()).map(|_| ())),
        ("getXacmlPolicies", 200) => Some(serde_json::from_value::<get_xacml_policies::Answer200>(value.clone()).map(|_| ())),
        ("removeXacmlNode", 200) => Some(serde_json::from_value::<remove_xacml_node::Answer200>(value.clone()).map(|_| ())),
        ("removeXacmlPepClusterListener", 200) => Some(serde_json::from_value::<remove_xacml_pep_cluster_listener::Answer200>(value.clone()).map(|_| ())),
        ("removeXacmlPepClusterMember", 200) => Some(serde_json::from_value::<remove_xacml_pep_cluster_member::Answer200>(value.clone()).map(|_| ())),
        ("removeXacmlPepClusterRoute", 200) => Some(serde_json::from_value::<remove_xacml_pep_cluster_route::Answer200>(value.clone()).map(|_| ())),
        ("removeXacmlPepListener", 200) => Some(serde_json::from_value::<remove_xacml_pep_listener::Answer200>(value.clone()).map(|_| ())),
        ("removeXacmlPepRoute", 200) => Some(serde_json::from_value::<remove_xacml_pep_route::Answer200>(value.clone()).map(|_| ())),
        ("renewXacmlPepListenerCertificate", 200) => Some(serde_json::from_value::<renew_xacml_pep_listener_certificate::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlApply", 200) => Some(serde_json::from_value::<set_xacml_apply::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlDesignator", 200) => Some(serde_json::from_value::<set_xacml_designator::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlExpressionFunction", 200) => Some(serde_json::from_value::<set_xacml_expression_function::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlExpressionSelector", 200) => Some(serde_json::from_value::<set_xacml_expression_selector::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlValue", 200) => Some(serde_json::from_value::<set_xacml_value::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlVariable", 200) => Some(serde_json::from_value::<set_xacml_variable::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlPepApplication", 200) => Some(serde_json::from_value::<set_xacml_pep_application::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlPepClusterListener", 200) => Some(serde_json::from_value::<set_xacml_pep_cluster_listener::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlPepClusterMember", 200) => Some(serde_json::from_value::<set_xacml_pep_cluster_member::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlPepClusterProxy", 200) => Some(serde_json::from_value::<set_xacml_pep_cluster_proxy::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlPepClusterRoute", 200) => Some(serde_json::from_value::<set_xacml_pep_cluster_route::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlPepClusterSettings", 200) => Some(serde_json::from_value::<set_xacml_pep_cluster_settings::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlPepEnvironmentTuning", 200) => Some(serde_json::from_value::<set_xacml_pep_environment_tuning::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlPepListener", 200) => Some(serde_json::from_value::<set_xacml_pep_listener::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlPepProxy", 200) => Some(serde_json::from_value::<set_xacml_pep_proxy::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlPepRoute", 200) => Some(serde_json::from_value::<set_xacml_pep_route::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlPepRouteApplication", 200) => Some(serde_json::from_value::<set_xacml_pep_route_application::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlPepRouteAuthorization", 200) => Some(serde_json::from_value::<set_xacml_pep_route_authorization::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlPepRouteIdentity", 200) => Some(serde_json::from_value::<set_xacml_pep_route_identity::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlPepSettings", 200) => Some(serde_json::from_value::<set_xacml_pep_settings::Answer200>(value.clone()).map(|_| ())),
        ("setXacmlRootPolicy", 200) => Some(serde_json::from_value::<set_xacml_root_policy::Answer200>(value.clone()).map(|_| ())),
        ("syncXacmlPep", 200) => Some(serde_json::from_value::<sync_xacml_pep::Answer200>(value.clone()).map(|_| ())),
        _ => None,
    }
}
