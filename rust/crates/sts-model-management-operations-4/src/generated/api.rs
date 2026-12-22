// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// GENERATED from models/api/ (#1390, #444) by models/lib/rust_lib.mjs.
// Do not edit: change the model and run
// tests/tools/regenerate-model-docs.sh. tests/model_domain.js fails when
// this differs.

/// Every certificate this trust realm holds, or one of them with every X.509
/// field and its trust chain
pub mod get_certificates {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/certificates";
    pub const OPERATION_ID: &str = "getCertificates";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub certificate: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200CertificatesItemAppearancesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(rename = "where", default, skip_serializing_if = "Option::is_none")]
        pub where_: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200CertificatesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fingerprint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
        #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
        pub not_after: Option<String>,
        #[serde(rename = "selfIssued", default, skip_serializing_if = "Option::is_none")]
        pub self_issued: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub appearances: Option<Vec<Answer200CertificatesItemAppearancesItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AppearancesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(rename = "where", default, skip_serializing_if = "Option::is_none")]
        pub where_: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Pqc {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub algorithm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub family: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub standard: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ChainItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub position: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fingerprint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub role: Option<String>,
        #[serde(rename = "signatureValid", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub signature_valid: Option<Option<bool>>,
        #[serde(rename = "signedBy", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub signed_by: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expired: Option<bool>,
        #[serde(rename = "notYetValid", default, skip_serializing_if = "Option::is_none")]
        pub not_yet_valid: Option<bool>,
        #[serde(rename = "issuerMayCertify", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub issuer_may_certify: Option<Option<bool>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub anchor: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub certificate: Option<sts_model_management_components_4::WithFingerprintPemSummary>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub matched: Option<i64>,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub certificates: Option<Vec<Answer200CertificatesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ok: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub appearances: Option<Vec<Answer200AppearancesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pqc: Option<Answer200Pqc>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fingerprint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub certificate: Option<sts_model_management_components_4::WithFingerprintPemSummary>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chain: Option<Vec<Answer200ChainItem>>,
        #[serde(rename = "chainStatus", default, skip_serializing_if = "Option::is_none")]
        pub chain_status: Option<String>,
        #[serde(rename = "chainReason", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub chain_reason: Option<Option<String>>,
        #[serde(rename = "chainTrusted", default, skip_serializing_if = "Option::is_none")]
        pub chain_trusted: Option<bool>,
    }
}

/// This realm's mdoc Issuing Authority CA
pub mod get_mdoc_iaca {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/mdoc-iaca";
    pub const OPERATION_ID: &str = "getMdocIaca";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(rename = "certificatePem")]
        pub certificate_pem: String,
        pub subject: String,
        #[serde(rename = "notBefore")]
        pub not_before: String,
        #[serde(rename = "notAfter")]
        pub not_after: String,
    }
}

/// The credential issuer's own settings
pub mod get_oid4vci_settings {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/oid4vci-settings";
    pub const OPERATION_ID: &str = "getOid4vciSettings";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithPageTitleWhat;
}

/// How the OpenID4VCI issuer's last Credential Request arrived
pub mod get_last_credential_request {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/oid4vci/last-request";
    pub const OPERATION_ID: &str = "getLastCredentialRequest";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub seen: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub encrypted: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        #[serde(rename = "contentType", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub content_type: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub kid: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub alg: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub enc: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub at: Option<String>,
    }
}

/// What a wallet told the OpenID4VCI issuer about one credential
pub mod get_credential_notification {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/oid4vci/notifications";
    pub const OPERATION_ID: &str = "getCredentialNotification";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        pub id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200EventDescription {
        V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
        Bool(bool),
        Number(f64),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub notification_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub event: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub event_description: Option<Option<Answer200EventDescription>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub notified_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    }
}

/// The Verifier's own settings
pub mod get_oid4vp_settings {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/oid4vp-settings";
    pub const OPERATION_ID: &str = "getOid4vpSettings";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithPageTitleWhat;
}

/// This realm as an OpenID Federation entity: its role, Entity Configuration,
/// keys, subordinates, Trust Anchors and Trust Marks
pub mod get_oidfed {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/oidfed";
    pub const OPERATION_ID: &str = "getOidfed";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(rename = "keysPage", default, skip_serializing_if = "Option::is_none")]
        pub keys_page: Option<i64>,
        #[serde(rename = "subordinatesPage", default, skip_serializing_if = "Option::is_none")]
        pub subordinates_page: Option<i64>,
        #[serde(rename = "formerPage", default, skip_serializing_if = "Option::is_none")]
        pub former_page: Option<i64>,
        #[serde(rename = "anchorsPage", default, skip_serializing_if = "Option::is_none")]
        pub anchors_page: Option<i64>,
        #[serde(rename = "issuedPage", default, skip_serializing_if = "Option::is_none")]
        pub issued_page: Option<i64>,
        #[serde(rename = "heldPage", default, skip_serializing_if = "Option::is_none")]
        pub held_page: Option<i64>,
        #[serde(rename = "policiesPage", default, skip_serializing_if = "Option::is_none")]
        pub policies_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Endpoints {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub configuration: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fetch: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub list: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resolve: Option<String>,
        #[serde(rename = "trustMark", default, skip_serializing_if = "Option::is_none")]
        pub trust_mark: Option<String>,
        #[serde(rename = "trustMarkStatus", default, skip_serializing_if = "Option::is_none")]
        pub trust_mark_status: Option<String>,
        #[serde(rename = "trustMarkList", default, skip_serializing_if = "Option::is_none")]
        pub trust_mark_list: Option<String>,
        #[serde(rename = "historicalKeys", default, skip_serializing_if = "Option::is_none")]
        pub historical_keys: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub register: Option<String>,
        #[serde(rename = "extendedList", default, skip_serializing_if = "Option::is_none")]
        pub extended_list: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub collection: Option<String>,
        #[serde(rename = "subordinateEvents", default, skip_serializing_if = "Option::is_none")]
        pub subordinate_events: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200KeysItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub alg: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sealed: Option<bool>,
        #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub created_at: Option<Option<String>>,
        #[serde(rename = "activatedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub activated_at: Option<Option<String>>,
        #[serde(rename = "retiredAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub retired_at: Option<Option<String>>,
        #[serde(rename = "publishedUntil", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub published_until: Option<Option<String>>,
        #[serde(rename = "revokedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub revoked_at: Option<Option<String>>,
        #[serde(rename = "revokedReason", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub revoked_reason: Option<Option<String>>,
        #[serde(rename = "publicJwk", default, skip_serializing_if = "Option::is_none")]
        pub public_jwk: Option<sts_model_management_components_2::WithKtyUseAlg>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SubordinatesItemSuspended {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub at: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub reason: Option<Option<String>>,
        #[serde(rename = "informationUri", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub information_uri: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SubordinatesItemEventsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub iat: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub event: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub event_description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub information_uri: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SubordinatesItem {
        #[serde(rename = "entityId", default, skip_serializing_if = "Option::is_none")]
        pub entity_id: Option<String>,
        #[serde(rename = "localRealm", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub local_realm: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub implicit: Option<bool>,
        #[serde(rename = "entityTypes", default, skip_serializing_if = "Option::is_none")]
        pub entity_types: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub intermediate: Option<bool>,
        #[serde(rename = "metadataPolicy", default, skip_serializing_if = "Option::is_none")]
        pub metadata_policy: Option<sts_model_management_components_2::JwkSetMetadataDocumentMetadata>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub constraints: Option<sts_model_management_components_2::JwkSetMetadataDocumentMetadata>,
        #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub created_at: Option<Option<String>>,
        #[serde(rename = "updatedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub updated_at: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kids: Option<Vec<Option<String>>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub suspended: Option<Answer200SubordinatesItemSuspended>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub events: Option<Vec<Answer200SubordinatesItemEventsItem>>,
        #[serde(rename = "eventsTotal", default, skip_serializing_if = "Option::is_none")]
        pub events_total: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200FormerSubordinatesItemEventsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub iat: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub event: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub event_description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub information_uri: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200FormerSubordinatesItem {
        #[serde(rename = "entityId", default, skip_serializing_if = "Option::is_none")]
        pub entity_id: Option<String>,
        #[serde(rename = "localRealm", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub local_realm: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub events: Option<Vec<Answer200FormerSubordinatesItemEventsItem>>,
        #[serde(rename = "eventsTotal", default, skip_serializing_if = "Option::is_none")]
        pub events_total: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TrustAnchorsItem {
        #[serde(rename = "entityId", default, skip_serializing_if = "Option::is_none")]
        pub entity_id: Option<String>,
        #[serde(rename = "localRealm", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub local_realm: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kids: Option<Vec<Option<String>>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200MarkTypesItem {
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<String>,
        #[serde(rename = "lifetimeS", default, skip_serializing_if = "Option::is_none")]
        pub lifetime_s: Option<f64>,
        #[serde(rename = "logoUri", default, skip_serializing_if = "Option::is_none")]
        pub logo_uri: Option<String>,
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        pub ref_: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub delegation: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200MarkPoliciesItem {
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuers: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub owner: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200IssuedMarksItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sub: Option<String>,
        #[serde(rename = "issuedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub issued_at: Option<Option<String>>,
        #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub expires_at: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<String>,
        #[serde(rename = "revokedReason", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub revoked_reason: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200HeldMarksItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub iss: Option<String>,
        #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub expires_at: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Counts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub keys: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subordinates: Option<i64>,
        #[serde(rename = "formerSubordinates", default, skip_serializing_if = "Option::is_none")]
        pub former_subordinates: Option<i64>,
        #[serde(rename = "trustAnchors", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors: Option<i64>,
        #[serde(rename = "issuedMarks", default, skip_serializing_if = "Option::is_none")]
        pub issued_marks: Option<i64>,
        #[serde(rename = "heldMarks", default, skip_serializing_if = "Option::is_none")]
        pub held_marks: Option<i64>,
        #[serde(rename = "markPolicies", default, skip_serializing_if = "Option::is_none")]
        pub mark_policies: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Paging {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub keys: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subordinates: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(rename = "formerSubordinates", default, skip_serializing_if = "Option::is_none")]
        pub former_subordinates: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(rename = "trustAnchors", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(rename = "issuedMarks", default, skip_serializing_if = "Option::is_none")]
        pub issued_marks: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(rename = "heldMarks", default, skip_serializing_if = "Option::is_none")]
        pub held_marks: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(rename = "markPolicies", default, skip_serializing_if = "Option::is_none")]
        pub mark_policies: Option<sts_model_management_components_4::WithPagePagesPerPage>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(rename = "entityId", default, skip_serializing_if = "Option::is_none")]
        pub entity_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub role: Option<String>,
        #[serde(rename = "configurationUrl", default, skip_serializing_if = "Option::is_none")]
        pub configuration_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub endpoints: Option<Answer200Endpoints>,
        #[serde(rename = "authorityHints", default, skip_serializing_if = "Option::is_none")]
        pub authority_hints: Option<Vec<String>>,
        #[serde(rename = "realmsAreSubordinates", default, skip_serializing_if = "Option::is_none")]
        pub realms_are_subordinates: Option<bool>,
        #[serde(rename = "signingAlg", default, skip_serializing_if = "Option::is_none")]
        pub signing_alg: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub keys: Option<Vec<Answer200KeysItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subordinates: Option<Vec<Answer200SubordinatesItem>>,
        #[serde(rename = "formerSubordinates", default, skip_serializing_if = "Option::is_none")]
        pub former_subordinates: Option<Vec<Answer200FormerSubordinatesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub collection: Option<sts_model_management_components_3::WithCrawlCrawlEverySJobOff>,
        #[serde(rename = "trustAnchors", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors: Option<Vec<Answer200TrustAnchorsItem>>,
        #[serde(rename = "markTypes", default, skip_serializing_if = "Option::is_none")]
        pub mark_types: Option<Vec<Answer200MarkTypesItem>>,
        #[serde(rename = "markPolicies", default, skip_serializing_if = "Option::is_none")]
        pub mark_policies: Option<Vec<Answer200MarkPoliciesItem>>,
        #[serde(rename = "issuedMarks", default, skip_serializing_if = "Option::is_none")]
        pub issued_marks: Option<Vec<Answer200IssuedMarksItem>>,
        #[serde(rename = "heldMarks", default, skip_serializing_if = "Option::is_none")]
        pub held_marks: Option<Vec<Answer200HeldMarksItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resolutions: Option<Vec<sts_model_management_components_4::WithSubjectAnchorExpiresAt>>,
        /// This realm's Entity Configuration, the claims of a signed statement
        /// (OpenID Federation 1.1 section 3.1): its `metadata` is one document per
        /// entity type, and each is the document that protocol publishes.
        #[serde(rename = "entityConfiguration", default, skip_serializing_if = "Option::is_none")]
        pub entity_configuration: Option<serde_json::Value>,
        #[serde(rename = "entityConfigurationProblem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub entity_configuration_problem: Option<Option<String>>,
        #[serde(rename = "statementLifetimeS", default, skip_serializing_if = "Option::is_none")]
        pub statement_lifetime_s: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsValue2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counts: Option<Answer200Counts>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<Answer200Paging>,
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
    }
}

/// Carry a Trust Mark issued to this realm
pub mod add_oidfed_held_mark {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/add-held-mark";
    pub const OPERATION_ID: &str = "addOidfedHeldMark";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// A trust-mark+jwt whose sub is this realm.
        #[serde(rename = "trustMark")]
        pub trust_mark: String,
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

/// Issue Trust Marks of a type
pub mod add_oidfed_mark_type {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/add-mark-type";
    pub const OPERATION_ID: &str = "addOidfedMarkType";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The Trust Mark type identifier, a URL.
        #[serde(rename = "type")]
        pub type_: String,
        /// Seconds each mark lives; oidfed.trustMarkLifetimeS when absent.
        #[serde(rename = "lifetimeS", default, skip_serializing_if = "Option::is_none")]
        pub lifetime_s: Option<i64>,
        #[serde(rename = "logoUri", default, skip_serializing_if = "Option::is_none")]
        pub logo_uri: Option<String>,
        #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
        pub ref_: Option<String>,
        /// A trust-mark-delegation+jwt. When given it is a
        /// trust-mark-delegation+jwt whose `trust_mark_type` is `type` and whose
        /// `sub` is this realm's Entity Identifier (7.2.1).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub delegation: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors172;
}

/// Register an entity this realm vouches for
pub mod add_oidfed_subordinate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/add-subordinate";
    pub const OPERATION_ID: &str = "addOidfedSubordinate";

    /// Give `jwks` (a JWK Set with at least one key, each with a unique `kid`,
    /// public keys only) or set `fetchJwks` to true; with `fetchJwks` true `jwks`
    /// is ignored.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// An Entity Identifier: an https URL with no query or fragment.
        #[serde(rename = "entityId")]
        pub entity_id: String,
        /// Its JWK Set, as a JSON object or its text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub jwks: Option<serde_json::Value>,
        /// Read its keys from its Entity Configuration.
        #[serde(rename = "fetchJwks", default, skip_serializing_if = "Option::is_none")]
        pub fetch_jwks: Option<bool>,
        /// Metadata overriding its own (3.1.1), as a JSON object or its text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub metadata: Option<serde_json::Value>,
        /// A metadata_policy (6.1), as a JSON object or its text.
        #[serde(rename = "metadataPolicy", default, skip_serializing_if = "Option::is_none")]
        pub metadata_policy: Option<serde_json::Value>,
        /// Critical additional operators, comma-separated.
        #[serde(rename = "metadataPolicyCrit", default, skip_serializing_if = "Option::is_none")]
        pub metadata_policy_crit: Option<String>,
        /// constraints (6.2), as a JSON object or its text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub constraints: Option<serde_json::Value>,
        /// Its entity types, comma-separated, for the listing filter; read from its
        /// configuration when fetched.
        #[serde(rename = "entityTypes", default, skip_serializing_if = "Option::is_none")]
        pub entity_types: Option<String>,
        /// Whether it is an Intermediate.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub intermediate: Option<bool>,
        /// Recorded as the event_description of the event this act adds to the
        /// subordinate's history.
        #[serde(rename = "eventDescription", default, skip_serializing_if = "Option::is_none")]
        pub event_description: Option<String>,
        /// An http or https URL of a page about the event, recorded as its
        /// information_uri.
        #[serde(rename = "informationUri", default, skip_serializing_if = "Option::is_none")]
        pub information_uri: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors169;
}

/// Trust a Trust Anchor
pub mod add_oidfed_trust_anchor {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/add-trust-anchor";
    pub const OPERATION_ID: &str = "addOidfedTrustAnchor";

    /// Give `jwks` (a JWK Set with at least one key, each with a unique `kid`,
    /// public keys only) or set `fetchJwks` to true; with `fetchJwks` true `jwks`
    /// is ignored.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// An Entity Identifier: an https URL with no query or fragment.
        #[serde(rename = "entityId")]
        pub entity_id: String,
        /// Its JWK Set, as a JSON object or its text.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub jwks: Option<serde_json::Value>,
        /// Read its keys from its Entity Configuration.
        #[serde(rename = "fetchJwks", default, skip_serializing_if = "Option::is_none")]
        pub fetch_jwks: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors171;
}

/// Crawl the Entity Collection now
pub mod crawl_oidfed_collection {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/crawl-collection";
    pub const OPERATION_ID: &str = "crawlOidfedCollection";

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

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors170;
}

/// Issue a Trust Mark to an entity
pub mod issue_oidfed_trust_mark {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/issue-trust-mark";
    pub const OPERATION_ID: &str = "issueOidfedTrustMark";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        #[serde(rename = "type")]
        pub type_: String,
        /// An Entity Identifier: an https URL with no query or fragment.
        pub sub: String,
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
        #[serde(rename = "trustMark", default, skip_serializing_if = "Option::is_none")]
        pub trust_mark: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
    }
}

/// Reinstate a suspended subordinate
pub mod reinstate_oidfed_subordinate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/reinstate-subordinate";
    pub const OPERATION_ID: &str = "reinstateOidfedSubordinate";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// An Entity Identifier: an https URL with no query or fragment.
        #[serde(rename = "entityId")]
        pub entity_id: String,
        /// Recorded as the event_description of the event this act adds to the
        /// subordinate's history.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
        /// An http or https URL of a page about the event, recorded as its
        /// information_uri.
        #[serde(rename = "informationUri", default, skip_serializing_if = "Option::is_none")]
        pub information_uri: Option<String>,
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

/// Stop carrying a Trust Mark
pub mod remove_oidfed_held_mark {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/remove-held-mark";
    pub const OPERATION_ID: &str = "removeOidfedHeldMark";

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

/// Remove a Trust Anchor's policy for a type
pub mod remove_oidfed_mark_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/remove-mark-policy";
    pub const OPERATION_ID: &str = "removeOidfedMarkPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        #[serde(rename = "type")]
        pub type_: String,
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

/// Stop issuing a Trust Mark type
pub mod remove_oidfed_mark_type {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/remove-mark-type";
    pub const OPERATION_ID: &str = "removeOidfedMarkType";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        #[serde(rename = "type")]
        pub type_: String,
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

/// Revoke a subordinate
pub mod remove_oidfed_subordinate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/remove-subordinate";
    pub const OPERATION_ID: &str = "removeOidfedSubordinate";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// An Entity Identifier: an https URL with no query or fragment.
        #[serde(rename = "entityId")]
        pub entity_id: String,
        /// Recorded as the event_description of the event this act adds to the
        /// subordinate's history.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
        /// An http or https URL of a page about the event, recorded as its
        /// information_uri.
        #[serde(rename = "informationUri", default, skip_serializing_if = "Option::is_none")]
        pub information_uri: Option<String>,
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

/// Stop trusting a Trust Anchor
pub mod remove_oidfed_trust_anchor {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/remove-trust-anchor";
    pub const OPERATION_ID: &str = "removeOidfedTrustAnchor";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// An Entity Identifier: an https URL with no query or fragment.
        #[serde(rename = "entityId")]
        pub entity_id: String,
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

/// Resolve an entity's Trust Chain to one of this realm's Trust Anchors
pub mod resolve_oidfed_entity {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/resolve";
    pub const OPERATION_ID: &str = "resolveOidfedEntity";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// An Entity Identifier: an https URL with no query or fragment.
        pub sub: String,
        /// The anchor to resolve to; any of the realm's when absent.
        #[serde(rename = "trustAnchor", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchor: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors174;
}

/// Revoke a retired Federation Entity Key
pub mod revoke_oidfed_key {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/revoke-key";
    pub const OPERATION_ID: &str = "revokeOidfedKey";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyReason {
        #[serde(rename = "unspecified")]
        Unspecified,
        #[serde(rename = "compromised")]
        Compromised,
        #[serde(rename = "superseded")]
        Superseded,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub kid: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<BodyReason>,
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

/// Revoke a Trust Mark this realm issued
pub mod revoke_oidfed_trust_mark {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/revoke-trust-mark";
    pub const OPERATION_ID: &str = "revokeOidfedTrustMark";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The mark's id, from GET /admin-api/oidfed.
        pub id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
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

/// Rotate the realm's Federation Entity Key
pub mod rotate_oidfed_key {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/rotate-key";
    pub const OPERATION_ID: &str = "rotateOidfedKey";

    /// `emergency: true` requires `confirm: "compromised"`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub emergency: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub confirm: Option<String>,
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
        #[serde(rename = "runId", default, skip_serializing_if = "Option::is_none")]
        pub run_id: Option<sts_model_base::unions::NumberOrString>,
    }
}

/// As a Trust Anchor: who may issue a type, and who owns it
pub mod set_oidfed_mark_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/set-mark-policy";
    pub const OPERATION_ID: &str = "setOidfedMarkPolicy";

    /// `ownerSub` and `ownerJwks` go together: when either is given, `ownerSub` is
    /// an Entity Identifier and `ownerJwks` a JWK Set with at least one key (unique
    /// `kid`, public keys only).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        #[serde(rename = "type")]
        pub type_: String,
        /// Entity Identifiers, comma-separated; none means anybody.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuers: Option<String>,
        /// An Entity Identifier: an https URL with no query or fragment.
        #[serde(rename = "ownerSub", default, skip_serializing_if = "Option::is_none")]
        pub owner_sub: Option<String>,
        /// The owner's JWK Set, as a JSON object or its text.
        #[serde(rename = "ownerJwks", default, skip_serializing_if = "Option::is_none")]
        pub owner_jwks: Option<serde_json::Value>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors173;
}

/// Suspend a subordinate
pub mod suspend_oidfed_subordinate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oidfed/suspend-subordinate";
    pub const OPERATION_ID: &str = "suspendOidfedSubordinate";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// An Entity Identifier: an https URL with no query or fragment.
        #[serde(rename = "entityId")]
        pub entity_id: String,
        /// Recorded as the event_description of the event this act adds to the
        /// subordinate's history.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
        /// An http or https URL of a page about the event, recorded as its
        /// information_uri.
        #[serde(rename = "informationUri", default, skip_serializing_if = "Option::is_none")]
        pub information_uri: Option<String>,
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

/// The OpenPGP settings
pub mod get_open_pgp_settings {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/openpgp-settings";
    pub const OPERATION_ID: &str = "getOpenPgpSettings";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithPageTitleWhat2;
}

/// Who owns an object, and whether its owners may administer it
pub mod get_ownership {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/ownership";
    pub const OPERATION_ID: &str = "getOwnership";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryKind {
        #[serde(rename = "role")]
        Role,
        #[serde(rename = "group")]
        Group,
        #[serde(rename = "service-account")]
        ServiceAccount,
        #[serde(rename = "application")]
        Application,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        pub kind: QueryKind,
        pub name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub found: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub owners: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protected: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reasons: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub marked: Option<bool>,
    }
}

/// Close an object to its owners, or open it again
pub mod set_owner_protected {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/ownership/set-protected";
    pub const OPERATION_ID: &str = "setOwnerProtected";

    /// Which kind of object.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKind {
        #[serde(rename = "role")]
        Role,
        #[serde(rename = "group")]
        Group,
        #[serde(rename = "service-account")]
        ServiceAccount,
        #[serde(rename = "application")]
        Application,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Which kind of object.
        pub kind: BodyKind,
        /// The object, as GET /admin-api/ownership names it.
        pub name: String,
        /// true closes it to its owners; false opens it again.
        pub protected: sts_model_base::unions::BoolOrString,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors141;
}

/// What survives a restart, where it is written, and whether that is working
pub mod get_persistence_settings {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/persistence";
    pub const OPERATION_ID: &str = "getPersistenceSettings";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_2::PageSettings;
}

/// The certificate authority this trust realm holds, and what has been issued
/// from it
pub mod get_pki {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/pki";
    pub const OPERATION_ID: &str = "getPki";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryRows {
        #[serde(rename = "all")]
        All,
        #[serde(rename = "shown")]
        Shown,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(rename = "issuedPage", default, skip_serializing_if = "Option::is_none")]
        pub issued_page: Option<i64>,
        #[serde(rename = "personsPage", default, skip_serializing_if = "Option::is_none")]
        pub persons_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuedq: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<QueryRows>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub personsq: Option<String>,
        #[serde(rename = "revocationLists", default, skip_serializing_if = "Option::is_none")]
        pub revocation_lists: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SignatureAlgorithmsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub weak: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub kind: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub family: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TiersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(rename = "pathLen", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub path_len: Option<Option<i64>>,
        #[serde(rename = "keyUsage", default, skip_serializing_if = "Option::is_none")]
        pub key_usage: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub years: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RevocationReasonsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub code: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RevocationAuthoritiesItemIssuedItem {
        #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
        pub serial_hex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
        pub not_after: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expired: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revoked: Option<bool>,
        #[serde(rename = "revokedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub revoked_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(rename = "revokedReason", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub revoked_reason: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub held: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RevocationAuthoritiesItemCrl {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub ldap: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RevocationAuthoritiesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(rename = "scopeSegment", default, skip_serializing_if = "Option::is_none")]
        pub scope_segment: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ca: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
        pub not_after: Option<String>,
        #[serde(rename = "listName", default, skip_serializing_if = "Option::is_none")]
        pub list_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issued: Option<Vec<Answer200RevocationAuthoritiesItemIssuedItem>>,
        #[serde(rename = "issuedTotal", default, skip_serializing_if = "Option::is_none")]
        pub issued_total: Option<i64>,
        #[serde(rename = "issuedPaging", default, skip_serializing_if = "Option::is_none")]
        pub issued_paging: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(rename = "issuedSearch", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub issued_search: Option<Option<String>>,
        #[serde(rename = "orphansSearch", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub orphans_search: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revoked: Option<sts_model_management_components_4::WithIdLabelKid>,
        #[serde(rename = "revokedTotal", default, skip_serializing_if = "Option::is_none")]
        pub revoked_total: Option<i64>,
        #[serde(rename = "revokedNotIssued", default, skip_serializing_if = "Option::is_none")]
        pub revoked_not_issued: Option<sts_model_management_components_4::WithIdLabelKid>,
        #[serde(rename = "revokedNotIssuedTotal", default, skip_serializing_if = "Option::is_none")]
        pub revoked_not_issued_total: Option<i64>,
        #[serde(rename = "orphansPaging", default, skip_serializing_if = "Option::is_none")]
        pub orphans_paging: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub crl: Option<Answer200RevocationAuthoritiesItemCrl>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub ocsp: Option<Option<String>>,
        #[serde(rename = "caIssuers", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub ca_issuers: Option<Option<String>>,
        #[serde(rename = "directoryDn", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub directory_dn: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Revocation {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reasons: Option<Vec<Answer200RevocationReasonsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorities: Option<Vec<Answer200RevocationAuthoritiesItem>>,
        #[serde(rename = "totalRevoked", default, skip_serializing_if = "Option::is_none")]
        pub total_revoked: Option<i64>,
        #[serde(rename = "crlLifetimeMinutes", default, skip_serializing_if = "Option::is_none")]
        pub crl_lifetime_minutes: Option<f64>,
        #[serde(rename = "publishedToDirectory", default, skip_serializing_if = "Option::is_none")]
        pub published_to_directory: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PinnedSignersKeysItem {
        #[serde(rename = "useCase", default, skip_serializing_if = "Option::is_none")]
        pub use_case: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub slot: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unit: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub alg: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub crv: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub role: Option<String>,
        #[serde(rename = "pinnedAt", default, skip_serializing_if = "Option::is_none")]
        pub pinned_at: Option<String>,
        #[serde(rename = "activatesAt", default, skip_serializing_if = "Option::is_none")]
        pub activates_at: Option<String>,
        #[serde(rename = "retiredAt", default, skip_serializing_if = "Option::is_none")]
        pub retired_at: Option<String>,
        #[serde(rename = "retiredUntil", default, skip_serializing_if = "Option::is_none")]
        pub retired_until: Option<String>,
        #[serde(rename = "operatorCertificate", default, skip_serializing_if = "Option::is_none")]
        pub operator_certificate: Option<bool>,
        #[serde(rename = "supersedesUntil", default, skip_serializing_if = "Option::is_none")]
        pub supersedes_until: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
        pub serial_hex: Option<String>,
        #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
        pub not_after: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expired: Option<bool>,
        #[serde(rename = "daysLeft", default, skip_serializing_if = "Option::is_none")]
        pub days_left: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub thumbprint: Option<String>,
        #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
        pub certificate_pem: Option<String>,
        #[serde(rename = "chainPem", default, skip_serializing_if = "Option::is_none")]
        pub chain_pem: Option<Vec<String>>,
        #[serde(rename = "publicKeyPem", default, skip_serializing_if = "Option::is_none")]
        pub public_key_pem: Option<String>,
        #[serde(rename = "publicJwk", default, skip_serializing_if = "Option::is_none")]
        pub public_jwk: Option<sts_model_management_components_2::JwkValue>,
        #[serde(rename = "expiringSoon", default, skip_serializing_if = "Option::is_none")]
        pub expiring_soon: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PinnedSigners {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub on: Option<bool>,
        #[serde(rename = "leadMinutes", default, skip_serializing_if = "Option::is_none")]
        pub lead_minutes: Option<f64>,
        #[serde(rename = "warningDays", default, skip_serializing_if = "Option::is_none")]
        pub warning_days: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub keys: Option<Vec<Answer200PinnedSignersKeysItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200IssuedItemPqc {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub algorithm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub family: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub standard: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200IssuedItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub name: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purpose: Option<String>,
        #[serde(rename = "purposeLabel", default, skip_serializing_if = "Option::is_none")]
        pub purpose_label: Option<String>,
        #[serde(rename = "handleLabel", default, skip_serializing_if = "Option::is_none")]
        pub handle_label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub handle: Option<String>,
        #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
        pub expires_at: Option<String>,
        #[serde(rename = "hasKeyPair", default, skip_serializing_if = "Option::is_none")]
        pub has_key_pair: Option<bool>,
        #[serde(rename = "privateKeyHeld", default, skip_serializing_if = "Option::is_none")]
        pub private_key_held: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<String>,
        #[serde(rename = "assertionIssuers", default, skip_serializing_if = "Option::is_none")]
        pub assertion_issuers: Option<Vec<String>>,
        #[serde(rename = "registeredOwnKeys", default, skip_serializing_if = "Option::is_none")]
        pub registered_own_keys: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pqc: Option<Answer200IssuedItemPqc>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PersonsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub jwt: Option<sts_model_management_components_4::WithHasKeyPairKeysDeclaredIssuers2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub saml: Option<sts_model_management_components_4::WithHasKeyPairKeysDeclaredIssuers2>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SubjectKindsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PurposesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attributes: Option<Vec<String>>,
        #[serde(rename = "issuerAttribute", default, skip_serializing_if = "Option::is_none")]
        pub issuer_attribute: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TreeUseCasesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TreeScopesItemIssuingItemCertifiedItemPqc {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub algorithm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub family: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub standard: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TreeScopesItemIssuingItemCertifiedItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub slot: Option<String>,
        #[serde(rename = "useCase", default, skip_serializing_if = "Option::is_none")]
        pub use_case: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub label: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub alg: Option<String>,
        #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
        pub key_alg: Option<String>,
        #[serde(rename = "signatureAlg", default, skip_serializing_if = "Option::is_none")]
        pub signature_alg: Option<String>,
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pinned: Option<bool>,
        #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
        pub certificate_pem: Option<String>,
        #[serde(rename = "chainPem", default, skip_serializing_if = "Option::is_none")]
        pub chain_pem: Option<Vec<String>>,
        #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub created_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pqc: Option<Answer200TreeScopesItemIssuingItemCertifiedItemPqc>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TreeScopesItemIssuingItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub built: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ca: Option<sts_model_management_components_3::RootValue>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub certified: Option<Vec<Answer200TreeScopesItemIssuingItemCertifiedItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TreeScopesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub built: Option<bool>,
        #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
        pub key_alg: Option<String>,
        #[serde(rename = "signatureAlg", default, skip_serializing_if = "Option::is_none")]
        pub signature_alg: Option<String>,
        #[serde(rename = "altKeyAlg", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub alt_key_alg: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub organisation: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub country: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub intermediate: Option<sts_model_management_components_3::RootValue>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuing: Option<Vec<Answer200TreeScopesItemIssuingItem>>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200TreeCaKeysSetting {
        #[serde(rename = "auto")]
        Auto,
        #[serde(rename = "on")]
        On,
        #[serde(rename = "off")]
        Off,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200TreeCaKeysTiersItemLocation {
        #[serde(rename = "hsm")]
        Hsm,
        #[serde(rename = "software")]
        Software,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TreeCaKeysTiersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tier: Option<String>,
        #[serde(rename = "useCase", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub use_case: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub location: Option<Answer200TreeCaKeysTiersItemLocation>,
        #[serde(rename = "altLocation", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub alt_location: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub imported: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TreeCaKeysPendingDestructionItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tier: Option<String>,
        #[serde(rename = "useCase", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub use_case: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(rename = "objectLabel", default, skip_serializing_if = "Option::is_none")]
        pub object_label: Option<String>,
        #[serde(rename = "supersededAt", default, skip_serializing_if = "Option::is_none")]
        pub superseded_at: Option<String>,
        #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
        pub not_after: Option<String>,
        #[serde(rename = "destroyAfter", default, skip_serializing_if = "Option::is_none")]
        pub destroy_after: Option<String>,
        #[serde(rename = "lastError", default, skip_serializing_if = "Option::is_none")]
        pub last_error: Option<String>,
    }

    /// Where each certificate authority's key lives (ASVS 5.0.0 13.3.3):
    /// `pki.caKeysInHsm` as set (`setting`) and as it resolves in this process
    /// (`inHsm`, with the token and why), and each CA's key `hsm` or `software`,
    /// its alternative (post-quantum) key's too.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TreeCaKeys {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub setting: Option<Answer200TreeCaKeysSetting>,
        #[serde(rename = "inHsm", default, skip_serializing_if = "Option::is_none")]
        pub in_hsm: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tiers: Option<Vec<Answer200TreeCaKeysTiersItem>>,
        /// `pki.hsmKeyDestroyGraceDays` (#2354): how long a CA key in the HSM that
        /// no CA holds any more waits before the daily `pki.hsm-key-destroy` job
        /// destroys it in the token; 0 destroys nothing.
        #[serde(rename = "destroyGraceDays", default, skip_serializing_if = "Option::is_none")]
        pub destroy_grace_days: Option<i64>,
        /// The CA keys in the HSM that no CA holds any more and that are still in
        /// the token (#2354), each with when the job first found it superseded
        /// (`supersededAt`), the expiry of the last certificate over it
        /// (`notAfter`), when it may be destroyed (`destroyAfter`, the later of the
        /// grace's end and `notAfter`), its object label in the token, and the last
        /// error a destruction met. The Root's and the scopes asked for; a removed
        /// realm's only where every realm was asked for.
        #[serde(rename = "pendingDestruction", default, skip_serializing_if = "Option::is_none")]
        pub pending_destruction: Option<Vec<Answer200TreeCaKeysPendingDestructionItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Tree {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub root: Option<sts_model_management_components_3::RootValue>,
        #[serde(rename = "rootBuilt", default, skip_serializing_if = "Option::is_none")]
        pub root_built: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub persisted: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub organisation: Option<String>,
        #[serde(rename = "useCases", default, skip_serializing_if = "Option::is_none")]
        pub use_cases: Option<Vec<Answer200TreeUseCasesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scopes: Option<Vec<Answer200TreeScopesItem>>,
        /// Where each certificate authority's key lives (ASVS 5.0.0 13.3.3):
        /// `pki.caKeysInHsm` as set (`setting`) and as it resolves in this process
        /// (`inHsm`, with the token and why), and each CA's key `hsm` or
        /// `software`, its alternative (post-quantum) key's too.
        #[serde(rename = "caKeys", default, skip_serializing_if = "Option::is_none")]
        pub ca_keys: Option<Answer200TreeCaKeys>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PageDefaults {
        #[serde(rename = "keyAlgorithm", default, skip_serializing_if = "Option::is_none")]
        pub key_algorithm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub organisation: Option<String>,
        #[serde(rename = "leafLifetimeDays", default, skip_serializing_if = "Option::is_none")]
        pub leaf_lifetime_days: Option<f64>,
        #[serde(rename = "alternativeKeyAlgorithm", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub alternative_key_algorithm: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TierLabelsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chain: Option<sts_model_management_components_1::ChainValue>,
        #[serde(rename = "keyAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub key_algorithms: Option<sts_model_management_components_4::WithIdLabelKind2>,
        #[serde(rename = "signatureAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub signature_algorithms: Option<Vec<Answer200SignatureAlgorithmsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tiers: Option<Vec<Answer200TiersItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revocation: Option<Answer200Revocation>,
        #[serde(rename = "revocationNote", default, skip_serializing_if = "Option::is_none")]
        pub revocation_note: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub residency: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub encoder: Option<String>,
        #[serde(rename = "pinnedSigners", default, skip_serializing_if = "Option::is_none")]
        pub pinned_signers: Option<Answer200PinnedSigners>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actions: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issued: Option<Vec<Answer200IssuedItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub persons: Option<Vec<Answer200PersonsItem>>,
        #[serde(rename = "personSigningKeyMax", default, skip_serializing_if = "Option::is_none")]
        pub person_signing_key_max: Option<f64>,
        #[serde(rename = "personRevocationReasons", default, skip_serializing_if = "Option::is_none")]
        pub person_revocation_reasons: Option<Vec<String>>,
        #[serde(rename = "personsStorable", default, skip_serializing_if = "Option::is_none")]
        pub persons_storable: Option<bool>,
        #[serde(rename = "personAttributes", default, skip_serializing_if = "Option::is_none")]
        pub person_attributes: Option<Vec<String>>,
        #[serde(rename = "personIssuerAttribute", default, skip_serializing_if = "Option::is_none")]
        pub person_issuer_attribute: Option<String>,
        #[serde(rename = "subjectKinds", default, skip_serializing_if = "Option::is_none")]
        pub subject_kinds: Option<Vec<Answer200SubjectKindsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purposes: Option<Vec<Answer200PurposesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tree: Option<Answer200Tree>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub workbench: Option<sts_model_management_components_4::WithFieldsProfilesPqModes2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsValue2>,
        #[serde(rename = "issuedPaging", default, skip_serializing_if = "Option::is_none")]
        pub issued_paging: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(rename = "personsPaging", default, skip_serializing_if = "Option::is_none")]
        pub persons_paging: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(rename = "issuedSearch", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub issued_search: Option<Option<String>>,
        #[serde(rename = "personsSearch", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub persons_search: Option<Option<String>>,
        #[serde(rename = "issuedShown", default, skip_serializing_if = "Option::is_none")]
        pub issued_shown: Option<Vec<i64>>,
        #[serde(rename = "personsShown", default, skip_serializing_if = "Option::is_none")]
        pub persons_shown: Option<Vec<i64>>,
        #[serde(rename = "pageDefaults", default, skip_serializing_if = "Option::is_none")]
        pub page_defaults: Option<Answer200PageDefaults>,
        #[serde(rename = "tierLabels", default, skip_serializing_if = "Option::is_none")]
        pub tier_labels: Option<Vec<Answer200TierLabelsItem>>,
        #[serde(rename = "serviceScope", default, skip_serializing_if = "Option::is_none")]
        pub service_scope: Option<String>,
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
    }
}

/// Build this realm's certificate authority — all three tiers
pub mod build_pki_chain {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/build";
    pub const OPERATION_ID: &str = "buildPkiChain";

    /// One of the ids in `keyAlgorithms` on GET /admin-api/pki: rsa-2048, rsa-3072,
    /// rsa-4096, ec-p256, ec-p384, ec-p521 or ed25519. One algorithm for all three
    /// tiers — the LEAF's signature algorithm is decided by the Issuing CA's key,
    /// and that is what a client library has to be able to verify. Defaults to
    /// `pki.keyAlgorithm`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKeyAlg {
        #[serde(rename = "rsa-2048")]
        Rsa2048,
        #[serde(rename = "rsa-3072")]
        Rsa3072,
        #[serde(rename = "rsa-4096")]
        Rsa4096,
        #[serde(rename = "ec-p256")]
        EcP256,
        #[serde(rename = "ec-p384")]
        EcP384,
        #[serde(rename = "ec-p521")]
        EcP521,
        #[serde(rename = "ed25519")]
        Ed25519,
        #[serde(rename = "ml-dsa-44")]
        MlDsa44,
        #[serde(rename = "ml-dsa-65")]
        MlDsa65,
        #[serde(rename = "ml-dsa-87")]
        MlDsa87,
        #[serde(rename = "slh-dsa-sha2-128s")]
        SlhDsaSha2128s,
        #[serde(rename = "slh-dsa-sha2-128f")]
        SlhDsaSha2128f,
        #[serde(rename = "slh-dsa-sha2-192s")]
        SlhDsaSha2192s,
        #[serde(rename = "slh-dsa-sha2-192f")]
        SlhDsaSha2192f,
        #[serde(rename = "slh-dsa-sha2-256s")]
        SlhDsaSha2256s,
        #[serde(rename = "slh-dsa-sha2-256f")]
        SlhDsaSha2256f,
        #[serde(rename = "slh-dsa-shake-128s")]
        SlhDsaShake128s,
        #[serde(rename = "slh-dsa-shake-128f")]
        SlhDsaShake128f,
        #[serde(rename = "slh-dsa-shake-192s")]
        SlhDsaShake192s,
        #[serde(rename = "slh-dsa-shake-192f")]
        SlhDsaShake192f,
        #[serde(rename = "slh-dsa-shake-256s")]
        SlhDsaShake256s,
        #[serde(rename = "slh-dsa-shake-256f")]
        SlhDsaShake256f,
        #[serde(rename = "mldsa44-rsa2048-pss-sha256")]
        Mldsa44Rsa2048PssSha256,
        #[serde(rename = "mldsa44-rsa2048-pkcs15-sha256")]
        Mldsa44Rsa2048Pkcs15Sha256,
        #[serde(rename = "mldsa44-ed25519-sha512")]
        Mldsa44Ed25519Sha512,
        #[serde(rename = "mldsa44-ecdsa-p256-sha256")]
        Mldsa44EcdsaP256Sha256,
        #[serde(rename = "mldsa65-rsa3072-pss-sha512")]
        Mldsa65Rsa3072PssSha512,
        #[serde(rename = "mldsa65-rsa3072-pkcs15-sha512")]
        Mldsa65Rsa3072Pkcs15Sha512,
        #[serde(rename = "mldsa65-rsa4096-pss-sha512")]
        Mldsa65Rsa4096PssSha512,
        #[serde(rename = "mldsa65-rsa4096-pkcs15-sha512")]
        Mldsa65Rsa4096Pkcs15Sha512,
        #[serde(rename = "mldsa65-ecdsa-p256-sha512")]
        Mldsa65EcdsaP256Sha512,
        #[serde(rename = "mldsa65-ecdsa-p384-sha512")]
        Mldsa65EcdsaP384Sha512,
        #[serde(rename = "mldsa65-ecdsa-brainpoolp256r1-sha512")]
        Mldsa65EcdsaBrainpoolp256r1Sha512,
        #[serde(rename = "mldsa65-ed25519-sha512")]
        Mldsa65Ed25519Sha512,
        #[serde(rename = "mldsa87-ecdsa-p384-sha512")]
        Mldsa87EcdsaP384Sha512,
        #[serde(rename = "mldsa87-ecdsa-brainpoolp384r1-sha512")]
        Mldsa87EcdsaBrainpoolp384r1Sha512,
        #[serde(rename = "mldsa87-ed448-shake256")]
        Mldsa87Ed448Shake256,
        #[serde(rename = "mldsa87-rsa3072-pss-sha512")]
        Mldsa87Rsa3072PssSha512,
        #[serde(rename = "mldsa87-rsa4096-pss-sha512")]
        Mldsa87Rsa4096PssSha512,
        #[serde(rename = "mldsa87-ecdsa-p521-sha512")]
        Mldsa87EcdsaP521Sha512,
        #[serde(rename = "ml-kem-512")]
        MlKem512,
        #[serde(rename = "ml-kem-768")]
        MlKem768,
        #[serde(rename = "ml-kem-1024")]
        MlKem1024,
        #[serde(rename = "ml-kem-768-x25519")]
        MlKem768X25519,
        #[serde(rename = "ml-kem-768-p256")]
        MlKem768P256,
        #[serde(rename = "ml-kem-1024-p384")]
        MlKem1024P384,
    }

    /// The post-quantum key every authority built here holds beside its classical
    /// one (ITU-T X.509 clause 9.8, #68): one of `alternativeKeyAlgorithms` on GET
    /// /admin-api/pki, or `none` for a classical-only authority. Defaults to
    /// `pki.alternativeKeyAlgorithm`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyAltKeyAlg {
        #[serde(rename = "ml-dsa-44")]
        MlDsa44,
        #[serde(rename = "ml-dsa-65")]
        MlDsa65,
        #[serde(rename = "ml-dsa-87")]
        MlDsa87,
        #[serde(rename = "slh-dsa-sha2-128s")]
        SlhDsaSha2128s,
        #[serde(rename = "slh-dsa-sha2-128f")]
        SlhDsaSha2128f,
        #[serde(rename = "slh-dsa-sha2-192s")]
        SlhDsaSha2192s,
        #[serde(rename = "slh-dsa-sha2-192f")]
        SlhDsaSha2192f,
        #[serde(rename = "slh-dsa-sha2-256s")]
        SlhDsaSha2256s,
        #[serde(rename = "slh-dsa-sha2-256f")]
        SlhDsaSha2256f,
        #[serde(rename = "slh-dsa-shake-128s")]
        SlhDsaShake128s,
        #[serde(rename = "slh-dsa-shake-128f")]
        SlhDsaShake128f,
        #[serde(rename = "slh-dsa-shake-192s")]
        SlhDsaShake192s,
        #[serde(rename = "slh-dsa-shake-192f")]
        SlhDsaShake192f,
        #[serde(rename = "slh-dsa-shake-256s")]
        SlhDsaShake256s,
        #[serde(rename = "slh-dsa-shake-256f")]
        SlhDsaShake256f,
        #[serde(rename = "none")]
        None,
    }

    /// One of the ids in `signatureAlgorithms`. OMIT IT for "the right one for the
    /// key algorithm", which is almost always what is wanted: an EC key's digest is
    /// decided by its CURVE, so naming one here can hand a P-521 key SHA-256 —
    /// legal, verifying, and nobody's intention. A pair whose families disagree is
    /// refused with the list beside it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodySignatureAlg {
        #[serde(rename = "sha256-rsa")]
        Sha256Rsa,
        #[serde(rename = "sha384-rsa")]
        Sha384Rsa,
        #[serde(rename = "sha512-rsa")]
        Sha512Rsa,
        #[serde(rename = "sha256-rsapss")]
        Sha256Rsapss,
        #[serde(rename = "sha384-rsapss")]
        Sha384Rsapss,
        #[serde(rename = "sha512-rsapss")]
        Sha512Rsapss,
        #[serde(rename = "sha1-rsa")]
        Sha1Rsa,
        #[serde(rename = "sha256-ecdsa")]
        Sha256Ecdsa,
        #[serde(rename = "sha384-ecdsa")]
        Sha384Ecdsa,
        #[serde(rename = "sha512-ecdsa")]
        Sha512Ecdsa,
        #[serde(rename = "sha1-ecdsa")]
        Sha1Ecdsa,
        #[serde(rename = "ed25519")]
        Ed25519,
        #[serde(rename = "ml-dsa-44")]
        MlDsa44,
        #[serde(rename = "ml-dsa-65")]
        MlDsa65,
        #[serde(rename = "ml-dsa-87")]
        MlDsa87,
        #[serde(rename = "slh-dsa-sha2-128s")]
        SlhDsaSha2128s,
        #[serde(rename = "slh-dsa-sha2-128f")]
        SlhDsaSha2128f,
        #[serde(rename = "slh-dsa-sha2-192s")]
        SlhDsaSha2192s,
        #[serde(rename = "slh-dsa-sha2-192f")]
        SlhDsaSha2192f,
        #[serde(rename = "slh-dsa-sha2-256s")]
        SlhDsaSha2256s,
        #[serde(rename = "slh-dsa-sha2-256f")]
        SlhDsaSha2256f,
        #[serde(rename = "slh-dsa-shake-128s")]
        SlhDsaShake128s,
        #[serde(rename = "slh-dsa-shake-128f")]
        SlhDsaShake128f,
        #[serde(rename = "slh-dsa-shake-192s")]
        SlhDsaShake192s,
        #[serde(rename = "slh-dsa-shake-192f")]
        SlhDsaShake192f,
        #[serde(rename = "slh-dsa-shake-256s")]
        SlhDsaShake256s,
        #[serde(rename = "slh-dsa-shake-256f")]
        SlhDsaShake256f,
        #[serde(rename = "mldsa44-rsa2048-pss-sha256")]
        Mldsa44Rsa2048PssSha256,
        #[serde(rename = "mldsa44-rsa2048-pkcs15-sha256")]
        Mldsa44Rsa2048Pkcs15Sha256,
        #[serde(rename = "mldsa44-ed25519-sha512")]
        Mldsa44Ed25519Sha512,
        #[serde(rename = "mldsa44-ecdsa-p256-sha256")]
        Mldsa44EcdsaP256Sha256,
        #[serde(rename = "mldsa65-rsa3072-pss-sha512")]
        Mldsa65Rsa3072PssSha512,
        #[serde(rename = "mldsa65-rsa3072-pkcs15-sha512")]
        Mldsa65Rsa3072Pkcs15Sha512,
        #[serde(rename = "mldsa65-rsa4096-pss-sha512")]
        Mldsa65Rsa4096PssSha512,
        #[serde(rename = "mldsa65-rsa4096-pkcs15-sha512")]
        Mldsa65Rsa4096Pkcs15Sha512,
        #[serde(rename = "mldsa65-ecdsa-p256-sha512")]
        Mldsa65EcdsaP256Sha512,
        #[serde(rename = "mldsa65-ecdsa-p384-sha512")]
        Mldsa65EcdsaP384Sha512,
        #[serde(rename = "mldsa65-ecdsa-brainpoolp256r1-sha512")]
        Mldsa65EcdsaBrainpoolp256r1Sha512,
        #[serde(rename = "mldsa65-ed25519-sha512")]
        Mldsa65Ed25519Sha512,
        #[serde(rename = "mldsa87-ecdsa-p384-sha512")]
        Mldsa87EcdsaP384Sha512,
        #[serde(rename = "mldsa87-ecdsa-brainpoolp384r1-sha512")]
        Mldsa87EcdsaBrainpoolp384r1Sha512,
        #[serde(rename = "mldsa87-ed448-shake256")]
        Mldsa87Ed448Shake256,
        #[serde(rename = "mldsa87-rsa3072-pss-sha512")]
        Mldsa87Rsa3072PssSha512,
        #[serde(rename = "mldsa87-rsa4096-pss-sha512")]
        Mldsa87Rsa4096PssSha512,
        #[serde(rename = "mldsa87-ecdsa-p521-sha512")]
        Mldsa87EcdsaP521Sha512,
    }

    /// The C=, two letters, optional. It is encoded as a PrintableString, which is
    /// interoperability rather than taste — several validators refuse a UTF8String
    /// country and report it as a signature problem.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyCountry {
        #[serde(rename = "AD")]
        Ad,
        #[serde(rename = "AE")]
        Ae,
        #[serde(rename = "AF")]
        Af,
        #[serde(rename = "AG")]
        Ag,
        #[serde(rename = "AI")]
        Ai,
        #[serde(rename = "AL")]
        Al,
        #[serde(rename = "AM")]
        Am,
        #[serde(rename = "AO")]
        Ao,
        #[serde(rename = "AQ")]
        Aq,
        #[serde(rename = "AR")]
        Ar,
        #[serde(rename = "AS")]
        As,
        #[serde(rename = "AT")]
        At,
        #[serde(rename = "AU")]
        Au,
        #[serde(rename = "AW")]
        Aw,
        #[serde(rename = "AX")]
        Ax,
        #[serde(rename = "AZ")]
        Az,
        #[serde(rename = "BA")]
        Ba,
        #[serde(rename = "BB")]
        Bb,
        #[serde(rename = "BD")]
        Bd,
        #[serde(rename = "BE")]
        Be,
        #[serde(rename = "BF")]
        Bf,
        #[serde(rename = "BG")]
        Bg,
        #[serde(rename = "BH")]
        Bh,
        #[serde(rename = "BI")]
        Bi,
        #[serde(rename = "BJ")]
        Bj,
        #[serde(rename = "BL")]
        Bl,
        #[serde(rename = "BM")]
        Bm,
        #[serde(rename = "BN")]
        Bn,
        #[serde(rename = "BO")]
        Bo,
        #[serde(rename = "BQ")]
        Bq,
        #[serde(rename = "BR")]
        Br,
        #[serde(rename = "BS")]
        Bs,
        #[serde(rename = "BT")]
        Bt,
        #[serde(rename = "BV")]
        Bv,
        #[serde(rename = "BW")]
        Bw,
        #[serde(rename = "BY")]
        By,
        #[serde(rename = "BZ")]
        Bz,
        #[serde(rename = "CA")]
        Ca,
        #[serde(rename = "CC")]
        Cc,
        #[serde(rename = "CD")]
        Cd,
        #[serde(rename = "CF")]
        Cf,
        #[serde(rename = "CG")]
        Cg,
        #[serde(rename = "CH")]
        Ch,
        #[serde(rename = "CI")]
        Ci,
        #[serde(rename = "CK")]
        Ck,
        #[serde(rename = "CL")]
        Cl,
        #[serde(rename = "CM")]
        Cm,
        #[serde(rename = "CN")]
        Cn,
        #[serde(rename = "CO")]
        Co,
        #[serde(rename = "CR")]
        Cr,
        #[serde(rename = "CU")]
        Cu,
        #[serde(rename = "CV")]
        Cv,
        #[serde(rename = "CW")]
        Cw,
        #[serde(rename = "CX")]
        Cx,
        #[serde(rename = "CY")]
        Cy,
        #[serde(rename = "CZ")]
        Cz,
        #[serde(rename = "DE")]
        De,
        #[serde(rename = "DJ")]
        Dj,
        #[serde(rename = "DK")]
        Dk,
        #[serde(rename = "DM")]
        Dm,
        #[serde(rename = "DO")]
        Do,
        #[serde(rename = "DZ")]
        Dz,
        #[serde(rename = "EC")]
        Ec,
        #[serde(rename = "EE")]
        Ee,
        #[serde(rename = "EG")]
        Eg,
        #[serde(rename = "EH")]
        Eh,
        #[serde(rename = "ER")]
        Er,
        #[serde(rename = "ES")]
        Es,
        #[serde(rename = "ET")]
        Et,
        #[serde(rename = "FI")]
        Fi,
        #[serde(rename = "FJ")]
        Fj,
        #[serde(rename = "FK")]
        Fk,
        #[serde(rename = "FM")]
        Fm,
        #[serde(rename = "FO")]
        Fo,
        #[serde(rename = "FR")]
        Fr,
        #[serde(rename = "GA")]
        Ga,
        #[serde(rename = "GB")]
        Gb,
        #[serde(rename = "GD")]
        Gd,
        #[serde(rename = "GE")]
        Ge,
        #[serde(rename = "GF")]
        Gf,
        #[serde(rename = "GG")]
        Gg,
        #[serde(rename = "GH")]
        Gh,
        #[serde(rename = "GI")]
        Gi,
        #[serde(rename = "GL")]
        Gl,
        #[serde(rename = "GM")]
        Gm,
        #[serde(rename = "GN")]
        Gn,
        #[serde(rename = "GP")]
        Gp,
        #[serde(rename = "GQ")]
        Gq,
        #[serde(rename = "GR")]
        Gr,
        #[serde(rename = "GS")]
        Gs,
        #[serde(rename = "GT")]
        Gt,
        #[serde(rename = "GU")]
        Gu,
        #[serde(rename = "GW")]
        Gw,
        #[serde(rename = "GY")]
        Gy,
        #[serde(rename = "HK")]
        Hk,
        #[serde(rename = "HM")]
        Hm,
        #[serde(rename = "HN")]
        Hn,
        #[serde(rename = "HR")]
        Hr,
        #[serde(rename = "HT")]
        Ht,
        #[serde(rename = "HU")]
        Hu,
        #[serde(rename = "ID")]
        Id,
        #[serde(rename = "IE")]
        Ie,
        #[serde(rename = "IL")]
        Il,
        #[serde(rename = "IM")]
        Im,
        #[serde(rename = "IN")]
        In,
        #[serde(rename = "IO")]
        Io,
        #[serde(rename = "IQ")]
        Iq,
        #[serde(rename = "IR")]
        Ir,
        #[serde(rename = "IS")]
        Is,
        #[serde(rename = "IT")]
        It,
        #[serde(rename = "JE")]
        Je,
        #[serde(rename = "JM")]
        Jm,
        #[serde(rename = "JO")]
        Jo,
        #[serde(rename = "JP")]
        Jp,
        #[serde(rename = "KE")]
        Ke,
        #[serde(rename = "KG")]
        Kg,
        #[serde(rename = "KH")]
        Kh,
        #[serde(rename = "KI")]
        Ki,
        #[serde(rename = "KM")]
        Km,
        #[serde(rename = "KN")]
        Kn,
        #[serde(rename = "KP")]
        Kp,
        #[serde(rename = "KR")]
        Kr,
        #[serde(rename = "KW")]
        Kw,
        #[serde(rename = "KY")]
        Ky,
        #[serde(rename = "KZ")]
        Kz,
        #[serde(rename = "LA")]
        La,
        #[serde(rename = "LB")]
        Lb,
        #[serde(rename = "LC")]
        Lc,
        #[serde(rename = "LI")]
        Li,
        #[serde(rename = "LK")]
        Lk,
        #[serde(rename = "LR")]
        Lr,
        #[serde(rename = "LS")]
        Ls,
        #[serde(rename = "LT")]
        Lt,
        #[serde(rename = "LU")]
        Lu,
        #[serde(rename = "LV")]
        Lv,
        #[serde(rename = "LY")]
        Ly,
        #[serde(rename = "MA")]
        Ma,
        #[serde(rename = "MC")]
        Mc,
        #[serde(rename = "MD")]
        Md,
        #[serde(rename = "ME")]
        Me,
        #[serde(rename = "MF")]
        Mf,
        #[serde(rename = "MG")]
        Mg,
        #[serde(rename = "MH")]
        Mh,
        #[serde(rename = "MK")]
        Mk,
        #[serde(rename = "ML")]
        Ml,
        #[serde(rename = "MM")]
        Mm,
        #[serde(rename = "MN")]
        Mn,
        #[serde(rename = "MO")]
        Mo,
        #[serde(rename = "MP")]
        Mp,
        #[serde(rename = "MQ")]
        Mq,
        #[serde(rename = "MR")]
        Mr,
        #[serde(rename = "MS")]
        Ms,
        #[serde(rename = "MT")]
        Mt,
        #[serde(rename = "MU")]
        Mu,
        #[serde(rename = "MV")]
        Mv,
        #[serde(rename = "MW")]
        Mw,
        #[serde(rename = "MX")]
        Mx,
        #[serde(rename = "MY")]
        My,
        #[serde(rename = "MZ")]
        Mz,
        #[serde(rename = "NA")]
        Na,
        #[serde(rename = "NC")]
        Nc,
        #[serde(rename = "NE")]
        Ne,
        #[serde(rename = "NF")]
        Nf,
        #[serde(rename = "NG")]
        Ng,
        #[serde(rename = "NI")]
        Ni,
        #[serde(rename = "NL")]
        Nl,
        #[serde(rename = "NO")]
        No,
        #[serde(rename = "NP")]
        Np,
        #[serde(rename = "NR")]
        Nr,
        #[serde(rename = "NU")]
        Nu,
        #[serde(rename = "NZ")]
        Nz,
        #[serde(rename = "OM")]
        Om,
        #[serde(rename = "PA")]
        Pa,
        #[serde(rename = "PE")]
        Pe,
        #[serde(rename = "PF")]
        Pf,
        #[serde(rename = "PG")]
        Pg,
        #[serde(rename = "PH")]
        Ph,
        #[serde(rename = "PK")]
        Pk,
        #[serde(rename = "PL")]
        Pl,
        #[serde(rename = "PM")]
        Pm,
        #[serde(rename = "PN")]
        Pn,
        #[serde(rename = "PR")]
        Pr,
        #[serde(rename = "PS")]
        Ps,
        #[serde(rename = "PT")]
        Pt,
        #[serde(rename = "PW")]
        Pw,
        #[serde(rename = "PY")]
        Py,
        #[serde(rename = "QA")]
        Qa,
        #[serde(rename = "RE")]
        Re,
        #[serde(rename = "RO")]
        Ro,
        #[serde(rename = "RS")]
        Rs,
        #[serde(rename = "RU")]
        Ru,
        #[serde(rename = "RW")]
        Rw,
        #[serde(rename = "SA")]
        Sa,
        #[serde(rename = "SB")]
        Sb,
        #[serde(rename = "SC")]
        Sc,
        #[serde(rename = "SD")]
        Sd,
        #[serde(rename = "SE")]
        Se,
        #[serde(rename = "SG")]
        Sg,
        #[serde(rename = "SH")]
        Sh,
        #[serde(rename = "SI")]
        Si,
        #[serde(rename = "SJ")]
        Sj,
        #[serde(rename = "SK")]
        Sk,
        #[serde(rename = "SL")]
        Sl,
        #[serde(rename = "SM")]
        Sm,
        #[serde(rename = "SN")]
        Sn,
        #[serde(rename = "SO")]
        So,
        #[serde(rename = "SR")]
        Sr,
        #[serde(rename = "SS")]
        Ss,
        #[serde(rename = "ST")]
        St,
        #[serde(rename = "SV")]
        Sv,
        #[serde(rename = "SX")]
        Sx,
        #[serde(rename = "SY")]
        Sy,
        #[serde(rename = "SZ")]
        Sz,
        #[serde(rename = "TC")]
        Tc,
        #[serde(rename = "TD")]
        Td,
        #[serde(rename = "TF")]
        Tf,
        #[serde(rename = "TG")]
        Tg,
        #[serde(rename = "TH")]
        Th,
        #[serde(rename = "TJ")]
        Tj,
        #[serde(rename = "TK")]
        Tk,
        #[serde(rename = "TL")]
        Tl,
        #[serde(rename = "TM")]
        Tm,
        #[serde(rename = "TN")]
        Tn,
        #[serde(rename = "TO")]
        To,
        #[serde(rename = "TR")]
        Tr,
        #[serde(rename = "TT")]
        Tt,
        #[serde(rename = "TV")]
        Tv,
        #[serde(rename = "TW")]
        Tw,
        #[serde(rename = "TZ")]
        Tz,
        #[serde(rename = "UA")]
        Ua,
        #[serde(rename = "UG")]
        Ug,
        #[serde(rename = "UM")]
        Um,
        #[serde(rename = "US")]
        Us,
        #[serde(rename = "UY")]
        Uy,
        #[serde(rename = "UZ")]
        Uz,
        #[serde(rename = "VA")]
        Va,
        #[serde(rename = "VC")]
        Vc,
        #[serde(rename = "VE")]
        Ve,
        #[serde(rename = "VG")]
        Vg,
        #[serde(rename = "VI")]
        Vi,
        #[serde(rename = "VN")]
        Vn,
        #[serde(rename = "VU")]
        Vu,
        #[serde(rename = "WF")]
        Wf,
        #[serde(rename = "WS")]
        Ws,
        #[serde(rename = "YE")]
        Ye,
        #[serde(rename = "YT")]
        Yt,
        #[serde(rename = "ZA")]
        Za,
        #[serde(rename = "ZM")]
        Zm,
        #[serde(rename = "ZW")]
        Zw,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// One of the ids in `keyAlgorithms` on GET /admin-api/pki: rsa-2048,
        /// rsa-3072, rsa-4096, ec-p256, ec-p384, ec-p521 or ed25519. One algorithm
        /// for all three tiers — the LEAF's signature algorithm is decided by the
        /// Issuing CA's key, and that is what a client library has to be able to
        /// verify. Defaults to `pki.keyAlgorithm`.
        #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
        pub key_alg: Option<BodyKeyAlg>,
        /// The post-quantum key every authority built here holds beside its
        /// classical one (ITU-T X.509 clause 9.8, #68): one of
        /// `alternativeKeyAlgorithms` on GET /admin-api/pki, or `none` for a
        /// classical-only authority. Defaults to `pki.alternativeKeyAlgorithm`.
        #[serde(rename = "altKeyAlg", default, skip_serializing_if = "Option::is_none")]
        pub alt_key_alg: Option<BodyAltKeyAlg>,
        /// One of the ids in `signatureAlgorithms`. OMIT IT for "the right one for
        /// the key algorithm", which is almost always what is wanted: an EC key's
        /// digest is decided by its CURVE, so naming one here can hand a P-521 key
        /// SHA-256 — legal, verifying, and nobody's intention. A pair whose
        /// families disagree is refused with the list beside it.
        #[serde(rename = "signatureAlg", default, skip_serializing_if = "Option::is_none")]
        pub signature_alg: Option<BodySignatureAlg>,
        /// The O= every tier carries, and what the tiers are named after when no
        /// common name is given. Defaults to `pki.organisation`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub organisation: Option<String>,
        /// The C=, two letters, optional. It is encoded as a PrintableString, which
        /// is interoperability rather than taste — several validators refuse a
        /// UTF8String country and report it as a signature problem.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub country: Option<BodyCountry>,
        /// The Root CA's common name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cn_root: Option<String>,
        /// The Intermediate CA's common name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cn_intermediate: Option<String>,
        /// The Issuing CA's common name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cn_issuing: Option<String>,
        /// How long the Root is valid. Defaults to the certificate profile's own
        /// twenty years.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub years_root: Option<i64>,
        /// Ten by default.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub years_intermediate: Option<i64>,
        /// Five by default.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub years_issuing: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors115;
}

/// Build or replace the Root CA for the whole service
pub mod build_pki_root {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/build-root";
    pub const OPERATION_ID: &str = "buildPkiRoot";

    /// One of the ids in `keyAlgorithms`. Defaults to `pki.keyAlgorithm`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKeyAlg {
        #[serde(rename = "rsa-2048")]
        Rsa2048,
        #[serde(rename = "rsa-3072")]
        Rsa3072,
        #[serde(rename = "rsa-4096")]
        Rsa4096,
        #[serde(rename = "ec-p256")]
        EcP256,
        #[serde(rename = "ec-p384")]
        EcP384,
        #[serde(rename = "ec-p521")]
        EcP521,
        #[serde(rename = "ed25519")]
        Ed25519,
        #[serde(rename = "ml-dsa-44")]
        MlDsa44,
        #[serde(rename = "ml-dsa-65")]
        MlDsa65,
        #[serde(rename = "ml-dsa-87")]
        MlDsa87,
        #[serde(rename = "slh-dsa-sha2-128s")]
        SlhDsaSha2128s,
        #[serde(rename = "slh-dsa-sha2-128f")]
        SlhDsaSha2128f,
        #[serde(rename = "slh-dsa-sha2-192s")]
        SlhDsaSha2192s,
        #[serde(rename = "slh-dsa-sha2-192f")]
        SlhDsaSha2192f,
        #[serde(rename = "slh-dsa-sha2-256s")]
        SlhDsaSha2256s,
        #[serde(rename = "slh-dsa-sha2-256f")]
        SlhDsaSha2256f,
        #[serde(rename = "slh-dsa-shake-128s")]
        SlhDsaShake128s,
        #[serde(rename = "slh-dsa-shake-128f")]
        SlhDsaShake128f,
        #[serde(rename = "slh-dsa-shake-192s")]
        SlhDsaShake192s,
        #[serde(rename = "slh-dsa-shake-192f")]
        SlhDsaShake192f,
        #[serde(rename = "slh-dsa-shake-256s")]
        SlhDsaShake256s,
        #[serde(rename = "slh-dsa-shake-256f")]
        SlhDsaShake256f,
        #[serde(rename = "mldsa44-rsa2048-pss-sha256")]
        Mldsa44Rsa2048PssSha256,
        #[serde(rename = "mldsa44-rsa2048-pkcs15-sha256")]
        Mldsa44Rsa2048Pkcs15Sha256,
        #[serde(rename = "mldsa44-ed25519-sha512")]
        Mldsa44Ed25519Sha512,
        #[serde(rename = "mldsa44-ecdsa-p256-sha256")]
        Mldsa44EcdsaP256Sha256,
        #[serde(rename = "mldsa65-rsa3072-pss-sha512")]
        Mldsa65Rsa3072PssSha512,
        #[serde(rename = "mldsa65-rsa3072-pkcs15-sha512")]
        Mldsa65Rsa3072Pkcs15Sha512,
        #[serde(rename = "mldsa65-rsa4096-pss-sha512")]
        Mldsa65Rsa4096PssSha512,
        #[serde(rename = "mldsa65-rsa4096-pkcs15-sha512")]
        Mldsa65Rsa4096Pkcs15Sha512,
        #[serde(rename = "mldsa65-ecdsa-p256-sha512")]
        Mldsa65EcdsaP256Sha512,
        #[serde(rename = "mldsa65-ecdsa-p384-sha512")]
        Mldsa65EcdsaP384Sha512,
        #[serde(rename = "mldsa65-ecdsa-brainpoolp256r1-sha512")]
        Mldsa65EcdsaBrainpoolp256r1Sha512,
        #[serde(rename = "mldsa65-ed25519-sha512")]
        Mldsa65Ed25519Sha512,
        #[serde(rename = "mldsa87-ecdsa-p384-sha512")]
        Mldsa87EcdsaP384Sha512,
        #[serde(rename = "mldsa87-ecdsa-brainpoolp384r1-sha512")]
        Mldsa87EcdsaBrainpoolp384r1Sha512,
        #[serde(rename = "mldsa87-ed448-shake256")]
        Mldsa87Ed448Shake256,
        #[serde(rename = "mldsa87-rsa3072-pss-sha512")]
        Mldsa87Rsa3072PssSha512,
        #[serde(rename = "mldsa87-rsa4096-pss-sha512")]
        Mldsa87Rsa4096PssSha512,
        #[serde(rename = "mldsa87-ecdsa-p521-sha512")]
        Mldsa87EcdsaP521Sha512,
        #[serde(rename = "ml-kem-512")]
        MlKem512,
        #[serde(rename = "ml-kem-768")]
        MlKem768,
        #[serde(rename = "ml-kem-1024")]
        MlKem1024,
        #[serde(rename = "ml-kem-768-x25519")]
        MlKem768X25519,
        #[serde(rename = "ml-kem-768-p256")]
        MlKem768P256,
        #[serde(rename = "ml-kem-1024-p384")]
        MlKem1024P384,
    }

    /// The post-quantum key every authority built here holds beside its classical
    /// one (ITU-T X.509 clause 9.8, #68): one of `alternativeKeyAlgorithms` on GET
    /// /admin-api/pki, or `none` for a classical-only authority. Defaults to
    /// `pki.alternativeKeyAlgorithm`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyAltKeyAlg {
        #[serde(rename = "ml-dsa-44")]
        MlDsa44,
        #[serde(rename = "ml-dsa-65")]
        MlDsa65,
        #[serde(rename = "ml-dsa-87")]
        MlDsa87,
        #[serde(rename = "slh-dsa-sha2-128s")]
        SlhDsaSha2128s,
        #[serde(rename = "slh-dsa-sha2-128f")]
        SlhDsaSha2128f,
        #[serde(rename = "slh-dsa-sha2-192s")]
        SlhDsaSha2192s,
        #[serde(rename = "slh-dsa-sha2-192f")]
        SlhDsaSha2192f,
        #[serde(rename = "slh-dsa-sha2-256s")]
        SlhDsaSha2256s,
        #[serde(rename = "slh-dsa-sha2-256f")]
        SlhDsaSha2256f,
        #[serde(rename = "slh-dsa-shake-128s")]
        SlhDsaShake128s,
        #[serde(rename = "slh-dsa-shake-128f")]
        SlhDsaShake128f,
        #[serde(rename = "slh-dsa-shake-192s")]
        SlhDsaShake192s,
        #[serde(rename = "slh-dsa-shake-192f")]
        SlhDsaShake192f,
        #[serde(rename = "slh-dsa-shake-256s")]
        SlhDsaShake256s,
        #[serde(rename = "slh-dsa-shake-256f")]
        SlhDsaShake256f,
        #[serde(rename = "none")]
        None,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// One of the ids in `keyAlgorithms`. Defaults to `pki.keyAlgorithm`.
        #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
        pub key_alg: Option<BodyKeyAlg>,
        /// The post-quantum key every authority built here holds beside its
        /// classical one (ITU-T X.509 clause 9.8, #68): one of
        /// `alternativeKeyAlgorithms` on GET /admin-api/pki, or `none` for a
        /// classical-only authority. Defaults to `pki.alternativeKeyAlgorithm`.
        #[serde(rename = "altKeyAlg", default, skip_serializing_if = "Option::is_none")]
        pub alt_key_alg: Option<BodyAltKeyAlg>,
        /// The Root’s CN. Defaults to the organisation followed by "Root CA".
        #[serde(rename = "commonName", default, skip_serializing_if = "Option::is_none")]
        pub common_name: Option<String>,
        /// How long it is valid for. Defaults to the root-ca profile’s own twenty
        /// years.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub years: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors122;

    pub type Answer202 = sts_model_management_components_2::DualControlHeld;
}

/// Build or rebuild one scope’s branch — its Intermediate and every Issuing CA
/// under it
pub mod build_pki_scope {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/build-scope";
    pub const OPERATION_ID: &str = "buildPkiScope";

    /// The key algorithm every CA in this branch is generated with.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKeyAlg {
        #[serde(rename = "rsa-2048")]
        Rsa2048,
        #[serde(rename = "rsa-3072")]
        Rsa3072,
        #[serde(rename = "rsa-4096")]
        Rsa4096,
        #[serde(rename = "ec-p256")]
        EcP256,
        #[serde(rename = "ec-p384")]
        EcP384,
        #[serde(rename = "ec-p521")]
        EcP521,
        #[serde(rename = "ed25519")]
        Ed25519,
        #[serde(rename = "ml-dsa-44")]
        MlDsa44,
        #[serde(rename = "ml-dsa-65")]
        MlDsa65,
        #[serde(rename = "ml-dsa-87")]
        MlDsa87,
        #[serde(rename = "slh-dsa-sha2-128s")]
        SlhDsaSha2128s,
        #[serde(rename = "slh-dsa-sha2-128f")]
        SlhDsaSha2128f,
        #[serde(rename = "slh-dsa-sha2-192s")]
        SlhDsaSha2192s,
        #[serde(rename = "slh-dsa-sha2-192f")]
        SlhDsaSha2192f,
        #[serde(rename = "slh-dsa-sha2-256s")]
        SlhDsaSha2256s,
        #[serde(rename = "slh-dsa-sha2-256f")]
        SlhDsaSha2256f,
        #[serde(rename = "slh-dsa-shake-128s")]
        SlhDsaShake128s,
        #[serde(rename = "slh-dsa-shake-128f")]
        SlhDsaShake128f,
        #[serde(rename = "slh-dsa-shake-192s")]
        SlhDsaShake192s,
        #[serde(rename = "slh-dsa-shake-192f")]
        SlhDsaShake192f,
        #[serde(rename = "slh-dsa-shake-256s")]
        SlhDsaShake256s,
        #[serde(rename = "slh-dsa-shake-256f")]
        SlhDsaShake256f,
        #[serde(rename = "mldsa44-rsa2048-pss-sha256")]
        Mldsa44Rsa2048PssSha256,
        #[serde(rename = "mldsa44-rsa2048-pkcs15-sha256")]
        Mldsa44Rsa2048Pkcs15Sha256,
        #[serde(rename = "mldsa44-ed25519-sha512")]
        Mldsa44Ed25519Sha512,
        #[serde(rename = "mldsa44-ecdsa-p256-sha256")]
        Mldsa44EcdsaP256Sha256,
        #[serde(rename = "mldsa65-rsa3072-pss-sha512")]
        Mldsa65Rsa3072PssSha512,
        #[serde(rename = "mldsa65-rsa3072-pkcs15-sha512")]
        Mldsa65Rsa3072Pkcs15Sha512,
        #[serde(rename = "mldsa65-rsa4096-pss-sha512")]
        Mldsa65Rsa4096PssSha512,
        #[serde(rename = "mldsa65-rsa4096-pkcs15-sha512")]
        Mldsa65Rsa4096Pkcs15Sha512,
        #[serde(rename = "mldsa65-ecdsa-p256-sha512")]
        Mldsa65EcdsaP256Sha512,
        #[serde(rename = "mldsa65-ecdsa-p384-sha512")]
        Mldsa65EcdsaP384Sha512,
        #[serde(rename = "mldsa65-ecdsa-brainpoolp256r1-sha512")]
        Mldsa65EcdsaBrainpoolp256r1Sha512,
        #[serde(rename = "mldsa65-ed25519-sha512")]
        Mldsa65Ed25519Sha512,
        #[serde(rename = "mldsa87-ecdsa-p384-sha512")]
        Mldsa87EcdsaP384Sha512,
        #[serde(rename = "mldsa87-ecdsa-brainpoolp384r1-sha512")]
        Mldsa87EcdsaBrainpoolp384r1Sha512,
        #[serde(rename = "mldsa87-ed448-shake256")]
        Mldsa87Ed448Shake256,
        #[serde(rename = "mldsa87-rsa3072-pss-sha512")]
        Mldsa87Rsa3072PssSha512,
        #[serde(rename = "mldsa87-rsa4096-pss-sha512")]
        Mldsa87Rsa4096PssSha512,
        #[serde(rename = "mldsa87-ecdsa-p521-sha512")]
        Mldsa87EcdsaP521Sha512,
        #[serde(rename = "ml-kem-512")]
        MlKem512,
        #[serde(rename = "ml-kem-768")]
        MlKem768,
        #[serde(rename = "ml-kem-1024")]
        MlKem1024,
        #[serde(rename = "ml-kem-768-x25519")]
        MlKem768X25519,
        #[serde(rename = "ml-kem-768-p256")]
        MlKem768P256,
        #[serde(rename = "ml-kem-1024-p384")]
        MlKem1024P384,
    }

    /// The post-quantum key every authority built here holds beside its classical
    /// one (ITU-T X.509 clause 9.8, #68): one of `alternativeKeyAlgorithms` on GET
    /// /admin-api/pki, or `none` for a classical-only authority. Defaults to
    /// `pki.alternativeKeyAlgorithm`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyAltKeyAlg {
        #[serde(rename = "ml-dsa-44")]
        MlDsa44,
        #[serde(rename = "ml-dsa-65")]
        MlDsa65,
        #[serde(rename = "ml-dsa-87")]
        MlDsa87,
        #[serde(rename = "slh-dsa-sha2-128s")]
        SlhDsaSha2128s,
        #[serde(rename = "slh-dsa-sha2-128f")]
        SlhDsaSha2128f,
        #[serde(rename = "slh-dsa-sha2-192s")]
        SlhDsaSha2192s,
        #[serde(rename = "slh-dsa-sha2-192f")]
        SlhDsaSha2192f,
        #[serde(rename = "slh-dsa-sha2-256s")]
        SlhDsaSha2256s,
        #[serde(rename = "slh-dsa-sha2-256f")]
        SlhDsaSha2256f,
        #[serde(rename = "slh-dsa-shake-128s")]
        SlhDsaShake128s,
        #[serde(rename = "slh-dsa-shake-128f")]
        SlhDsaShake128f,
        #[serde(rename = "slh-dsa-shake-192s")]
        SlhDsaShake192s,
        #[serde(rename = "slh-dsa-shake-192f")]
        SlhDsaShake192f,
        #[serde(rename = "slh-dsa-shake-256s")]
        SlhDsaShake256s,
        #[serde(rename = "slh-dsa-shake-256f")]
        SlhDsaShake256f,
        #[serde(rename = "none")]
        None,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// A realm id, `*process`, or omitted for the realm this request arrived
        /// in. **Only this realm's own id is accepted** (empty or `default` also
        /// means this realm): another realm's branch is refused, because this
        /// realm's console does not draw it and a change to it there could not be
        /// seen. Change it through that realm's own API, under `/realm/{id}`.
        /// `*service` and `*process` belong to no realm and are accepted from any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        /// The key algorithm every CA in this branch is generated with.
        #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
        pub key_alg: Option<BodyKeyAlg>,
        /// The post-quantum key every authority built here holds beside its
        /// classical one (ITU-T X.509 clause 9.8, #68): one of
        /// `alternativeKeyAlgorithms` on GET /admin-api/pki, or `none` for a
        /// classical-only authority. Defaults to `pki.alternativeKeyAlgorithm`.
        #[serde(rename = "altKeyAlg", default, skip_serializing_if = "Option::is_none")]
        pub alt_key_alg: Option<BodyAltKeyAlg>,
        /// Replace an imported authority too. Default false.
        #[serde(rename = "replaceImported", default, skip_serializing_if = "Option::is_none")]
        pub replace_imported: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors119;

    pub type Answer202 = sts_model_management_components_2::DualControlHeld;
}

/// Remove this realm's certificate authority entirely
pub mod clear_pki_chain {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/clear";
    pub const OPERATION_ID: &str = "clearPkiChain";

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

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors119;
}

/// Empty this realm’s object store
pub mod clear_pki_objects {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/clear-store";
    pub const OPERATION_ID: &str = "clearPkiObjects";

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

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors119;
}

/// Write a key pair out as PEM, DER, a JWK set or a PKCS#12
pub mod export_pki_key_pair {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/export";
    pub const OPERATION_ID: &str = "exportPkiKeyPair";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct Body {
        /// The object to write out. Omitted, the key pair in `pki_private_key` and
        /// `pki_public_key` is used.
        #[serde(rename = "objectId", default, skip_serializing_if = "Option::is_none")]
        pub object_id: Option<String>,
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

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors121;
}

/// Use a certificate authority this service did not generate
pub mod import_pki_ca {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/import-ca";
    pub const OPERATION_ID: &str = "importPkiCa";

    /// `root`, or one of the use cases.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyUseCase {
        #[serde(rename = "root")]
        Root,
        #[serde(rename = "jose")]
        Jose,
        #[serde(rename = "xml")]
        Xml,
        #[serde(rename = "assertions")]
        Assertions,
        #[serde(rename = "tls")]
        Tls,
        #[serde(rename = "cell")]
        Cell,
        #[serde(rename = "spiffe")]
        Spiffe,
        #[serde(rename = "pep-tls")]
        PepTls,
        #[serde(rename = "realm-tls")]
        RealmTls,
        #[serde(rename = "kdc")]
        Kdc,
        #[serde(rename = "acme")]
        Acme,
        #[serde(rename = "est")]
        Est,
        #[serde(rename = "scep")]
        Scep,
        #[serde(rename = "tls-client")]
        TlsClient,
        #[serde(rename = "message-signing")]
        MessageSigning,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// `*service` for the Root, otherwise a realm id or `*process`. **Only this
        /// realm's own id is accepted** (empty or `default` also means this realm):
        /// another realm's branch is refused, because this realm's console does not
        /// draw it and a change to it there could not be seen. Change it through
        /// that realm's own API, under `/realm/{id}`. `*service` and `*process`
        /// belong to no realm and are accepted from any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        /// `root`, or one of the use cases.
        #[serde(rename = "useCase")]
        pub use_case: BodyUseCase,
        /// The CA certificate. A PEM CA certificate whose private key is
        /// `privateKeyPem`; unparseable text is refused.
        #[serde(rename = "certificatePem")]
        pub certificate_pem: String,
        /// Its private key.
        #[serde(rename = "privateKeyPem")]
        pub private_key_pem: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors119;

    pub type Answer202 = sts_model_management_components_2::DualControlHeld;
}

/// Issue a signing key pair to an application — or, with target=person, to
/// somebody in ou=users — from the Issuing CA
pub mod issue_pki_key_pair {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/issue";
    pub const OPERATION_ID: &str = "issuePkiKeyPair";

    /// WHO the key pair is for. Defaults to `application`, which is what every
    /// caller written before this field existed sends. `person` adds a key pair to
    /// `stsAssertion*` (or `stsSamlAssertion*` for `purpose=saml`) on a `ou=users`
    /// entry instead and returns the private key once.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyTarget {
        #[serde(rename = "application")]
        Application,
        #[serde(rename = "person")]
        Person,
    }

    /// Which assertion profile the key pair is for: `jwt` for RFC 7523 and `saml`
    /// for RFC 7522. Defaults to `jwt`, which is what every caller written before
    /// this field existed sends and is why it is the default rather than a required
    /// field. A value this service does not know is REFUSED rather than defaulted —
    /// a caller that asked for a profile wants a certificate for something, and
    /// quietly handing back the other one would put a key pair on the wrong
    /// attribute set with nothing saying so.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyPurpose {
        #[serde(rename = "jwt")]
        Jwt,
        #[serde(rename = "saml")]
        Saml,
    }

    /// The LEAF's key algorithm. Defaults to the Issuing CA's, which is the chain a
    /// client library is least likely to be surprised by.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKeyAlg {
        #[serde(rename = "rsa-2048")]
        Rsa2048,
        #[serde(rename = "rsa-3072")]
        Rsa3072,
        #[serde(rename = "rsa-4096")]
        Rsa4096,
        #[serde(rename = "ec-p256")]
        EcP256,
        #[serde(rename = "ec-p384")]
        EcP384,
        #[serde(rename = "ec-p521")]
        EcP521,
        #[serde(rename = "ed25519")]
        Ed25519,
        #[serde(rename = "ml-dsa-44")]
        MlDsa44,
        #[serde(rename = "ml-dsa-65")]
        MlDsa65,
        #[serde(rename = "ml-dsa-87")]
        MlDsa87,
        #[serde(rename = "slh-dsa-sha2-128s")]
        SlhDsaSha2128s,
        #[serde(rename = "slh-dsa-sha2-128f")]
        SlhDsaSha2128f,
        #[serde(rename = "slh-dsa-sha2-192s")]
        SlhDsaSha2192s,
        #[serde(rename = "slh-dsa-sha2-192f")]
        SlhDsaSha2192f,
        #[serde(rename = "slh-dsa-sha2-256s")]
        SlhDsaSha2256s,
        #[serde(rename = "slh-dsa-sha2-256f")]
        SlhDsaSha2256f,
        #[serde(rename = "slh-dsa-shake-128s")]
        SlhDsaShake128s,
        #[serde(rename = "slh-dsa-shake-128f")]
        SlhDsaShake128f,
        #[serde(rename = "slh-dsa-shake-192s")]
        SlhDsaShake192s,
        #[serde(rename = "slh-dsa-shake-192f")]
        SlhDsaShake192f,
        #[serde(rename = "slh-dsa-shake-256s")]
        SlhDsaShake256s,
        #[serde(rename = "slh-dsa-shake-256f")]
        SlhDsaShake256f,
        #[serde(rename = "mldsa44-rsa2048-pss-sha256")]
        Mldsa44Rsa2048PssSha256,
        #[serde(rename = "mldsa44-rsa2048-pkcs15-sha256")]
        Mldsa44Rsa2048Pkcs15Sha256,
        #[serde(rename = "mldsa44-ed25519-sha512")]
        Mldsa44Ed25519Sha512,
        #[serde(rename = "mldsa44-ecdsa-p256-sha256")]
        Mldsa44EcdsaP256Sha256,
        #[serde(rename = "mldsa65-rsa3072-pss-sha512")]
        Mldsa65Rsa3072PssSha512,
        #[serde(rename = "mldsa65-rsa3072-pkcs15-sha512")]
        Mldsa65Rsa3072Pkcs15Sha512,
        #[serde(rename = "mldsa65-rsa4096-pss-sha512")]
        Mldsa65Rsa4096PssSha512,
        #[serde(rename = "mldsa65-rsa4096-pkcs15-sha512")]
        Mldsa65Rsa4096Pkcs15Sha512,
        #[serde(rename = "mldsa65-ecdsa-p256-sha512")]
        Mldsa65EcdsaP256Sha512,
        #[serde(rename = "mldsa65-ecdsa-p384-sha512")]
        Mldsa65EcdsaP384Sha512,
        #[serde(rename = "mldsa65-ecdsa-brainpoolp256r1-sha512")]
        Mldsa65EcdsaBrainpoolp256r1Sha512,
        #[serde(rename = "mldsa65-ed25519-sha512")]
        Mldsa65Ed25519Sha512,
        #[serde(rename = "mldsa87-ecdsa-p384-sha512")]
        Mldsa87EcdsaP384Sha512,
        #[serde(rename = "mldsa87-ecdsa-brainpoolp384r1-sha512")]
        Mldsa87EcdsaBrainpoolp384r1Sha512,
        #[serde(rename = "mldsa87-ed448-shake256")]
        Mldsa87Ed448Shake256,
        #[serde(rename = "mldsa87-rsa3072-pss-sha512")]
        Mldsa87Rsa3072PssSha512,
        #[serde(rename = "mldsa87-rsa4096-pss-sha512")]
        Mldsa87Rsa4096PssSha512,
        #[serde(rename = "mldsa87-ecdsa-p521-sha512")]
        Mldsa87EcdsaP521Sha512,
        #[serde(rename = "ml-kem-512")]
        MlKem512,
        #[serde(rename = "ml-kem-768")]
        MlKem768,
        #[serde(rename = "ml-kem-1024")]
        MlKem1024,
        #[serde(rename = "ml-kem-768-x25519")]
        MlKem768X25519,
        #[serde(rename = "ml-kem-768-p256")]
        MlKem768P256,
        #[serde(rename = "ml-kem-1024-p384")]
        MlKem1024P384,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The application to issue to — or the USERNAME, with `target=person`. It
        /// must ALREADY EXIST in this realm — creating one here would be this
        /// endpoint inventing an application, or a person, in order to give it a
        /// credential.
        pub identifier: String,
        /// WHO the key pair is for. Defaults to `application`, which is what every
        /// caller written before this field existed sends. `person` adds a key pair
        /// to `stsAssertion*` (or `stsSamlAssertion*` for `purpose=saml`) on a
        /// `ou=users` entry instead and returns the private key once.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub target: Option<BodyTarget>,
        /// `target=person` only: what the person calls this key pair — at most 40
        /// letters, digits, spaces, dots, dashes, underscores and brackets (#1290).
        /// Optional.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        /// `target=person` only: the `iss` (or SAML `<Issuer>`) their assertions
        /// will carry, written as `stsAssertionIssuer` or `stsSamlAssertionIssuer`.
        /// Defaults to their username, which the grant accepts without anything
        /// being declared — asking an operator to write a name down twice is a
        /// configuration step with no decision in it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
        /// Which assertion profile the key pair is for: `jwt` for RFC 7523 and
        /// `saml` for RFC 7522. Defaults to `jwt`, which is what every caller
        /// written before this field existed sends and is why it is the default
        /// rather than a required field. A value this service does not know is
        /// REFUSED rather than defaulted — a caller that asked for a profile wants
        /// a certificate for something, and quietly handing back the other one
        /// would put a key pair on the wrong attribute set with nothing saying so.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purpose: Option<BodyPurpose>,
        /// The leaf's CN. Defaults to the identifier. The identifier also goes into
        /// a URI subjectAltName either way, because a CN is a display name and a
        /// SAN is the machine-readable one.
        #[serde(rename = "commonName", default, skip_serializing_if = "Option::is_none")]
        pub common_name: Option<String>,
        /// The LEAF's key algorithm. Defaults to the Issuing CA's, which is the
        /// chain a client library is least likely to be surprised by.
        #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
        pub key_alg: Option<BodyKeyAlg>,
        /// How long the certificate is valid. Defaults to `pki.leafLifetimeDays`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub days: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors116;
}

/// Issue a certificate from the form — any profile, any issuer, every extension
pub mod issue_pki_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/issue-certificate";
    pub const OPERATION_ID: &str = "issuePkiCertificate";

    /// At least one subject attribute is required: a `pki_dn_cn` (or another
    /// `pki_dn_*` field: `pki_dn_o`, `pki_dn_ou`, `pki_dn_l`, `pki_dn_st`,
    /// `pki_dn_c`, `pki_dn_email`, `pki_dn_dc`, `pki_dn_uid`,
    /// `pki_dn_serialnumber`) or a `pki_dn_extra` line.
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

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors120;
}

/// Use a key pair of your own for one slot
pub mod pin_pki_key_pair {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/pin-key";
    pub const OPERATION_ID: &str = "pinPkiKeyPair";

    /// The use case.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyUseCase {
        #[serde(rename = "jose")]
        Jose,
        #[serde(rename = "xml")]
        Xml,
        #[serde(rename = "assertions")]
        Assertions,
        #[serde(rename = "tls")]
        Tls,
        #[serde(rename = "cell")]
        Cell,
        #[serde(rename = "spiffe")]
        Spiffe,
        #[serde(rename = "pep-tls")]
        PepTls,
        #[serde(rename = "realm-tls")]
        RealmTls,
        #[serde(rename = "kdc")]
        Kdc,
        #[serde(rename = "acme")]
        Acme,
        #[serde(rename = "est")]
        Est,
        #[serde(rename = "scep")]
        Scep,
        #[serde(rename = "tls-client")]
        TlsClient,
        #[serde(rename = "message-signing")]
        MessageSigning,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// A realm id or `*process`. **Only this realm's own id is accepted**
        /// (empty or `default` also means this realm): another realm's branch is
        /// refused, because this realm's console does not draw it and a change to
        /// it there could not be seen. Change it through that realm's own API,
        /// under `/realm/{id}`. `*service` and `*process` belong to no realm and
        /// are accepted from any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        /// The use case.
        #[serde(rename = "useCase")]
        pub use_case: BodyUseCase,
        /// The algorithm, as it appears in that use case’s certified list —
        /// `RS256`, `ES256:P-256`, `EdDSA:Ed25519`.
        pub slot: String,
        /// Your private key.
        #[serde(rename = "privateKeyPem")]
        pub private_key_pem: String,
        /// Optional. Omit it and this service issues one from its own authority.
        #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
        pub certificate_pem: Option<String>,
        /// Optional, with `certificatePem`: the certificates above it, the one that
        /// issued it first. A pinned signing key publishes them as its `x5c`; each
        /// must have issued the one before (STS-PKI-0209).
        #[serde(rename = "chainPem", default, skip_serializing_if = "Option::is_none")]
        pub chain_pem: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors123;

    pub type Answer202 = sts_model_management_components_2::DualControlHeld;
}

/// Renew the certificates under one Issuing CA, keeping the keys
pub mod recertify_pki_use_case {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/recertify";
    pub const OPERATION_ID: &str = "recertifyPkiUseCase";

    /// The use case to renew.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyUseCase {
        #[serde(rename = "jose")]
        Jose,
        #[serde(rename = "xml")]
        Xml,
        #[serde(rename = "assertions")]
        Assertions,
        #[serde(rename = "tls")]
        Tls,
        #[serde(rename = "cell")]
        Cell,
        #[serde(rename = "spiffe")]
        Spiffe,
        #[serde(rename = "pep-tls")]
        PepTls,
        #[serde(rename = "realm-tls")]
        RealmTls,
        #[serde(rename = "kdc")]
        Kdc,
        #[serde(rename = "acme")]
        Acme,
        #[serde(rename = "est")]
        Est,
        #[serde(rename = "scep")]
        Scep,
        #[serde(rename = "tls-client")]
        TlsClient,
        #[serde(rename = "message-signing")]
        MessageSigning,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// A realm id or `*process`. **Only this realm's own id is accepted**
        /// (empty or `default` also means this realm): another realm's branch is
        /// refused, because this realm's console does not draw it and a change to
        /// it there could not be seen. Change it through that realm's own API,
        /// under `/realm/{id}`. `*service` and `*process` belong to no realm and
        /// are accepted from any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        /// The use case to renew.
        #[serde(rename = "useCase")]
        pub use_case: BodyUseCase,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors119;
}

/// Give one use case’s Issuing CA a new key pair
pub mod reissue_pki_use_case {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/reissue-use-case";
    pub const OPERATION_ID: &str = "reissuePkiUseCase";

    /// One of `jose`, `xml`, `assertions`, `spiffe`, `pep-tls` (a realm) or `tls`
    /// (the process). Asking for one in the wrong scope is refused and the refusal
    /// says which scope it belongs to.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyUseCase {
        #[serde(rename = "jose")]
        Jose,
        #[serde(rename = "xml")]
        Xml,
        #[serde(rename = "assertions")]
        Assertions,
        #[serde(rename = "tls")]
        Tls,
        #[serde(rename = "cell")]
        Cell,
        #[serde(rename = "spiffe")]
        Spiffe,
        #[serde(rename = "pep-tls")]
        PepTls,
        #[serde(rename = "realm-tls")]
        RealmTls,
        #[serde(rename = "kdc")]
        Kdc,
        #[serde(rename = "acme")]
        Acme,
        #[serde(rename = "est")]
        Est,
        #[serde(rename = "scep")]
        Scep,
        #[serde(rename = "tls-client")]
        TlsClient,
        #[serde(rename = "message-signing")]
        MessageSigning,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// A realm id or `*process`. **Only this realm's own id is accepted**
        /// (empty or `default` also means this realm): another realm's branch is
        /// refused, because this realm's console does not draw it and a change to
        /// it there could not be seen. Change it through that realm's own API,
        /// under `/realm/{id}`. `*service` and `*process` belong to no realm and
        /// are accepted from any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        /// One of `jose`, `xml`, `assertions`, `spiffe`, `pep-tls` (a realm) or
        /// `tls` (the process). Asking for one in the wrong scope is refused and
        /// the refusal says which scope it belongs to.
        #[serde(rename = "useCase")]
        pub use_case: BodyUseCase,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors119;

    pub type Answer202 = sts_model_management_components_2::DualControlHeld;
}

/// Re-key one certificate authority so its new key is in the HSM
pub mod rekey_pki_ca_into_hsm {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/rekey-ca-into-hsm";
    pub const OPERATION_ID: &str = "rekeyPkiCaIntoHsm";

    /// Which certificate authority: the service Root, the scope's Intermediate, or
    /// one of its Issuing CAs.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyTier {
        #[serde(rename = "root")]
        Root,
        #[serde(rename = "intermediate")]
        Intermediate,
        #[serde(rename = "issuing")]
        Issuing,
    }

    /// The Issuing CA's use case, for `issuing`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyUseCase {
        #[serde(rename = "jose")]
        Jose,
        #[serde(rename = "xml")]
        Xml,
        #[serde(rename = "assertions")]
        Assertions,
        #[serde(rename = "tls")]
        Tls,
        #[serde(rename = "cell")]
        Cell,
        #[serde(rename = "spiffe")]
        Spiffe,
        #[serde(rename = "pep-tls")]
        PepTls,
        #[serde(rename = "realm-tls")]
        RealmTls,
        #[serde(rename = "kdc")]
        Kdc,
        #[serde(rename = "acme")]
        Acme,
        #[serde(rename = "est")]
        Est,
        #[serde(rename = "scep")]
        Scep,
        #[serde(rename = "tls-client")]
        TlsClient,
        #[serde(rename = "message-signing")]
        MessageSigning,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// A realm id or `*process`; empty for this realm. Ignored for the Root.
        /// **Only this realm's own id is accepted** (empty or `default` also means
        /// this realm): another realm's branch is refused, because this realm's
        /// console does not draw it and a change to it there could not be seen.
        /// Change it through that realm's own API, under `/realm/{id}`. `*service`
        /// and `*process` belong to no realm and are accepted from any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        /// Which certificate authority: the service Root, the scope's Intermediate,
        /// or one of its Issuing CAs.
        pub tier: BodyTier,
        /// The Issuing CA's use case, for `issuing`.
        #[serde(rename = "useCase", default, skip_serializing_if = "Option::is_none")]
        pub use_case: Option<BodyUseCase>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors119;

    pub type Answer202 = sts_model_management_components_2::DualControlHeld;
}

/// Lift a `certificateHold` — the one revocation RFC 5280 lets you undo
pub mod release_pki_certificate_hold {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/release-hold";
    pub const OPERATION_ID: &str = "releasePkiCertificateHold";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// As on `revoke-certificate`: a realm id, `*service`, `*process`, or
        /// omitted for the realm this request arrived in. **Only this realm's own
        /// id is accepted** (empty or `default` also means this realm): another
        /// realm's branch is refused, because this realm's console does not draw it
        /// and a change to it there could not be seen. Change it through that
        /// realm's own API, under `/realm/{id}`. `*service` and `*process` belong
        /// to no realm and are accepted from any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        /// The issuing authority the hold is on. It has to be the same one that
        /// took it — a serial is only unique within an issuer.
        pub ca: String,
        /// The held certificate's serial, spelt however you like.
        #[serde(rename = "serialHex")]
        pub serial_hex: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors119;
}

/// Remove one object from this realm’s store
pub mod remove_pki_object {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/remove-object";
    pub const OPERATION_ID: &str = "removePkiObject";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct Body {
        /// The `id` of a row in `workbench.objects`.
        #[serde(rename = "objectId")]
        pub object_id: String,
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

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors119;
}

/// Take an issued key pair off an application — which is NOT revocation — or
/// revoke one of a person's
pub mod revoke_pki_key_pair {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/revoke";
    pub const OPERATION_ID: &str = "revokePkiKeyPair";

    /// WHOSE key pair. Defaults to `application`, which is what every caller
    /// written before this field existed sends. `person` revokes one of a
    /// `ou=users` entry's key pairs, named by `handle`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyTarget {
        #[serde(rename = "application")]
        Application,
        #[serde(rename = "person")]
        Person,
    }

    /// Which profile's key pair. Defaults to `jwt`. The other profile is untouched
    /// either way.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyPurpose {
        #[serde(rename = "jwt")]
        Jwt,
        #[serde(rename = "saml")]
        Saml,
    }

    /// `target=person` only: why. Defaults to `cessationOfOperation`;
    /// `keyCompromise` also raises a RISC credential-compromise event.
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
        /// The application to take the key pair off — or the USERNAME, with
        /// `target=person`.
        pub identifier: String,
        /// WHOSE key pair. Defaults to `application`, which is what every caller
        /// written before this field existed sends. `person` revokes one of a
        /// `ou=users` entry's key pairs, named by `handle`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub target: Option<BodyTarget>,
        /// Which profile's key pair. Defaults to `jwt`. The other profile is
        /// untouched either way.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purpose: Option<BodyPurpose>,
        /// `target=person` only: the key pair to revoke — its `kid` (`jwt`) or
        /// certificate thumbprint (`saml`), as GET /admin-api/users?user= lists it,
        /// or its certificate's serial in hex. Only that person's key pairs are
        /// searched.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub handle: Option<String>,
        /// `target=person` only: why. Defaults to `cessationOfOperation`;
        /// `keyCompromise` also raises a RISC credential-compromise event.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<BodyReason>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors117;
}

/// Put a serial on one certificate authority's revocation list — which is NOT
/// `revoke`
pub mod revoke_pki_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/revoke-certificate";
    pub const OPERATION_ID: &str = "revokePkiCertificate";

    /// RFC 5280 section 5.3.1. Defaults to `superseded`, which is what this service
    /// uses when it rotates or reissues something itself. `certificateHold` is the
    /// only one `release-hold` can undo; `unspecified` writes no reason code at
    /// all, which is what that value means on the wire.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyReason {
        #[serde(rename = "unspecified")]
        Unspecified,
        #[serde(rename = "keyCompromise")]
        KeyCompromise,
        #[serde(rename = "cACompromise")]
        CACompromise,
        #[serde(rename = "affiliationChanged")]
        AffiliationChanged,
        #[serde(rename = "superseded")]
        Superseded,
        #[serde(rename = "cessationOfOperation")]
        CessationOfOperation,
        #[serde(rename = "certificateHold")]
        CertificateHold,
        #[serde(rename = "privilegeWithdrawn")]
        PrivilegeWithdrawn,
        #[serde(rename = "aACompromise")]
        AACompromise,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Which branch the issuer is in: a realm id, `*service` for the one Root,
        /// `*process` for the process branch, or omitted for the realm this request
        /// arrived in. **Only this realm's own id is accepted** (empty or `default`
        /// also means this realm): another realm's branch is refused, because this
        /// realm's console does not draw it and a change to it there could not be
        /// seen. Change it through that realm's own API, under `/realm/{id}`.
        /// `*service` and `*process` belong to no realm and are accepted from any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        /// The issuing authority, as `GET /admin-api/pki` names it in `revocation`:
        /// `root`, `intermediate`, or a use case id for an Issuing CA. **A
        /// revocation is made BY AN ISSUER** — a serial is only unique within one,
        /// which is why there is a list per CA and not one per realm.
        pub ca: String,
        /// The certificate's serial number in hex. Case, leading zeros and
        /// separators are all ignored: a CRL carries a DER integer and an OCSP
        /// request carries a string somebody typed, and two spellings of one serial
        /// is a certificate that is revoked and reports as good.
        #[serde(rename = "serialHex")]
        pub serial_hex: String,
        /// RFC 5280 section 5.3.1. Defaults to `superseded`, which is what this
        /// service uses when it rotates or reissues something itself.
        /// `certificateHold` is the only one `release-hold` can undo; `unspecified`
        /// writes no reason code at all, which is what that value means on the
        /// wire.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<BodyReason>,
        /// Optional. The subject DN, kept for the operator reading the list — it is
        /// not on the CRL, which carries serials.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        /// Optional. Why, in your own words, for the same reader.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub note: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors125;

    pub type Answer202 = sts_model_management_components_2::DualControlHeld;
}

/// Paranoid PKI mode, the signer truststore and what is pinned
pub mod get_pki_trust {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/pki/trust";
    pub const OPERATION_ID: &str = "getPkiTrust";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(rename = "pinsPage", default, skip_serializing_if = "Option::is_none")]
        pub pins_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200MasterValue {
        #[serde(rename = "auto")]
        Auto,
        #[serde(rename = "on")]
        On,
        #[serde(rename = "off")]
        Off,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Master {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<Answer200MasterValue>,
        #[serde(rename = "inForce", default, skip_serializing_if = "Option::is_none")]
        pub in_force: Option<bool>,
        #[serde(rename = "decidedBy", default, skip_serializing_if = "Option::is_none")]
        pub decided_by: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub product: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RowsItemExemptionsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub check: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub spec: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RowsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purpose: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub setting: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub covers: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub adds: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub anchors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub exemptions: Option<Vec<Answer200RowsItemExemptionsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub phase: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub on: Option<bool>,
        #[serde(rename = "inForce", default, skip_serializing_if = "Option::is_none")]
        pub in_force: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub assessed: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refused: Option<i64>,
        #[serde(rename = "lastRefusal", default, skip_serializing_if = "Option::is_none")]
        pub last_refusal: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Truststore {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub installed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub file: Option<String>,
        #[serde(rename = "loadedFromFile", default, skip_serializing_if = "Option::is_none")]
        pub loaded_from_file: Option<i64>,
        #[serde(rename = "maxAnchors", default, skip_serializing_if = "Option::is_none")]
        pub max_anchors: Option<i64>,
        #[serde(rename = "maxIntermediates", default, skip_serializing_if = "Option::is_none")]
        pub max_intermediates: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub anchors: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub intermediates: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub entries: Option<sts_model_management_components_4::WithOkMessageErrors112>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200PinsItemStatus {
        #[serde(rename = "valid")]
        Valid,
        #[serde(rename = "expiring")]
        Expiring,
        #[serde(rename = "expired")]
        Expired,
        #[serde(rename = "not-yet-valid")]
        NotYetValid,
        #[serde(rename = "revoked")]
        Revoked,
        #[serde(rename = "chain-missing")]
        ChainMissing,
        #[serde(rename = "self-signed")]
        SelfSigned,
        #[serde(rename = "thumbprint-only")]
        ThumbprintOnly,
        #[serde(rename = "unreadable")]
        Unreadable,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PinsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<String>,
        #[serde(rename = "where", default, skip_serializing_if = "Option::is_none")]
        pub where_: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purpose: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub href: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub thumbprint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
        pub not_before: Option<f64>,
        #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
        pub not_after: Option<f64>,
        #[serde(rename = "selfSigned", default, skip_serializing_if = "Option::is_none")]
        pub self_signed: Option<bool>,
        #[serde(rename = "chainedTo", default, skip_serializing_if = "Option::is_none")]
        pub chained_to: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revocation: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<Answer200PinsItemStatus>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fingerprint256: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClientTruststore {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub href: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub count: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub master: Option<Answer200Master>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<Vec<Answer200RowsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub truststore: Option<Answer200Truststore>,
        #[serde(rename = "assessedAt", default, skip_serializing_if = "Option::is_none")]
        pub assessed_at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pins: Option<Vec<Answer200PinsItem>>,
        #[serde(rename = "pinsTotal", default, skip_serializing_if = "Option::is_none")]
        pub pins_total: Option<i64>,
        #[serde(rename = "pinsPaging", default, skip_serializing_if = "Option::is_none")]
        pub pins_paging: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(rename = "clientTruststore", default, skip_serializing_if = "Option::is_none")]
        pub client_truststore: Option<Answer200ClientTruststore>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actions: Option<Vec<String>>,
    }
}

/// Trust a third party's certificate authorities in this realm
pub mod add_signer_trust_anchors {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/trust/add";
    pub const OPERATION_ID: &str = "addSignerTrustAnchors";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyCertificates {
        V1(Vec<String>),
        String(String),
    }

    /// Omitted: a self-issued certificate is an anchor, any other an intermediate.
    /// `accepted`: one leaf a server presents, trusted as itself for outbound TLS
    /// and for nothing else.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKind {
        #[serde(rename = "anchor")]
        Anchor,
        #[serde(rename = "intermediate")]
        Intermediate,
        #[serde(rename = "accepted")]
        Accepted,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyPurposes {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Each PEM block must hold a parseable X.509 certificate; a block that
        /// does not is refused by name (STS-PKI-0238) and the rest are still tried.
        pub certificates: BodyCertificates,
        /// Omitted: a self-issued certificate is an anchor, any other an
        /// intermediate. `accepted`: one leaf a server presents, trusted as itself
        /// for outbound TLS and for nothing else.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<BodyKind>,
        /// Use cases to restrict them to; none means every use case.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purposes: Option<BodyPurposes>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors113;

    pub type Answer202 = sts_model_management_components_2::DualControlHeld;
}

/// Audit what this realm pins, now
pub mod recheck_pinned_certificates {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/trust/recheck";
    pub const OPERATION_ID: &str = "recheckPinnedCertificates";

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

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors114;
}

/// Stop trusting a certificate in this realm's signer truststore
pub mod remove_signer_trust_anchor {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/trust/remove";
    pub const OPERATION_ID: &str = "removeSignerTrustAnchor";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub fingerprint: String,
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

    pub type Answer202 = sts_model_management_components_2::DualControlHeld;
}

/// Set paranoid PKI mode, or one use case's row
pub mod set_paranoid_pki_row {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/trust/set-row";
    pub const OPERATION_ID: &str = "setParanoidPkiRow";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub setting: String,
        /// For `pki.paranoid` the value is `auto`, `on` or `off`; for a
        /// `pki.paranoid<UseCase>` row it is a boolean, or one of the strings true,
        /// false, yes, no, on, off, 1, 0 (case-insensitive).
        pub value: sts_model_base::unions::BoolOrString,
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
        pub setting: Option<String>,
    }
}

/// Stop using a pinned key pair for one slot
pub mod unpin_pki_key_pair {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/unpin-key";
    pub const OPERATION_ID: &str = "unpinPkiKeyPair";

    /// The use case.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyUseCase {
        #[serde(rename = "jose")]
        Jose,
        #[serde(rename = "xml")]
        Xml,
        #[serde(rename = "assertions")]
        Assertions,
        #[serde(rename = "tls")]
        Tls,
        #[serde(rename = "cell")]
        Cell,
        #[serde(rename = "spiffe")]
        Spiffe,
        #[serde(rename = "pep-tls")]
        PepTls,
        #[serde(rename = "realm-tls")]
        RealmTls,
        #[serde(rename = "kdc")]
        Kdc,
        #[serde(rename = "acme")]
        Acme,
        #[serde(rename = "est")]
        Est,
        #[serde(rename = "scep")]
        Scep,
        #[serde(rename = "tls-client")]
        TlsClient,
        #[serde(rename = "message-signing")]
        MessageSigning,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// A realm id; empty for this realm. **Only this realm's own id is
        /// accepted** (empty or `default` also means this realm): another realm's
        /// branch is refused, because this realm's console does not draw it and a
        /// change to it there could not be seen. Change it through that realm's own
        /// API, under `/realm/{id}`. `*service` and `*process` belong to no realm
        /// and are accepted from any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        /// The use case.
        #[serde(rename = "useCase")]
        pub use_case: BodyUseCase,
        /// The slot the key was pinned in.
        pub slot: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors124;

    pub type Answer202 = sts_model_management_components_2::DualControlHeld;
}

/// Replace an application's or a person's key pair with a certificate it
/// already holds — issued by this realm's CA, or by another with its full chain
pub mod upload_pki_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/pki/upload-certificate";
    pub const OPERATION_ID: &str = "uploadPkiCertificate";

    /// Which profile's key pair to replace. Defaults to `jwt`; the other is
    /// untouched.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyPurpose {
        #[serde(rename = "jwt")]
        Jwt,
        #[serde(rename = "saml")]
        Saml,
    }

    /// WHOSE key pair. Defaults to `application`; `person` ADDS a key pair to a
    /// `ou=users` entry, which must already exist (#1290).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyTarget {
        #[serde(rename = "application")]
        Application,
        #[serde(rename = "person")]
        Person,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The application, exactly as the registry holds it — or the USERNAME,
        /// with `target=person`.
        pub identifier: String,
        /// Which profile's key pair to replace. Defaults to `jwt`; the other is
        /// untouched.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purpose: Option<BodyPurpose>,
        /// The leaf certificate, PEM. It may be followed by its chain in the same
        /// value.
        pub certificate: String,
        /// The certificates above it, PEM, in any order: every intermediate and the
        /// self-signed root for an external authority, nothing for this realm's
        /// own.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chain: Option<String>,
        /// Console only: the page to return to. Ignored by this API.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub from: Option<String>,
        /// WHOSE key pair. Defaults to `application`; `person` ADDS a key pair to a
        /// `ou=users` entry, which must already exist (#1290).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub target: Option<BodyTarget>,
        /// `target=person` only: what the person calls this key pair, at most 40
        /// characters. Optional.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors118;
}

/// The policies this realm holds a credential to
pub mod get_policies {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/policies";
    pub const OPERATION_ID: &str = "getPolicies";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub missing: Option<String>,
        #[serde(rename = "clientsPage", default, skip_serializing_if = "Option::is_none")]
        pub clients_page: Option<i64>,
        #[serde(rename = "clientsPer", default, skip_serializing_if = "Option::is_none")]
        pub clients_per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200KindsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub container: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub governs: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tabbed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profiles: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actions: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ProfilesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub stored: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub inherited: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub problems: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PasswordGenerator {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub module: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub version: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pools: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub excluded: Option<Vec<String>>,
        #[serde(rename = "drawsUntil", default, skip_serializing_if = "Option::is_none")]
        pub draws_until: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PasswordDoorsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub door: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub via: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Password {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<sts_model_management_components_4::WithNamePrecedenceStored>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rules: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub defaults: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fields: Option<sts_model_management_components_3::WithContainerDefinitionContainerObjectClasses>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub schema: Option<sts_model_management_components_3::WithContainerDefinitionContainerObjectClasses2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub selectors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub references: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub named: Option<sts_model_management_components_4::WithNamePrecedenceStored2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub generator: Option<Answer200PasswordGenerator>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub doors: Option<Vec<Answer200PasswordDoorsItem>>,
        #[serde(rename = "notDoors", default, skip_serializing_if = "Option::is_none")]
        pub not_doors: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AuthnMail {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub usable: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AuthnMechanismsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub email: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub primary: Option<Option<bool>>,
        #[serde(rename = "secondFactor", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub second_factor: Option<Option<bool>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub active: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AuthnVocabulary {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mechanisms: Option<Vec<String>>,
        #[serde(rename = "secondFactors", default, skip_serializing_if = "Option::is_none")]
        pub second_factors: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Authn {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<sts_model_management_components_1::AuthenticationPolicyRow>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rules: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub defaults: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fields: Option<sts_model_management_components_3::WithContainerDefinitionContainerObjectClasses>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub schema: Option<sts_model_management_components_3::WithContainerDefinitionContainerObjectClasses2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub selectors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub references: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub named: Option<sts_model_management_components_4::WithNamePrecedenceStored2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub from: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub inherited: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mail: Option<Answer200AuthnMail>,
        #[serde(rename = "nistWarning", default, skip_serializing_if = "Option::is_none")]
        pub nist_warning: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mechanisms: Option<Vec<Answer200AuthnMechanismsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub vocabulary: Option<Answer200AuthnVocabulary>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ServiceAccount {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<sts_model_management_components_3::ServiceAccountPolicyRow>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rules: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub defaults: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fields: Option<sts_model_management_components_3::WithContainerDefinitionContainerObjectClasses>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub schema: Option<sts_model_management_components_3::WithContainerDefinitionContainerObjectClasses2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub selectors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub references: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub named: Option<sts_model_management_components_4::WithNamePrecedenceStored2>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PasskeyClientsRowsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub learned: Option<bool>,
        #[serde(rename = "learnedAt", default, skip_serializing_if = "Option::is_none")]
        pub learned_at: Option<String>,
        #[serde(rename = "learnedFailures", default, skip_serializing_if = "Option::is_none")]
        pub learned_failures: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub failures: Option<i64>,
        #[serde(rename = "firstAt", default, skip_serializing_if = "Option::is_none")]
        pub first_at: Option<String>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none")]
        pub last_at: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PasskeyClientsPaging {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pages: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PasskeyClientsActions {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub clear: Option<String>,
        #[serde(rename = "clearAll", default, skip_serializing_if = "Option::is_none")]
        pub clear_all: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PasskeyClients {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub learning: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub threshold: Option<i64>,
        #[serde(rename = "windowHours", default, skip_serializing_if = "Option::is_none")]
        pub window_hours: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub bound: Option<i64>,
        #[serde(rename = "learnedCount", default, skip_serializing_if = "Option::is_none")]
        pub learned_count: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<Vec<Answer200PasskeyClientsRowsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<Answer200PasskeyClientsPaging>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actions: Option<Answer200PasskeyClientsActions>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Passkey {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<sts_model_management_components_2::PasskeyPolicyRow>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rules: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub defaults: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fields: Option<sts_model_management_components_3::WithContainerDefinitionContainerObjectClasses>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub schema: Option<sts_model_management_components_3::WithContainerDefinitionContainerObjectClasses2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub selectors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub references: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub named: Option<sts_model_management_components_4::WithNamePrecedenceStored2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub clients: Option<Answer200PasskeyClients>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Locale {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<sts_model_management_components_4::WithNamePrecedenceStored6>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rules: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub defaults: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fields: Option<sts_model_management_components_3::WithContainerDefinitionContainerObjectClasses>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub schema: Option<sts_model_management_components_3::WithContainerDefinitionContainerObjectClasses2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub selectors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub references: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub named: Option<sts_model_management_components_4::WithNamePrecedenceStored2>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AttributesCatalogueItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub schema: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub custom: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub locked: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub required: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AttributesCustomItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub syntax: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub multi: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        #[serde(rename = "portalVisible", default, skip_serializing_if = "Option::is_none")]
        pub portal_visible: Option<bool>,
        #[serde(rename = "portalEditable", default, skip_serializing_if = "Option::is_none")]
        pub portal_editable: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub masked: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dn: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AttributesSyntaxesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AttributesActions {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub define: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub update: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub remove: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Attributes {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<sts_model_management_components_4::WithNamePrecedenceStored7>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rules: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub defaults: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fields: Option<sts_model_management_components_3::WithContainerDefinitionContainerObjectClasses>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub schema: Option<sts_model_management_components_3::WithContainerDefinitionContainerObjectClasses2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub selectors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub references: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub named: Option<sts_model_management_components_4::WithNamePrecedenceStored2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enforced: Option<bool>,
        #[serde(rename = "alwaysRequired", default, skip_serializing_if = "Option::is_none")]
        pub always_required: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub required: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub catalogue: Option<Vec<Answer200AttributesCatalogueItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub custom: Option<Vec<Answer200AttributesCustomItem>>,
        #[serde(rename = "maxCustom", default, skip_serializing_if = "Option::is_none")]
        pub max_custom: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub syntaxes: Option<Vec<Answer200AttributesSyntaxesItem>>,
        #[serde(rename = "missingFilter", default, skip_serializing_if = "Option::is_none")]
        pub missing_filter: Option<String>,
        #[serde(rename = "missingAsked", default, skip_serializing_if = "Option::is_none")]
        pub missing_asked: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub missing: Option<Option<i64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actions: Option<Answer200AttributesActions>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PostLogin {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<sts_model_management_components_3::PostLoginPolicyRow>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rules: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub defaults: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fields: Option<sts_model_management_components_3::WithContainerDefinitionContainerObjectClasses>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub schema: Option<sts_model_management_components_3::WithContainerDefinitionContainerObjectClasses2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub selectors: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub references: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub named: Option<sts_model_management_components_4::WithNamePrecedenceStored2>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kinds: Option<Vec<Answer200KindsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profiles: Option<Vec<Answer200ProfilesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_4::WithPagePagesPerPage2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actions: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enforced: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enforcement: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub password: Option<Answer200Password>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authn: Option<Answer200Authn>,
        #[serde(rename = "serviceAccount", default, skip_serializing_if = "Option::is_none")]
        pub service_account: Option<Answer200ServiceAccount>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub passkey: Option<Answer200Passkey>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub locale: Option<Answer200Locale>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attributes: Option<Answer200Attributes>,
        #[serde(rename = "postLogin", default, skip_serializing_if = "Option::is_none")]
        pub post_login: Option<Answer200PostLogin>,
    }
}

/// Offer ML-DSA again to one learned client
pub mod clear_passkey_client {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/clear-passkey-client";
    pub const OPERATION_ID: &str = "clearPasskeyClient";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The learned client, as listed.
        pub client: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors147;
}

/// Offer ML-DSA again to every learned client
pub mod clear_passkey_clients {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/clear-passkey-clients";
    pub const OPERATION_ID: &str = "clearPasskeyClients";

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

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors147;
}

/// Define a custom attribute in this realm
pub mod define_person_attribute {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/define-person-attribute";
    pub const OPERATION_ID: &str = "definePersonAttribute";

    /// What its values are checked against. Default `string`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodySyntax {
        #[serde(rename = "string")]
        String,
        #[serde(rename = "integer")]
        Integer,
        #[serde(rename = "boolean")]
        Boolean,
        #[serde(rename = "date")]
        Date,
        #[serde(rename = "email")]
        Email,
        #[serde(rename = "uri")]
        Uri,
        #[serde(rename = "dn")]
        Dn,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The attribute's name.
        pub name: String,
        /// What the pages draw beside the name.
        pub label: String,
        /// What its values are checked against. Default `string`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub syntax: Option<BodySyntax>,
        /// Whether it holds several values (`true`, or `multiple` from a form).
        /// Default false.
        #[serde(rename = "multiValued", default, skip_serializing_if = "Option::is_none")]
        pub multi_valued: Option<sts_model_base::unions::BoolOrString>,
        /// What it is for. Optional.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        /// Whether a person sees their own values on the user portal's Overview
        /// (#700). Default false.
        #[serde(rename = "portalVisible", default, skip_serializing_if = "Option::is_none")]
        pub portal_visible: Option<bool>,
        /// Whether a person may change their own values there (`POST
        /// /account-api/attributes`). Implies `portalVisible`, which is stored true
        /// with it. Default false.
        #[serde(rename = "portalEditable", default, skip_serializing_if = "Option::is_none")]
        pub portal_editable: Option<bool>,
        /// Whether the console and the user portal draw its values masked, with a
        /// Show control (ASVS 5.0.0 14.2.6). Presentation only: every API answers
        /// the whole value. Default false.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub masked: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors150;
}

/// Delete a named authentication policy
pub mod delete_named_authn_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/delete-named-authn-policy";
    pub const OPERATION_ID: &str = "deleteNamedAuthnPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The policy's name.
        pub name: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors144;
}

/// The kinds a named policy may be made of, and which of a kind's fields a save
/// requires
pub mod get_new_policy_form {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/policies/new";
    pub const OPERATION_ID: &str = "getNewPolicyForm";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_2::NewPolicyForm;
}

/// Remove a custom attribute of this realm
pub mod remove_person_attribute {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/remove-person-attribute";
    pub const OPERATION_ID: &str = "removePersonAttribute";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The attribute's name.
        pub name: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors150;
}

/// Remove this realm's attribute policy profile
pub mod reset_attributes_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/reset-attributes-policy";
    pub const OPERATION_ID: &str = "resetAttributesPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Which profile: `default` goes back to inheriting; a named one is
        /// removed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors149;
}

/// Remove this realm's authentication policy profile
pub mod reset_authn_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/reset-authn-policy";
    pub const OPERATION_ID: &str = "resetAuthnPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Which profile. Only `default` exists.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors143;
}

/// Remove this realm's locale policy profile
pub mod reset_locale_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/reset-locale-policy";
    pub const OPERATION_ID: &str = "resetLocalePolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Which profile: `default` goes back to inheriting; a named one is
        /// removed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors148;
}

/// Remove this realm's passkey policy profile
pub mod reset_passkey_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/reset-passkey-policy";
    pub const OPERATION_ID: &str = "resetPasskeyPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Which profile: `default` goes back to inheriting; a named one is
        /// removed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors146;
}

/// Remove this realm's password policy profile
pub mod reset_password_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/reset-password-policy";
    pub const OPERATION_ID: &str = "resetPasswordPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Which profile: `default` goes back to inheriting; a named one is
        /// removed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors142;
}

/// Remove this realm's post-login activity policy profile
pub mod reset_post_login_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/reset-postLogin-policy";
    pub const OPERATION_ID: &str = "resetPostLoginPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Which profile: `default` goes back to inheriting; a named one is
        /// removed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors151;
}

/// Remove this realm's service-account policy profile
pub mod reset_service_account_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/reset-serviceAccount-policy";
    pub const OPERATION_ID: &str = "resetServiceAccountPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Which profile: `default` goes back to inheriting; a named one is
        /// removed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors145;
}

/// Set the attribute policy profile
pub mod save_attributes_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/save-attributes-policy";
    pub const OPERATION_ID: &str = "saveAttributesPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyRequiredAttributes {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Which profile: `default`, or a named profile (lower-case letters, digits
        /// and hyphens), which is created by its first save. Left out, the save
        /// edits the default profile; given empty, or null, it is refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
        /// What the profile is for, for the next person. Optional.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        /// A named profile only: the lowest matching precedence wins. Default 100.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub precedence: Option<sts_model_base::unions::IntegerOrString>,
        /// The attributes every person in this realm must hold a value of, besides
        /// uid, cn and sn, which are always required. A list, or comma-separated.
        /// Any attribute a person may be given a value for: the inetOrgPerson
        /// schema, the credential catalogue, mail, and this realm's custom
        /// attributes. Enforced in product mode: a create without one is refused at
        /// every door, and an edit may not take one away. Default givenName, sn and
        /// mail. Default `givenName, sn, mail`.
        #[serde(rename = "requiredAttributes")]
        pub required_attributes: BodyRequiredAttributes,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors149;
}

/// Set the authentication policy profile
pub mod save_authn_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/save-authn-policy";
    pub const OPERATION_ID: &str = "saveAuthnPolicy";

    /// `if-held`: a person is asked for a second factor when they hold one (or
    /// their entry says stsMfaRequired). `always`: everybody in this realm is, and
    /// somebody who holds none is sent to enrol one at their next sign-in. This
    /// replaced authn.mfaRequired. There is no "never": a held factor is always
    /// asked for. Default `if-held`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyRequireSecondFactor {
        #[serde(rename = "if-held")]
        IfHeld,
        #[serde(rename = "always")]
        Always,
    }

    /// For anybody holding a console role (Admin Read or Admin Write) who holds no
    /// second factor. `offer`: they are shown the step that sets one up, with an
    /// Ignore button, at every sign-in. `always`: they must set one up before they
    /// are signed in — except the default realm's built-in administrator
    /// (admin.bootstrapUsername), who is only ever offered one, so a service is
    /// never left with nobody who can sign in. `if-held`: as everybody else, by the
    /// field above. WEAKER THAN `always`: an administrator on a password alone is
    /// an administrator anyone with the password is. Default `offer`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyRequireSecondFactorForAdministrators {
        #[serde(rename = "if-held")]
        IfHeld,
        #[serde(rename = "offer")]
        Offer,
        #[serde(rename = "always")]
        Always,
    }

    /// #2031. `no`: no requirement beyond the mechanism rows. `always`: a session
    /// starts only where the credential that completed the sign-in (a passkey, a
    /// security key, a certificate or a smart card) is on an active hardware token
    /// whose attestation the register recorded; the default realm's built-in
    /// administrator is exempt. Default `no`; a save that leaves it out keeps the
    /// profile's current value.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyRequireAttestedHardware {
        #[serde(rename = "no")]
        No,
        #[serde(rename = "always")]
        Always,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Which profile. Only `default` exists.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
        /// What the profile is for, for the next person. Optional.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        /// `if-held`: a person is asked for a second factor when they hold one (or
        /// their entry says stsMfaRequired). `always`: everybody in this realm is,
        /// and somebody who holds none is sent to enrol one at their next sign-in.
        /// This replaced authn.mfaRequired. There is no "never": a held factor is
        /// always asked for. Default `if-held`.
        #[serde(rename = "requireSecondFactor")]
        pub require_second_factor: BodyRequireSecondFactor,
        /// For anybody holding a console role (Admin Read or Admin Write) who holds
        /// no second factor. `offer`: they are shown the step that sets one up,
        /// with an Ignore button, at every sign-in. `always`: they must set one up
        /// before they are signed in — except the default realm's built-in
        /// administrator (admin.bootstrapUsername), who is only ever offered one,
        /// so a service is never left with nobody who can sign in. `if-held`: as
        /// everybody else, by the field above. WEAKER THAN `always`: an
        /// administrator on a password alone is an administrator anyone with the
        /// password is. Default `offer`.
        #[serde(rename = "requireSecondFactorForAdministrators")]
        pub require_second_factor_for_administrators: BodyRequireSecondFactorForAdministrators,
        /// #2031. `no`: no requirement beyond the mechanism rows. `always`: a
        /// session starts only where the credential that completed the sign-in (a
        /// passkey, a security key, a certificate or a smart card) is on an active
        /// hardware token whose attestation the register recorded; the default
        /// realm's built-in administrator is exempt. Default `no`; a save that
        /// leaves it out keeps the profile's current value.
        #[serde(rename = "requireAttestedHardware", default, skip_serializing_if = "Option::is_none")]
        pub require_attested_hardware: Option<BodyRequireAttestedHardware>,
        /// A password on the sign-in screen. As a SECOND factor it is the password
        /// asked for after a wallet or other passwordless first factor.
        /// (`true`/`false`, or `TRUE`/`FALSE` from a form.) Default true.
        #[serde(rename = "passwordPrimary")]
        pub password_primary: sts_model_base::unions::BoolOrString,
        /// A password on the sign-in screen. As a SECOND factor it is the password
        /// asked for after a wallet or other passwordless first factor.
        /// (`true`/`false`, or `TRUE`/`FALSE` from a form.) Default true.
        #[serde(rename = "passwordSecondFactor")]
        pub password_second_factor: sts_model_base::unions::BoolOrString,
        /// Any passkey (WebAuthn credential) the person holds, signing them in with
        /// no password. A passkey has no role: this row says, at each sign-in,
        /// whether any of them may be a first factor in this realm, unless the
        /// first factors of the authentication policy an application names
        /// (appAuthnPolicy) say otherwise. (`true`/`false`, or `TRUE`/`FALSE` from
        /// a form.) Default true.
        #[serde(rename = "passkeyPrimary")]
        pub passkey_primary: sts_model_base::unions::BoolOrString,
        /// Any passkey (WebAuthn credential) the person holds, asked for after a
        /// first factor. A passkey has no role: this row says, at each sign-in,
        /// whether any of them may be a second factor in this realm, unless the
        /// second factors of the authentication policy an application names
        /// (appAuthnPolicy) say otherwise. (`true`/`false`, or `TRUE`/`FALSE` from
        /// a form.) Default true.
        #[serde(rename = "securityKeySecondFactor")]
        pub security_key_second_factor: sts_model_base::unions::BoolOrString,
        /// An RFC 6238 one-time code. Never a first factor: this service holds the
        /// same shared secret the app does. Off here, nobody may ENROL one; a
        /// person who already holds one is still asked for it, because an off
        /// switch that downgraded every enrolled account to a password alone would
        /// do something other than it says (this row replaced totp.enabled, and
        /// keeps its contract). (`true`/`false`, or `TRUE`/`FALSE` from a form.)
        /// Default true.
        #[serde(rename = "totpSecondFactor")]
        pub totp_second_factor: sts_model_base::unions::BoolOrString,
        /// An RFC 4226 one-time code from a counter-based token (#1955): a
        /// YubiKey's OTP slot, or a vendor's token an administrator imported from a
        /// PSKC seed file. Never a first factor. OFF BY DEFAULT, and it must be
        /// turned on for this realm before anybody can enrol, claim or be assigned
        /// an HOTP token, so no HOTP token is used at sign-in until it is. Off
        /// here, nobody may ENROL or claim one; a person who already holds one is
        /// still asked for it, as an authenticator app's holder is.
        /// (`true`/`false`, or `TRUE`/`FALSE` from a form.) Default false; a save
        /// that leaves it out keeps the profile's current value, so a client
        /// written before it is not refused and changes nothing.
        #[serde(rename = "hotpSecondFactor", default, skip_serializing_if = "Option::is_none")]
        pub hotp_second_factor: Option<sts_model_base::unions::BoolOrString>,
        /// A YubiKey OTP (Yubico's published modhex one-time password, #1955).
        /// Never a first factor: this service holds the AES key. OFF BY DEFAULT,
        /// and it must be turned on for this realm (with yubiotp.offered) before
        /// anybody can enrol, claim or be assigned a YubiKey OTP, so none is used
        /// at sign-in until it is. Off here, nobody may ENROL, assign or claim one,
        /// even when yubiotp.offered is on; a person who already holds one is still
        /// asked for it. (`true`/`false`, or `TRUE`/`FALSE` from a form.) Default
        /// false; a save that leaves it out keeps the profile's current value, so a
        /// client written before it is not refused and changes nothing.
        #[serde(rename = "yubicoOtpSecondFactor", default, skip_serializing_if = "Option::is_none")]
        pub yubico_otp_second_factor: Option<sts_model_base::unions::BoolOrString>,
        /// A single-use code from a set the person generated. Off here, no new set
        /// may be generated; a set already held still works (this row replaced
        /// backupCodes.enabled, and keeps its contract). (`true`/`false`, or
        /// `TRUE`/`FALSE` from a form.) Default true.
        #[serde(rename = "recoveryCodeSecondFactor")]
        pub recovery_code_second_factor: sts_model_base::unions::BoolOrString,
        /// A six-digit code mailed to the person's VERIFIED address. NIST SP
        /// 800-63B-4 section 3.1.3.1: "Email SHALL NOT be used for out-of-band
        /// authentication", because a mailbox may be reached with a password alone,
        /// and mail may be read in transit or rerouted. Off by default for that
        /// reason; turn it on only where that is an accepted risk. (`true`/`false`,
        /// or `TRUE`/`FALSE` from a form.) Default false.
        #[serde(rename = "emailCodePrimary")]
        pub email_code_primary: sts_model_base::unions::BoolOrString,
        /// A six-digit code mailed to the person's VERIFIED address. NIST SP
        /// 800-63B-4 section 3.1.3.1: "Email SHALL NOT be used for out-of-band
        /// authentication", because a mailbox may be reached with a password alone,
        /// and mail may be read in transit or rerouted. Off by default for that
        /// reason; turn it on only where that is an accepted risk. (`true`/`false`,
        /// or `TRUE`/`FALSE` from a form.) Default false.
        #[serde(rename = "emailCodeSecondFactor")]
        pub email_code_second_factor: sts_model_base::unions::BoolOrString,
        /// A single-use link mailed to the person's VERIFIED address, which
        /// completes the sign-in only in the browser that started it. NIST SP
        /// 800-63B-4 section 3.1.3.1: "Email SHALL NOT be used for out-of-band
        /// authentication", because a mailbox may be reached with a password alone,
        /// and mail may be read in transit or rerouted. Off by default for that
        /// reason; turn it on only where that is an accepted risk. (`true`/`false`,
        /// or `TRUE`/`FALSE` from a form.) Default false.
        #[serde(rename = "emailLinkPrimary")]
        pub email_link_primary: sts_model_base::unions::BoolOrString,
        /// A single-use link mailed to the person's VERIFIED address, which
        /// completes the sign-in only in the browser that started it. NIST SP
        /// 800-63B-4 section 3.1.3.1: "Email SHALL NOT be used for out-of-band
        /// authentication", because a mailbox may be reached with a password alone,
        /// and mail may be read in transit or rerouted. Off by default for that
        /// reason; turn it on only where that is an accepted risk. (`true`/`false`,
        /// or `TRUE`/`FALSE` from a form.) Default false.
        #[serde(rename = "emailLinkSecondFactor")]
        pub email_link_second_factor: sts_model_base::unions::BoolOrString,
        /// A verified TLS client certificate that is not a smart card: GET
        /// /tls/sign-in, or Continue with your certificate on the sign-in screen. A
        /// smart card certificate is `smartCardPrimary`'s, which follows this one
        /// while unset (#2031). (`true`/`false`, or `TRUE`/`FALSE` from a form.)
        /// Default true.
        #[serde(rename = "certificatePrimary")]
        pub certificate_primary: sts_model_base::unions::BoolOrString,
        /// A smart card (PIV/CAC) certificate: an attested PIV key, a certificate
        /// enrolled here under a PIV slot profile, an outside card mapped by its
        /// card UUID, or one under a certSignIn.profiles profile marked smartCard
        /// (#2031). `true`, `false`, or `follow`: while the profile stores no value
        /// it follows `certificatePrimary`, and `follow` keeps it so. Default
        /// `follow`; a save that leaves it out keeps what the profile has now,
        /// following included, so a client written before it is not refused and
        /// changes nothing.
        #[serde(rename = "smartCardPrimary", default, skip_serializing_if = "Option::is_none")]
        pub smart_card_primary: Option<sts_model_base::unions::BoolOrString>,
        /// A PIV card authentication (slot 9e) certificate, whose key works without
        /// a PIN; a smart card too, so `smartCardPrimary` must also be on (#2031).
        /// `true`, `false`, or `follow`: while the profile stores no value it
        /// follows the piv.cardAuthSignIn setting (false by default). Default
        /// `follow`; a save that leaves it out keeps what the profile has now.
        #[serde(rename = "smartCardCardAuthPrimary", default, skip_serializing_if = "Option::is_none")]
        pub smart_card_card_auth_primary: Option<sts_model_base::unions::BoolOrString>,
        /// GET /authn/spnego with a Kerberos ticket, other than PKINIT with a smart
        /// card, which is `pkinitSmartCardPrimary`'s and follows this one while
        /// unset (#2031). (`true`/`false`, or `TRUE`/`FALSE` from a form.) Default
        /// true.
        #[serde(rename = "kerberosPrimary")]
        pub kerberos_primary: sts_model_base::unions::BoolOrString,
        /// GET /authn/spnego with a Kerberos ticket that carries this realm's
        /// pkinit-smartcard indicator (#2031). `true`, `false`, or `follow`: while
        /// the profile stores no value it follows `kerberosPrimary`. Default
        /// `follow`; a save that leaves it out keeps what the profile has now.
        #[serde(rename = "pkinitSmartCardPrimary", default, skip_serializing_if = "Option::is_none")]
        pub pkinit_smart_card_primary: Option<sts_model_base::unions::BoolOrString>,
        /// /authn/wallet with a credential this realm issued, or a SIOPv2
        /// self-issued ID Token from an enrolled key. As a SECOND factor, the
        /// wallet presented after a password. (`true`/`false`, or `TRUE`/`FALSE`
        /// from a form.) Default true.
        #[serde(rename = "walletPrimary")]
        pub wallet_primary: sts_model_base::unions::BoolOrString,
        /// /authn/wallet with a credential this realm issued, or a SIOPv2
        /// self-issued ID Token from an enrolled key. As a SECOND factor, the
        /// wallet presented after a password. (`true`/`false`, or `TRUE`/`FALSE`
        /// from a form.) Default true.
        #[serde(rename = "walletSecondFactor")]
        pub wallet_second_factor: sts_model_base::unions::BoolOrString,
        /// A sign-in asserted by a configured federation partner. (`true`/`false`,
        /// or `TRUE`/`FALSE` from a form.) Default true.
        #[serde(rename = "federationPrimary")]
        pub federation_primary: sts_model_base::unions::BoolOrString,
        /// From the moment it is sent. At most ten minutes, NIST SP 800-63B-4
        /// section 3.1.3.2's bound for an out-of-band secret. Between 60 and 600.
        /// Default 300.
        #[serde(rename = "emailCodeTtlS")]
        pub email_code_ttl_s: sts_model_base::unions::IntegerOrString,
        /// How many wrong codes one sign-in step accepts before it is ended and the
        /// person starts again. The per-person and per-network rate limits apply as
        /// well. Between 1 and 10. Default 5.
        #[serde(rename = "emailCodeAttempts")]
        pub email_code_attempts: sts_model_base::unions::IntegerOrString,
        /// A new code or link replaces the last one, which stops working. At most
        /// three are sent for one sign-in step. Between 15 and 600. Default 60.
        #[serde(rename = "emailResendS")]
        pub email_resend_s: sts_model_base::unions::IntegerOrString,
        /// NIST SP 800-63B-4 section 3.2.2 asks for no more than 100. The person,
        /// and their administrators, are told, and the person turns it on again
        /// from the portal. Between 5 and 100. Default 100.
        #[serde(rename = "emailFailureLimit")]
        pub email_failure_limit: sts_model_base::unions::IntegerOrString,
        /// OFF BY DEFAULT. On, a person signing in on a browser they chose to
        /// remember is not asked for their second factor again within the period
        /// below of last giving it on that browser. NEVER at the admin console, the
        /// user portal or the protocol debugger; never for an administrator; never
        /// while the sign-in's risk is medium or higher; and the sign-in is then
        /// ONE factor to every relying party — amr ["pwd"] and acr "1", as a
        /// password alone — so an application asking for "mfa" is refused it. The
        /// browser is recognised by a bearer cookie: whoever copies the cookie
        /// skips the second factor too, until the copy is caught. (`true`/`false`,
        /// or `TRUE`/`FALSE` from a form.) Default false.
        #[serde(rename = "rememberedBrowserSkipsSecondFactor")]
        pub remembered_browser_skips_second_factor: sts_model_base::unions::BoolOrString,
        /// Counted from the last time the person gave their second factor on that
        /// browser. After it they are asked again, and giving it starts the period
        /// again. Between 1 and 400. Default 30.
        #[serde(rename = "rememberedBrowserDays")]
        pub remembered_browser_days: sts_model_base::unions::IntegerOrString,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors143;
}

/// Set the locale policy profile
pub mod save_locale_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/save-locale-policy";
    pub const OPERATION_ID: &str = "saveLocalePolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Which profile: `default`, or a named profile (lower-case letters, digits
        /// and hyphens), which is created by its first save. Left out, the save
        /// edits the default profile; given empty, or null, it is refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
        /// What the profile is for, for the next person. Optional.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        /// For a named profile (not `default`, where it is ignored) a whole number
        /// from 1 to 1000; as a string, digits only (at most four), and empty means
        /// 100.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub precedence: Option<sts_model_base::unions::IntegerOrString>,
        /// A BCP 47 language tag (RFC 5646), such as en, fr-CA or zh-TW. Pages are
        /// drawn in it when the request, the person's preferredLanguage, the
        /// language chooser and the browser name nothing a catalog answers; dates
        /// and numbers are formatted for it even where no catalog does. Mail to a
        /// person whose entry names no language is written in it. Replaces the
        /// setting mail.defaultLanguage. Default `en`.
        #[serde(rename = "defaultLocale")]
        pub default_locale: String,
        /// ON BY DEFAULT. A person entry created in this realm without a
        /// preferredLanguage (RFC 2798 section 2.7) is given the default language
        /// above as one — by the console, the management API, SCIM, a federated or
        /// self-service sign-up, or a bulk load. A named profile applies where the
        /// application that caused the creation names it, or one of the person's
        /// groups does. Existing entries are never rewritten. (`true`/`false`, or
        /// `TRUE`/`FALSE` from a form.) Default true.
        #[serde(rename = "populatePreferredLanguage")]
        pub populate_preferred_language: sts_model_base::unions::BoolOrString,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors148;
}

/// Create or replace a named authentication policy in this realm
pub mod save_named_authn_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/save-named-authn-policy";
    pub const OPERATION_ID: &str = "saveNamedAuthnPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The policy's name.
        pub name: String,
        /// What the policy is for.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        /// Where several named policies are named for one sign-in, the lowest
        /// applies; 100 when omitted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub precedence: Option<sts_model_base::unions::IntegerOrString>,
        /// The first-factor mechanisms allowed: password, password-mfa, webauthn,
        /// spnego, wallet, federation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mechanisms: Option<Vec<String>>,
        /// The second factors allowed: password, securityKey, totp, recoveryCode,
        /// emailCode, emailLink, wallet.
        #[serde(rename = "secondFactors", default, skip_serializing_if = "Option::is_none")]
        pub second_factors: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors144;
}

/// Set the passkey policy profile
pub mod save_passkey_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/save-passkey-policy";
    pub const OPERATION_ID: &str = "savePasskeyPolicy";

    /// The `residentKey` an enrolment through *Use a security key* (or one that
    /// names no kind) sends WHILE usernameless sign-in is ON. While it is off the
    /// button always asks `required`, so it makes a discoverable credential as
    /// *Create a passkey* does (which asks `required` always). `discouraged` or
    /// `preferred` spare a security key's few resident slots, at the cost of a key
    /// that needs the username to sign in. Replaces the setting
    /// webauthn.residentKey. Default `required`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodySecurityKeyResidentKey {
        #[serde(rename = "discouraged")]
        Discouraged,
        #[serde(rename = "preferred")]
        Preferred,
        #[serde(rename = "required")]
        Required,
    }

    /// `allow` (the default) accepts any passkey. `disallow` accepts only
    /// DEVICE-BOUND ones: a passkey whose authenticator says it may be backed up or
    /// synced (the BE flag, WebAuthn Level 3 section 6.1) is refused when it is
    /// registered and when it signs somebody in, so a synced passkey enrolled
    /// before the realm said no stops working too. BE never changes for a
    /// credential. Default `allow`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyBackupEligibility {
        #[serde(rename = "allow")]
        Allow,
        #[serde(rename = "disallow")]
        Disallow,
    }

    /// `off` (the default) accepts a passkey whatever its signature algorithm.
    /// `sign-in` accepts only a POST-QUANTUM passkey, one whose algorithm is
    /// ML-DSA-44, ML-DSA-65 or ML-DSA-87 (RFC 9964), when it signs somebody in, as
    /// the first credential or as the second factor; a classical one may still be
    /// registered. `registration-and-sign-in` refuses a classical one at
    /// registration too, and enrolment then offers only ML-DSA. The algorithm
    /// decides, not the lane a key was created in. Refused while the realm offers
    /// no ML-DSA (webauthn.algorithms names none, and neither webauthn.pqcOnly nor
    /// webauthn.pqcAlongsideClassical is on). Default `off`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyPostQuantumRequired {
        #[serde(rename = "off")]
        Off,
        #[serde(rename = "sign-in")]
        SignIn,
        #[serde(rename = "registration-and-sign-in")]
        RegistrationAndSignIn,
    }

    /// `realm` (the default) follows the realm's
    /// webauthn.postQuantumAllowCredentials. Read only while postQuantumRequired
    /// requires a post-quantum passkey at sign-in. `narrow` names only the person's
    /// post-quantum (ML-DSA) passkeys in the passkey step's request, so a classical
    /// one is never offered, and a person whose device holds only their classical
    /// one sees the platform's own "no passkey found" message. `list-and-refuse`
    /// names every passkey they hold and refuses a classical one after the
    /// ceremony, with a page saying that this application requires a post-quantum
    /// passkey and where to add one; the person may then pick a passkey that will
    /// be refused. A person holding no post-quantum passkey is told before any
    /// ceremony either way. Left out of a save, `realm` is kept. Default `realm`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyPostQuantumAllowCredentials {
        #[serde(rename = "realm")]
        Realm,
        #[serde(rename = "narrow")]
        Narrow,
        #[serde(rename = "list-and-refuse")]
        ListAndRefuse,
    }

    /// `realm` (the default) follows webauthn.pqcOnly and
    /// webauthn.pqcAlongsideClassical. `pq-only` offers only ML-DSA, and refuses a
    /// retry with the classical algorithms. `pq-first` offers ML-DSA first and the
    /// classical algorithms after it, even where the realm requests ML-DSA only.
    /// `classical-only` offers no ML-DSA and no post-quantum passkey beside a
    /// classical one, for people whose devices fail an ML-DSA registration. Refused
    /// with postQuantumRequired other than off or with attestationAlgorithms set
    /// (classical-only), and where the algorithms offered name no ML-DSA (pq-only,
    /// pq-first). Left out of a save, `realm` is kept. Default `realm`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyRegistrationMode {
        #[serde(rename = "realm")]
        Realm,
        #[serde(rename = "pq-only")]
        PqOnly,
        #[serde(rename = "pq-first")]
        PqFirst,
        #[serde(rename = "classical-only")]
        ClassicalOnly,
    }

    /// `realm` (the default) follows webauthn.pqcAlongsideClassical. `both` gives
    /// this profile's people a classical and a post-quantum passkey side by side,
    /// each under its own user handle, wherever the realm's setting is off; `one`
    /// gives them one lane wherever it is on. webauthn.pqcOnly still means one
    /// lane. Refused as `both` with registrationMode classical-only. Left out of a
    /// save, `realm` is kept. Default `realm`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyLanes {
        #[serde(rename = "realm")]
        Realm,
        #[serde(rename = "both")]
        Both,
        #[serde(rename = "one")]
        One,
    }

    /// `none` (the default) shows webauthn.rpName alone. `realm`, `organisation` or
    /// `realm-and-organisation` append the realm's name and/or
    /// saml.organizationName, so a person with accounts in several realms can tell
    /// the prompts apart. Default `none`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyRpNameExtras {
        #[serde(rename = "none")]
        None,
        #[serde(rename = "realm")]
        Realm,
        #[serde(rename = "organisation")]
        Organisation,
        #[serde(rename = "realm-and-organisation")]
        RealmAndOrganisation,
    }

    /// `any` BY DEFAULT IN DEVELOPMENT, `not-weaker` IN PRODUCT. Whether a way back
    /// into the account that asks for no passkey — a password reset link, an
    /// activation link, a recovery code, an emailed code or link — restores access
    /// for a person who holds one. `any`: at once. `not-weaker`: the first sign-in
    /// after it that is not a passkey sign-in reaches no application; the person
    /// registers a passkey that satisfies this policy and signs in with it.
    /// `operator-only`: as not-weaker, and the self-service doors (the
    /// forgot-password form, a recovery code or an emailed code or link at sign-in)
    /// are refused; only an administrator's reset link, generated password or
    /// activation link remains. Left out of a save, the built-in default is kept.
    /// Default `any`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyRecoveryAssurance {
        #[serde(rename = "any")]
        Any,
        #[serde(rename = "not-weaker")]
        NotWeaker,
        #[serde(rename = "operator-only")]
        OperatorOnly,
    }

    /// `off` BY DEFAULT. `on` lets an administrator holding the Admin Write console
    /// role enrol a passkey for a person this profile applies to, from the person's
    /// page on the console or /admin-api: the registration ceremony runs in the
    /// administrator's own browser, against an authenticator they hold (a security
    /// key to be handed over, say), under the person's user handle, and is verified
    /// exactly as the person's own registration is — attestation, algorithms and
    /// this policy's registration rules. Nothing made elsewhere can be imported.
    /// The key records which administrator enrolled it and when, and the person is
    /// told. Left out of a save, the built-in default is kept. Default `off`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyAdminEnrolment {
        #[serde(rename = "off")]
        Off,
        #[serde(rename = "on")]
        On,
    }

    /// `none` BY DEFAULT: a registration asks for no credential protection, and its
    /// options are what they always were. Otherwise a registration asks the
    /// authenticator (CTAP 2.1 section 12.1, the credProtect extension) to protect
    /// the new credential at that level: `userVerificationOptional` (level 1, what
    /// a credential has without the extension),
    /// `userVerificationOptionalWithCredentialIDList` (level 2: the key does not
    /// reveal or use the credential without user verification unless the relying
    /// party names it in allowCredentials, so nobody holding the key can find a
    /// discoverable credential on it) or `userVerificationRequired` (level 3: the
    /// key uses the credential only after a PIN or biometric). The level the key
    /// reports is recorded on the passkey. Most platform and synced passkeys report
    /// nothing. Left out of a save, the built-in default is kept. Default `none`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyCredProtect {
        #[serde(rename = "none")]
        None,
        #[serde(rename = "userVerificationOptional")]
        UserVerificationOptional,
        #[serde(rename = "userVerificationOptionalWithCredentialIDList")]
        UserVerificationOptionalWithCredentialIdList,
        #[serde(rename = "userVerificationRequired")]
        UserVerificationRequired,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Which profile: `default`, or a named profile (lower-case letters, digits
        /// and hyphens), which is created by its first save. Left out, the save
        /// edits the default profile; given empty, or null, it is refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
        /// What the profile is for, for the next person. Optional.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        /// A named profile only: the lowest matching precedence wins. Default 100.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub precedence: Option<sts_model_base::unions::IntegerOrString>,
        /// ON BY DEFAULT. On, the sign-in screen offers *Sign in with a passkey*
        /// and the username field's autofill, which ask the browser for any
        /// discoverable credential of this realm (WebAuthn Level 3 section 5.4,
        /// `allowCredentials` empty) and sign in the account its user handle names,
        /// with user verification required and checked. Off, neither is offered and
        /// a sign-in always names the person first. Replaces the setting
        /// webauthn.usernameless. (`true`/`false`, or `TRUE`/`FALSE` from a form.)
        /// Default true.
        #[serde(rename = "allowUsernameless")]
        pub allow_usernameless: sts_model_base::unions::BoolOrString,
        /// OFF BY DEFAULT. On, an application whose authentication mechanism is a
        /// passkey and nothing else (the authentication policy it names,
        /// appAuthnPolicy, lists `webauthn` alone) gets a sign-in screen with no
        /// username field: *Sign in with a passkey* is the way in, and a sign-in
        /// that names a person is refused. It needs the row above. The realm's
        /// `default` profile does not apply it to the admin console, the debugger
        /// or the user portal; a named profile selecting that application does.
        /// (`true`/`false`, or `TRUE`/`FALSE` from a form.) Default false.
        #[serde(rename = "requireUsernameless")]
        pub require_usernameless: sts_model_base::unions::BoolOrString,
        /// The `residentKey` an enrolment through *Use a security key* (or one that
        /// names no kind) sends WHILE usernameless sign-in is ON. While it is off
        /// the button always asks `required`, so it makes a discoverable credential
        /// as *Create a passkey* does (which asks `required` always). `discouraged`
        /// or `preferred` spare a security key's few resident slots, at the cost of
        /// a key that needs the username to sign in. Replaces the setting
        /// webauthn.residentKey. Default `required`.
        #[serde(rename = "securityKeyResidentKey")]
        pub security_key_resident_key: BodySecurityKeyResidentKey,
        /// `allow` (the default) accepts any passkey. `disallow` accepts only
        /// DEVICE-BOUND ones: a passkey whose authenticator says it may be backed
        /// up or synced (the BE flag, WebAuthn Level 3 section 6.1) is refused when
        /// it is registered and when it signs somebody in, so a synced passkey
        /// enrolled before the realm said no stops working too. BE never changes
        /// for a credential. Default `allow`.
        #[serde(rename = "backupEligibility")]
        pub backup_eligibility: BodyBackupEligibility,
        /// OFF BY DEFAULT. On, registration asks the authenticator for its minimum
        /// PIN length (CTAP 2.1 section 12.4, the minPinLength extension), records
        /// it on the key, and refuses a key whose minimum is below the next row, at
        /// registration and at every sign-in. A key answers only for relying
        /// parties it was configured to tell (CTAP 2.1 setMinPINLength with this RP
        /// ID); every other key, and every platform or synced passkey, does not
        /// report, and is refused unless the row after next is on. (`true`/`false`,
        /// or `TRUE`/`FALSE` from a form.) Default false.
        #[serde(rename = "enforcePinLength")]
        pub enforce_pin_length: sts_model_base::unions::BoolOrString,
        /// The shortest PIN a security key may be set to accept, as the key itself
        /// reports it, while the row above is on. Between 4 (CTAP 2.1's own floor)
        /// and 63. Between 4 and 63. Default 4.
        #[serde(rename = "minPinLength")]
        pub min_pin_length: sts_model_base::unions::IntegerOrString,
        /// OFF BY DEFAULT, which is the strict reading: while the PIN length is
        /// enforced, a key that does not report it is refused. On, such a key is
        /// accepted and only a reported minimum is held to the rule — so the rule
        /// then binds only keys configured to report to this relying party.
        /// (`true`/`false`, or `TRUE`/`FALSE` from a form.) Default false.
        #[serde(rename = "pinLengthOnlyIfSupported")]
        pub pin_length_only_if_supported: sts_model_base::unions::BoolOrString,
        /// OFF BY DEFAULT. The attestation rules (the webauthn.attestation*
        /// settings: the policy, the AAGUID list, the certification level and FIPS)
        /// are checked when a passkey is registered. On, they are checked again at
        /// every sign-in against what was recorded then and the FIDO Metadata
        /// Service as it is now, so a key registered before a rule was tightened,
        /// or whose model was since reported compromised, stops signing anybody in.
        /// A key with no trusted attestation fails every rule that demands one.
        /// (`true`/`false`, or `TRUE`/`FALSE` from a form.) Default false.
        #[serde(rename = "enforceAttestationAtSignIn")]
        pub enforce_attestation_at_sign_in: sts_model_base::unions::BoolOrString,
        /// `off` (the default) accepts a passkey whatever its signature algorithm.
        /// `sign-in` accepts only a POST-QUANTUM passkey, one whose algorithm is
        /// ML-DSA-44, ML-DSA-65 or ML-DSA-87 (RFC 9964), when it signs somebody in,
        /// as the first credential or as the second factor; a classical one may
        /// still be registered. `registration-and-sign-in` refuses a classical one
        /// at registration too, and enrolment then offers only ML-DSA. The
        /// algorithm decides, not the lane a key was created in. Refused while the
        /// realm offers no ML-DSA (webauthn.algorithms names none, and neither
        /// webauthn.pqcOnly nor webauthn.pqcAlongsideClassical is on). Default
        /// `off`.
        #[serde(rename = "postQuantumRequired")]
        pub post_quantum_required: BodyPostQuantumRequired,
        /// `realm` (the default) follows the realm's
        /// webauthn.postQuantumAllowCredentials. Read only while
        /// postQuantumRequired requires a post-quantum passkey at sign-in. `narrow`
        /// names only the person's post-quantum (ML-DSA) passkeys in the passkey
        /// step's request, so a classical one is never offered, and a person whose
        /// device holds only their classical one sees the platform's own "no
        /// passkey found" message. `list-and-refuse` names every passkey they hold
        /// and refuses a classical one after the ceremony, with a page saying that
        /// this application requires a post-quantum passkey and where to add one;
        /// the person may then pick a passkey that will be refused. A person
        /// holding no post-quantum passkey is told before any ceremony either way.
        /// Left out of a save, `realm` is kept. Default `realm`.
        #[serde(rename = "postQuantumAllowCredentials", default, skip_serializing_if = "Option::is_none")]
        pub post_quantum_allow_credentials: Option<BodyPostQuantumAllowCredentials>,
        /// `realm` (the default) offers the realm's webauthn.algorithms. Otherwise
        /// the signature algorithms a passkey registration offers to this profile's
        /// people, in order of preference (an authenticator makes the first it
        /// supports), from the algorithms webauthn.algorithms may name. The next
        /// row may narrow or reorder it, and a passkey whose algorithm is not one
        /// this profile offers is refused when it is registered. Left out of a
        /// save, `realm` is kept. An ordered, comma-separated list of ML-DSA-87,
        /// ML-DSA-65, ML-DSA-44, ES384, EdDSA, ES256, RS256, ESP256, Ed25519,
        /// ESP384, ESP512, ES512, Ed448, ES256K, PS256, PS384, PS512, RS384, RS512,
        /// ML-DSA-87-ES384, ML-DSA-65-ES384, or `none`. Default `realm`.
        #[serde(rename = "registrationAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub registration_algorithms: Option<String>,
        /// `realm` (the default) follows webauthn.pqcOnly and
        /// webauthn.pqcAlongsideClassical. `pq-only` offers only ML-DSA, and
        /// refuses a retry with the classical algorithms. `pq-first` offers ML-DSA
        /// first and the classical algorithms after it, even where the realm
        /// requests ML-DSA only. `classical-only` offers no ML-DSA and no
        /// post-quantum passkey beside a classical one, for people whose devices
        /// fail an ML-DSA registration. Refused with postQuantumRequired other than
        /// off or with attestationAlgorithms set (classical-only), and where the
        /// algorithms offered name no ML-DSA (pq-only, pq-first). Left out of a
        /// save, `realm` is kept. Default `realm`.
        #[serde(rename = "registrationMode", default, skip_serializing_if = "Option::is_none")]
        pub registration_mode: Option<BodyRegistrationMode>,
        /// `realm` (the default) follows webauthn.pqcAlongsideClassical. `both`
        /// gives this profile's people a classical and a post-quantum passkey side
        /// by side, each under its own user handle, wherever the realm's setting is
        /// off; `one` gives them one lane wherever it is on. webauthn.pqcOnly still
        /// means one lane. Refused as `both` with registrationMode classical-only.
        /// Left out of a save, `realm` is kept. Default `realm`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lanes: Option<BodyLanes>,
        /// EMPTY BY DEFAULT: every client is offered the list as it stands.
        /// Otherwise up to 20 rules separated by `;`, each `<browser> on <system>`,
        /// where either side is a family as the passkey ceremony rows name it
        /// (`Chrome`, `Firefox`, `macOS`, `Android`) or `*` for any, optionally
        /// followed by a major-version range (`141`, `130-140`, `130-`, `-140`):
        /// `Firefox 140- on Linux; * on Android 13`. A passkey registration from a
        /// matching client offers the list less ML-DSA (ES256 and RS256 where that
        /// leaves none). Not applied where a classical passkey is not allowed —
        /// registrationMode pq-only, webauthn.pqcOnly, postQuantumRequired
        /// registration-and-sign-in, or at the sign-in step under
        /// postQuantumRequired sign-in — nor to the post-quantum lane, and the
        /// ceremony row says it was not. Left out of a save, empty is kept. Default
        /// empty.
        #[serde(rename = "clientRules", default, skip_serializing_if = "Option::is_none")]
        pub client_rules: Option<String>,
        /// The WebAuthn hints (Level 3 section 5.4.8) the portal's *Create a
        /// passkey* sends, in order, from security-key, client-device and hybrid,
        /// or none. They tell the browser which way of making the passkey to lead
        /// with. A hint may not contradict webauthn.authenticatorAttachment:
        /// client-device implies platform, security-key and hybrid cross-platform.
        /// An ordered, comma-separated list of security-key, client-device, hybrid,
        /// or `none`. Default `client-device,hybrid`.
        #[serde(rename = "passkeyHints")]
        pub passkey_hints: String,
        /// The hints *Use a security key* sends, in order, or none. The button asks
        /// for a cross-platform authenticator, so client-device contradicts it and
        /// is refused. An ordered, comma-separated list of security-key,
        /// client-device, hybrid, or `none`. Default `security-key`.
        #[serde(rename = "securityKeyHints")]
        pub security_key_hints: String,
        /// The hints a sign-in ceremony sends — the passkey step, the sign-in with
        /// no username and its autofill — in order, or none (the default: the
        /// browser offers every way it knows). An ordered, comma-separated list of
        /// security-key, client-device, hybrid, or `none`. Default `none`.
        #[serde(rename = "signInHints")]
        pub sign_in_hints: String,
        /// EMPTY BY DEFAULT: no serial is checked. Set to an attribute of a
        /// person's entry (for example `serialNumber`, which may hold several
        /// values), a security key registers only with a TRUSTED enterprise
        /// attestation whose certificate names a device serial that is one of that
        /// person's values. Needs webauthn.attestation set to enterprise, and the
        /// vendor or platform configured to release enterprise attestation to this
        /// RP ID; without that the browser sends ordinary attestation and every
        /// registration is refused. A directory attribute name, or empty for none.
        /// Default empty.
        #[serde(rename = "enterpriseSerialAttribute")]
        pub enterprise_serial_attribute: String,
        /// EMPTY BY DEFAULT: the name the sign-in knows, else the username.
        /// Otherwise up to six directory attributes in order, separated by commas;
        /// a group of attributes separated by spaces (givenName sn) joins their
        /// values. The first whose every attribute has a value becomes
        /// user.displayName (WebAuthn Level 3 section 5.4.3), with control and
        /// direction-changing characters removed and at most 64 characters. The
        /// username is always user.name. Default empty.
        #[serde(rename = "userDisplayName")]
        pub user_display_name: String,
        /// `none` (the default) shows webauthn.rpName alone. `realm`,
        /// `organisation` or `realm-and-organisation` append the realm's name
        /// and/or saml.organizationName, so a person with accounts in several
        /// realms can tell the prompts apart. Default `none`.
        #[serde(rename = "rpNameExtras")]
        pub rp_name_extras: BodyRpNameExtras,
        /// EMPTY BY DEFAULT: the provider's name, else "Passkey" or "Security key".
        /// Otherwise this text, with {provider} and {kind} filled in, at most 60
        /// characters. The person may rename it afterwards, as always. Default
        /// empty.
        #[serde(rename = "credentialLabel")]
        pub credential_label: String,
        /// ON BY DEFAULT: one "Use passkey" step whose request lists every one of
        /// the person's passkeys, and the browser offers whichever is present. Off,
        /// a person with more than one is shown a choice per passkey, by its name,
        /// and the request names only that one. (`true`/`false`, or `TRUE`/`FALSE`
        /// from a form.) Default true.
        #[serde(rename = "aggregateDevices")]
        pub aggregate_devices: sts_model_base::unions::BoolOrString,
        /// `any` BY DEFAULT IN DEVELOPMENT, `not-weaker` IN PRODUCT. Whether a way
        /// back into the account that asks for no passkey — a password reset link,
        /// an activation link, a recovery code, an emailed code or link — restores
        /// access for a person who holds one. `any`: at once. `not-weaker`: the
        /// first sign-in after it that is not a passkey sign-in reaches no
        /// application; the person registers a passkey that satisfies this policy
        /// and signs in with it. `operator-only`: as not-weaker, and the
        /// self-service doors (the forgot-password form, a recovery code or an
        /// emailed code or link at sign-in) are refused; only an administrator's
        /// reset link, generated password or activation link remains. Left out of a
        /// save, the built-in default is kept. Default `any`.
        #[serde(rename = "recoveryAssurance", default, skip_serializing_if = "Option::is_none")]
        pub recovery_assurance: Option<BodyRecoveryAssurance>,
        /// `none` BY DEFAULT: an attestation is accepted whatever it is signed
        /// with. Otherwise a list from post-quantum, ml-dsa-44, ml-dsa-65,
        /// ml-dsa-87, slh-dsa and composite-ml-dsa: a passkey registers only with a
        /// TRUSTED attestation that carries a certificate, whose statement
        /// signature and the signature on every certificate of its chain, from the
        /// leaf to the trust anchor, are each one the list allows (`post-quantum`
        /// allows any ML-DSA, SLH-DSA or composite ML-DSA signature). Self and none
        /// attestation are refused, having no certificate. With
        /// enforceAttestationAtSignIn on, every sign-in holds the passkey to it by
        /// what its registration recorded, so a passkey registered before the rule
        /// stops working. This is the attestation's algorithm, not the passkey's
        /// own (postQuantumRequired). Left out of a save, the built-in default is
        /// kept. An ordered, comma-separated list of post-quantum, ml-dsa-44,
        /// ml-dsa-65, ml-dsa-87, slh-dsa, composite-ml-dsa, or `none`. Default
        /// `none`.
        #[serde(rename = "attestationAlgorithms", default, skip_serializing_if = "Option::is_none")]
        pub attestation_algorithms: Option<String>,
        /// `off` BY DEFAULT. `on` lets an administrator holding the Admin Write
        /// console role enrol a passkey for a person this profile applies to, from
        /// the person's page on the console or /admin-api: the registration
        /// ceremony runs in the administrator's own browser, against an
        /// authenticator they hold (a security key to be handed over, say), under
        /// the person's user handle, and is verified exactly as the person's own
        /// registration is — attestation, algorithms and this policy's registration
        /// rules. Nothing made elsewhere can be imported. The key records which
        /// administrator enrolled it and when, and the person is told. Left out of
        /// a save, the built-in default is kept. Default `off`.
        #[serde(rename = "adminEnrolment", default, skip_serializing_if = "Option::is_none")]
        pub admin_enrolment: Option<BodyAdminEnrolment>,
        /// OFF BY DEFAULT. On, an issuance to an application this profile covers
        /// waits until the sign-on session is bound to the browser's key, and is
        /// refused when the browser skipped that registration or the wait elapsed
        /// without a binding. A session that was never offered registration is not
        /// refused by this row. Refused while authn.deviceBoundSessions is off.
        /// (`true`/`false`, or `TRUE`/`FALSE` from a form.) Default false.
        #[serde(rename = "deviceBoundRequired", default, skip_serializing_if = "Option::is_none")]
        pub device_bound_required: Option<sts_model_base::unions::BoolOrString>,
        /// `none` BY DEFAULT: a registration asks for no credential protection, and
        /// its options are what they always were. Otherwise a registration asks the
        /// authenticator (CTAP 2.1 section 12.1, the credProtect extension) to
        /// protect the new credential at that level: `userVerificationOptional`
        /// (level 1, what a credential has without the extension),
        /// `userVerificationOptionalWithCredentialIDList` (level 2: the key does
        /// not reveal or use the credential without user verification unless the
        /// relying party names it in allowCredentials, so nobody holding the key
        /// can find a discoverable credential on it) or `userVerificationRequired`
        /// (level 3: the key uses the credential only after a PIN or biometric).
        /// The level the key reports is recorded on the passkey. Most platform and
        /// synced passkeys report nothing. Left out of a save, the built-in default
        /// is kept. Default `none`.
        #[serde(rename = "credProtect", default, skip_serializing_if = "Option::is_none")]
        pub cred_protect: Option<BodyCredProtect>,
        /// OFF BY DEFAULT. On, the browser is asked to enforce the row above
        /// (enforceCredentialProtectionPolicy), and a registration whose
        /// authenticator reports a lower level than the row above asks for is
        /// refused; a key that reports nothing is at level 1. Needs the row above
        /// set to a level other than none. Left out of a save, the built-in default
        /// is kept. (`true`/`false`, or `TRUE`/`FALSE` from a form.) Default false.
        #[serde(rename = "enforceCredProtect", default, skip_serializing_if = "Option::is_none")]
        pub enforce_cred_protect: Option<sts_model_base::unions::BoolOrString>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors146;
}

/// Set the password policy profile
pub mod save_password_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/save-password-policy";
    pub const OPERATION_ID: &str = "savePasswordPolicy";

    /// The algorithm a newly stored password is hashed with: scrypt (RFC 7914), the
    /// default, or argon2id (RFC 9106, the OWASP Password Storage Cheat Sheet's
    /// first choice). A stored hash names its own algorithm and parameters and
    /// keeps verifying. One in another algorithm, or in the same algorithm at a
    /// strictly lower cost, is hashed again at the person's next verified sign-in.
    /// A same-algorithm hash already at least this cost is left. Client secrets,
    /// activation tokens, recovery codes and app passwords are not passwords and
    /// stay scrypt. Default `scrypt`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyHashAlgorithm {
        #[serde(rename = "scrypt")]
        Scrypt,
        #[serde(rename = "argon2id")]
        Argon2id,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Which profile: `default`, or a named profile (lower-case letters, digits
        /// and hyphens), which is created by its first save. Left out, the save
        /// edits the default profile; given empty, or null, it is refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
        /// What the profile is for, for the next person. Optional.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        /// A named profile only: the lowest matching precedence wins. Default 100.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub precedence: Option<sts_model_base::unions::IntegerOrString>,
        /// The shortest password this service will set, counted in characters
        /// (Unicode code points, so an emoji is one). The attribute is
        /// draft-behera-ldap-password-policy's. Twelve is the default; NIST SP
        /// 800-63B asks for at least 8, and 15 where a password is the only factor.
        /// Between 1 and 1024. Default 12.
        #[serde(rename = "minLength")]
        pub min_length: sts_model_base::unions::IntegerOrString,
        /// How many of a person's PREVIOUS passwords are remembered and refused.
        /// The current password is always refused as well while this is above 0, so
        /// 5 means a new password may be none of the last six. 0 turns the rule
        /// off. The draft's attribute, with the draft's meaning. Each remembered
        /// password is kept as the hash it was already stored as (argon2id or
        /// scrypt), in pwdHistory on the person's own entry, and checking a new
        /// password costs one hash comparison per one remembered. Between 0 and 24.
        /// Default 5.
        pub history: sts_model_base::unions::IntegerOrString,
        /// Always 0. A policy that asks for symbols is refused: ASVS 5.0.0 6.2.5
        /// requires that a password of any composition be accepted, so length is
        /// what this policy asks for. Between 0 and 16. Default 0.
        #[serde(rename = "minSymbols")]
        pub min_symbols: sts_model_base::unions::IntegerOrString,
        /// Always off. A policy that requires an uppercase letter is refused: ASVS
        /// 5.0.0 6.2.5 requires that a password of any composition be accepted.
        /// (`true`/`false`, or `TRUE`/`FALSE` from a form.) Default false.
        #[serde(rename = "requireUppercase")]
        pub require_uppercase: sts_model_base::unions::BoolOrString,
        /// Always off. A policy that requires a number is refused: ASVS 5.0.0 6.2.5
        /// requires that a password of any composition be accepted.
        /// (`true`/`false`, or `TRUE`/`FALSE` from a form.) Default false.
        #[serde(rename = "requireDigit")]
        pub require_digit: sts_model_base::unions::BoolOrString,
        /// How long a password this service MAKES UP is — for a new user created
        /// from the console or /admin-api, an operator's Generate, and the
        /// product-mode bootstrap account. It must be at least the minimum length
        /// and at least twice the symbol count plus two. Twenty characters from a
        /// 90-character alphabet is about 130 bits. Between 12 and 128. Default 20.
        #[serde(rename = "generatedLength")]
        pub generated_length: sts_model_base::unions::IntegerOrString,
        /// The algorithm a newly stored password is hashed with: scrypt (RFC 7914),
        /// the default, or argon2id (RFC 9106, the OWASP Password Storage Cheat
        /// Sheet's first choice). A stored hash names its own algorithm and
        /// parameters and keeps verifying. One in another algorithm, or in the same
        /// algorithm at a strictly lower cost, is hashed again at the person's next
        /// verified sign-in. A same-algorithm hash already at least this cost is
        /// left. Client secrets, activation tokens, recovery codes and app
        /// passwords are not passwords and stay scrypt. Default `scrypt`.
        #[serde(rename = "hashAlgorithm", default, skip_serializing_if = "Option::is_none")]
        pub hash_algorithm: Option<BodyHashAlgorithm>,
        /// The memory one argon2id hash uses, in kibibytes (m). 19456 KiB (19 MiB)
        /// is OWASP's minimum and the least this service will write. Raising it
        /// makes a stolen store slower to attack, and every sign-in uses that much
        /// more memory. Between 19456 and 1048576. Default 19456.
        #[serde(rename = "argon2Memory", default, skip_serializing_if = "Option::is_none")]
        pub argon2_memory: Option<sts_model_base::unions::IntegerOrString>,
        /// How many passes argon2id makes over its memory (t). 2 is OWASP's minimum
        /// at 19 MiB; each pass adds the same time again. Between 2 and 16. Default
        /// 2.
        #[serde(rename = "argon2Iterations", default, skip_serializing_if = "Option::is_none")]
        pub argon2_iterations: Option<sts_model_base::unions::IntegerOrString>,
        /// How many lanes argon2id divides its memory into (p). It is part of the
        /// hash, not a thread count: node computes a hash on one thread whatever
        /// this says. 1 is OWASP's figure. Between 1 and 16. Default 1.
        #[serde(rename = "argon2Parallelism", default, skip_serializing_if = "Option::is_none")]
        pub argon2_parallelism: Option<sts_model_base::unions::IntegerOrString>,
        /// scrypt's CPU and memory cost for a newly stored password while the
        /// algorithm is scrypt, as a power of two: 15 (the default) is N=32768.
        /// OWASP's table pairs it with the parallelism: 2^17 with p=1, 2^16 with
        /// p=2, 2^15 with p=3, 2^14 with p=5, or 2^13 with p=10. The default is
        /// 2^15 with p=3, one of those pairs. A parallelism below the pair for the
        /// chosen cost is refused. Between 13 and 20. Default 15.
        #[serde(rename = "scryptLogN", default, skip_serializing_if = "Option::is_none")]
        pub scrypt_log_n: Option<sts_model_base::unions::IntegerOrString>,
        /// scrypt's block size for a newly stored password while the algorithm is
        /// scrypt. Memory is about 128 × N × r bytes; 8 is the figure RFC 7914 and
        /// OWASP give. Between 8 and 16. Default 8.
        #[serde(rename = "scryptBlockSize", default, skip_serializing_if = "Option::is_none")]
        pub scrypt_block_size: Option<sts_model_base::unions::IntegerOrString>,
        /// scrypt's parallelism for a newly stored password while the algorithm is
        /// scrypt. Node computes it on one thread, so a higher value costs time
        /// rather than cores; the cost's description lists the pairs OWASP accepts.
        /// The default is 3. A value below OWASP's pair for the chosen cost is
        /// refused. Between 1 and 16. Default 3.
        #[serde(rename = "scryptParallelism", default, skip_serializing_if = "Option::is_none")]
        pub scrypt_parallelism: Option<sts_model_base::unions::IntegerOrString>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors142;
}

/// Set the post-login activity policy profile
pub mod save_post_login_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/save-postLogin-policy";
    pub const OPERATION_ID: &str = "savePostLoginPolicy";

    /// leave: not asked. invite: asked to register a post-quantum passkey, and may
    /// always skip it. require: asked, and may skip it only until the allotted time
    /// has passed. Default `leave`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyNoPasskey {
        #[serde(rename = "leave")]
        Leave,
        #[serde(rename = "invite")]
        Invite,
        #[serde(rename = "require")]
        Require,
    }

    /// upgrade: the person uses their classical passkey once, then an ML-DSA
    /// passkey replaces it in place on the same authenticator — one passkey,
    /// nothing left behind. alongside: an ML-DSA passkey is added beside it, in the
    /// post-quantum lane where the realm offers two lanes, or on another
    /// authenticator where it offers one. automatic: alongside where the person's
    /// passkey policy offers two lanes, upgrade where it offers one. Default
    /// `automatic`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyMethod {
        #[serde(rename = "automatic")]
        Automatic,
        #[serde(rename = "upgrade")]
        Upgrade,
        #[serde(rename = "alongside")]
        Alongside,
    }

    /// any: its key algorithm is ML-DSA. post-quantum: its key algorithm is ML-DSA
    /// AND its recorded attestation was signed with post-quantum algorithms
    /// throughout; a passkey with a classical attestation, or none recorded, does
    /// not count, and its holder is asked for one that does. Default `any`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyAttestation {
        #[serde(rename = "any")]
        Any,
        #[serde(rename = "post-quantum")]
        PostQuantum,
    }

    /// none: ML-DSA only. classical: after an ML-DSA registration fails on the
    /// device, a retry with the classical algorithms is offered (where the passkey
    /// policy allows one) — a classical passkey is better than a password, and its
    /// holder is asked for the migration later like anyone else's. Default `none`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyNoPasskeyFallback {
        #[serde(rename = "none")]
        None,
        #[serde(rename = "classical")]
        Classical,
    }

    /// A person whose mail is not encrypted: leave, invite or require. Left out,
    /// the stored value stays.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyMailNoKey {
        #[serde(rename = "leave")]
        Leave,
        #[serde(rename = "invite")]
        Invite,
        #[serde(rename = "require")]
        Require,
    }

    /// What the step offers: either, openpgp or smime (uploaded). Left out, the
    /// stored value stays.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyMailPrefer {
        #[serde(rename = "either")]
        Either,
        #[serde(rename = "openpgp")]
        Openpgp,
        #[serde(rename = "smime")]
        Smime,
    }

    /// What makes a certificate due: classical-issuer, expiring or both. Left out,
    /// the stored value stays.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyPivTrigger {
        #[serde(rename = "classical-issuer")]
        ClassicalIssuer,
        #[serde(rename = "expiring")]
        Expiring,
        #[serde(rename = "both")]
        Both,
    }

    /// reissue (a new certificate over a key the card makes again) or rekey (a
    /// post-quantum subject key in a signature slot; slot 9d is not asked, because
    /// a KEM cannot sign the certificate request). Left out, the stored value
    /// stays.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyPivTarget {
        #[serde(rename = "reissue")]
        Reissue,
        #[serde(rename = "rekey")]
        Rekey,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Which profile: `default`, or a named profile (lower-case letters, digits
        /// and hyphens), which is created by its first save. Left out, the save
        /// edits the default profile; given empty, or null, it is refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
        /// What the profile is for, for the next person. Optional.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        /// A named profile only: the lowest matching precedence wins. Default 100.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub precedence: Option<sts_model_base::unions::IntegerOrString>,
        /// OFF BY DEFAULT. On, every person this profile reaches who is due the
        /// activity below is asked to do it after signing in, before they are sent
        /// back to the application. A named profile with this off EXCLUDES whoever
        /// it is selected for: the members of the groups naming it, and a sign-in
        /// to an application naming it. (`true`/`false`, or `TRUE`/`FALSE` from a
        /// form.) Default false.
        pub enabled: sts_model_base::unions::BoolOrString,
        /// What is asked. pqc-passkey-migration: a person holding a passkey made
        /// with a classical algorithm is asked to register a post-quantum (ML-DSA)
        /// passkey. Whether the classical passkey is replaced in place or kept
        /// beside it is the method's to say (below). Nobody is asked where the
        /// realm offers no ML-DSA algorithm at registration (the default
        /// webauthn.algorithms does). Default `pqc-passkey-migration`.
        pub activity: String,
        /// How long Skip puts the activity off for that person. Between 1 and 90.
        /// Default 7.
        #[serde(rename = "snoozeDays")]
        pub snooze_days: sts_model_base::unions::IntegerOrString,
        /// Counted from the person's FIRST invitation. When it has passed, Skip is
        /// gone and the sign-in is held — no session is started — until the
        /// activity is done. 0 is no deadline: it can always be skipped. Between 0
        /// and 3650. Default 0.
        #[serde(rename = "graceDays")]
        pub grace_days: sts_model_base::unions::IntegerOrString,
        /// leave: not asked. invite: asked to register a post-quantum passkey, and
        /// may always skip it. require: asked, and may skip it only until the
        /// allotted time has passed. Default `leave`.
        #[serde(rename = "noPasskey")]
        pub no_passkey: BodyNoPasskey,
        /// upgrade: the person uses their classical passkey once, then an ML-DSA
        /// passkey replaces it in place on the same authenticator — one passkey,
        /// nothing left behind. alongside: an ML-DSA passkey is added beside it, in
        /// the post-quantum lane where the realm offers two lanes, or on another
        /// authenticator where it offers one. automatic: alongside where the
        /// person's passkey policy offers two lanes, upgrade where it offers one.
        /// Default `automatic`.
        pub method: BodyMethod,
        /// any: its key algorithm is ML-DSA. post-quantum: its key algorithm is
        /// ML-DSA AND its recorded attestation was signed with post-quantum
        /// algorithms throughout; a passkey with a classical attestation, or none
        /// recorded, does not count, and its holder is asked for one that does.
        /// Default `any`.
        pub attestation: BodyAttestation,
        /// none: ML-DSA only. classical: after an ML-DSA registration fails on the
        /// device, a retry with the classical algorithms is offered (where the
        /// passkey policy allows one) — a classical passkey is better than a
        /// password, and its holder is asked for the migration later like anyone
        /// else's. Default `none`.
        #[serde(rename = "noPasskeyFallback")]
        pub no_passkey_fallback: BodyNoPasskeyFallback,
        /// OFF BY DEFAULT. The mail-encryption activity (#2009): a person whose
        /// mail is encrypted to a classical key is asked to register a post-quantum
        /// one. Left out, the profile's stored value stays.
        #[serde(rename = "mailEnabled", default, skip_serializing_if = "Option::is_none")]
        pub mail_enabled: Option<sts_model_base::unions::BoolOrString>,
        /// How long Skip puts the mail-encryption activity off. Between 1 and 90.
        /// Left out, the stored value stays.
        #[serde(rename = "mailSnoozeDays", default, skip_serializing_if = "Option::is_none")]
        pub mail_snooze_days: Option<sts_model_base::unions::IntegerOrString>,
        /// The mail-encryption activity's allotted time from the first invitation;
        /// 0 is no deadline. Between 0 and 3650. Left out, the stored value stays.
        #[serde(rename = "mailGraceDays", default, skip_serializing_if = "Option::is_none")]
        pub mail_grace_days: Option<sts_model_base::unions::IntegerOrString>,
        /// A person whose mail is not encrypted: leave, invite or require. Left
        /// out, the stored value stays.
        #[serde(rename = "mailNoKey", default, skip_serializing_if = "Option::is_none")]
        pub mail_no_key: Option<BodyMailNoKey>,
        /// What the step offers: either, openpgp or smime (uploaded). Left out, the
        /// stored value stays.
        #[serde(rename = "mailPrefer", default, skip_serializing_if = "Option::is_none")]
        pub mail_prefer: Option<BodyMailPrefer>,
        /// Days a replaced classical OpenPGP key is kept beside the post-quantum
        /// one; 0 removes it at once. Between 0 and 3650. Left out, the stored
        /// value stays.
        #[serde(rename = "mailKeepClassical", default, skip_serializing_if = "Option::is_none")]
        pub mail_keep_classical: Option<sts_model_base::unions::IntegerOrString>,
        /// OFF BY DEFAULT. The PIV re-issue (#2009): a person holding a PIV slot
        /// certificate this realm issued is asked to enrol a new one when it is
        /// due. Left out, the stored value stays.
        #[serde(rename = "pivEnabled", default, skip_serializing_if = "Option::is_none")]
        pub piv_enabled: Option<sts_model_base::unions::BoolOrString>,
        /// How long Skip puts the PIV re-issue off. Between 1 and 90. Left out, the
        /// stored value stays.
        #[serde(rename = "pivSnoozeDays", default, skip_serializing_if = "Option::is_none")]
        pub piv_snooze_days: Option<sts_model_base::unions::IntegerOrString>,
        /// The PIV re-issue's allotted time from the first invitation; 0 is no
        /// deadline. Between 0 and 3650. Left out, the stored value stays.
        #[serde(rename = "pivGraceDays", default, skip_serializing_if = "Option::is_none")]
        pub piv_grace_days: Option<sts_model_base::unions::IntegerOrString>,
        /// The slots looked at, comma-separated: 9a, 9c, 9d, 9e. Left out, the
        /// stored value stays.
        #[serde(rename = "pivSlots", default, skip_serializing_if = "Option::is_none")]
        pub piv_slots: Option<String>,
        /// What makes a certificate due: classical-issuer, expiring or both. Left
        /// out, the stored value stays.
        #[serde(rename = "pivTrigger", default, skip_serializing_if = "Option::is_none")]
        pub piv_trigger: Option<BodyPivTrigger>,
        /// Days before expiry a certificate is due. Between 1 and 365. Left out,
        /// the stored value stays.
        #[serde(rename = "pivRenewDays", default, skip_serializing_if = "Option::is_none")]
        pub piv_renew_days: Option<sts_model_base::unions::IntegerOrString>,
        /// reissue (a new certificate over a key the card makes again) or rekey (a
        /// post-quantum subject key in a signature slot; slot 9d is not asked,
        /// because a KEM cannot sign the certificate request). Left out, the stored
        /// value stays.
        #[serde(rename = "pivTarget", default, skip_serializing_if = "Option::is_none")]
        pub piv_target: Option<BodyPivTarget>,
        /// Ignored since #1135: a passkey has no role, so a person with none
        /// registers a passkey and nothing else is asked. Accepted so that an older
        /// body is not refused; not stored, not answered.
        #[serde(rename = "noPasskeyRole", default, skip_serializing_if = "Option::is_none")]
        pub no_passkey_role: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors151;
}

/// Set the service-account policy profile
pub mod save_service_account_policy {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/save-serviceAccount-policy";
    pub const OPERATION_ID: &str = "saveServiceAccountPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// Which profile: `default`, or a named profile (lower-case letters, digits
        /// and hyphens), which is created by its first save. Left out, the save
        /// edits the default profile; given empty, or null, it is refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
        /// What the profile is for, for the next person. Optional.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        /// A named profile only: the lowest matching precedence wins. Default 100.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub precedence: Option<sts_model_base::unions::IntegerOrString>,
        /// OFF BY DEFAULT. On, the authentication policy's second-factor
        /// requirements do not apply to a service account in this realm, and nor
        /// does the refusal of a password alone at the password doors (#101). The
        /// account's amr still says pwd only, so a relying party asking for more is
        /// refused it. WEAKER: an account on a password alone is an account anyone
        /// with the password is. (`true`/`false`, or `TRUE`/`FALSE` from a form.)
        /// Default false.
        #[serde(rename = "exemptFromSecondFactor")]
        pub exempt_from_second_factor: sts_model_base::unions::BoolOrString,
        /// OFF BY DEFAULT. Off, the sign-in screen, the user portal and the admin
        /// console refuse a service account, whichever first factor it presents,
        /// and turning a person into a service account ends their browser sessions.
        /// A service account is used by a program, and a program has no business at
        /// a sign-in screen. (`true`/`false`, or `TRUE`/`FALSE` from a form.)
        /// Default false.
        #[serde(rename = "allowBrowserSignIn")]
        pub allow_browser_sign_in: sts_model_base::unions::BoolOrString,
        /// A bind on 389 or 636 (RFC 4513). Off, a service account's right password
        /// is refused there as a wrong one is. (`true`/`false`, or `TRUE`/`FALSE`
        /// from a form.) Default true.
        #[serde(rename = "allowLdapBind")]
        pub allow_ldap_bind: sts_model_base::unions::BoolOrString,
        /// A WS-Security UsernameToken sent to the security token service. Off, a
        /// service account's right password is refused there as a wrong one is.
        /// (`true`/`false`, or `TRUE`/`FALSE` from a form.) Default true.
        #[serde(rename = "allowWsTrust")]
        pub allow_ws_trust: sts_model_base::unions::BoolOrString,
        /// HTTP Basic at /scim/v2 (RFC 7617). Off, a service account's right
        /// password is refused there as a wrong one is. (`true`/`false`, or
        /// `TRUE`/`FALSE` from a form.) Default true.
        #[serde(rename = "allowScim")]
        pub allow_scim: sts_model_base::unions::BoolOrString,
        /// HTTP Basic at the /ssf endpoints (RFC 7617). Off, a service account's
        /// right password is refused there as a wrong one is. (`true`/`false`, or
        /// `TRUE`/`FALSE` from a form.) Default true.
        #[serde(rename = "allowSsf")]
        pub allow_ssf: sts_model_base::unions::BoolOrString,
        /// HTTP Basic at /.well-known/est (RFC 7030 section 3.2.3). Off, a service
        /// account's right password is refused there as a wrong one is.
        /// (`true`/`false`, or `TRUE`/`FALSE` from a form.) Default true.
        #[serde(rename = "allowEst")]
        pub allow_est: sts_model_base::unions::BoolOrString,
        /// An AS-REQ whose pre-authentication proves the password's key (RFC 4120),
        /// and MS-KKDCP. Off, a service account's right password is refused there
        /// as a wrong one is. (`true`/`false`, or `TRUE`/`FALSE` from a form.)
        /// Default true.
        #[serde(rename = "allowKerberos")]
        pub allow_kerberos: sts_model_base::unions::BoolOrString,
        /// grant_type=password at the token endpoint (RFC 6749 section 4.3), where
        /// the realm allows the grant at all. Off, a service account's right
        /// password is refused there as a wrong one is. (`true`/`false`, or
        /// `TRUE`/`FALSE` from a form.) Default true.
        #[serde(rename = "allowPasswordGrant")]
        pub allow_password_grant: sts_model_base::unions::BoolOrString,
        /// OFF BY DEFAULT, so a realm with nowhere to push does not claim that
        /// rotation is configured. The hourly service-accounts.rotate job still
        /// gives every service account that names a push destination a new
        /// generated password each interval, whether or not this is on: pushed to
        /// the destination FIRST, its hash committed only after the push succeeds,
        /// the previous password kept for the overlap below. A failed push changes
        /// nothing. This switch cannot be turned on while this realm has no push
        /// destination. Clear an account's destination to stop rotating it.
        /// (`true`/`false`, or `TRUE`/`FALSE` from a form.) Default false.
        #[serde(rename = "rotationEnabled")]
        pub rotation_enabled: sts_model_base::unions::BoolOrString,
        /// How long a service account's password is kept before the job replaces
        /// it, counted from the last rotation (or the account's last password
        /// change). Between 1 and 3650. Default 30.
        #[serde(rename = "rotationIntervalDays")]
        pub rotation_interval_days: sts_model_base::unions::IntegerOrString,
        /// After a rotation the previous password is accepted for this long, so a
        /// consumer slow to read the new one is not refused — nor counted by risk
        /// scoring as guessing (#226). The previous Kerberos keys are kept as long.
        /// 0: the old password stops at once. Between 0 and 10080. Default 60.
        #[serde(rename = "rotationOverlapMinutes")]
        pub rotation_overlap_minutes: sts_model_base::unions::IntegerOrString,
        /// Drawn by the password policy's generator, so it meets that policy, and
        /// never shorter than its minimum length. Between 16 and 128. Default 32.
        #[serde(rename = "generatedLength")]
        pub generated_length: sts_model_base::unions::IntegerOrString,
        /// ON BY DEFAULT. The owner — a person or a group in this realm — is who
        /// answers for the account; a service account cannot be saved without one
        /// while this is on. (`true`/`false`, or `TRUE`/`FALSE` from a form.)
        /// Default true.
        #[serde(rename = "requireOwner")]
        pub require_owner: sts_model_base::unions::BoolOrString,
        /// A failed rotation is retried at the job's next run. After this many in a
        /// row the account is reported on Monitoring → Service accounts and logged
        /// as an alarm (STS-SVCACCT-0042). Between 1 and 100. Default 3.
        #[serde(rename = "rotationAlarmFailures")]
        pub rotation_alarm_failures: sts_model_base::unions::IntegerOrString,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors145;
}

/// How this realm's policy exports are signed, and whose it trusts
pub mod get_policy_transfer {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/policies/transfer";
    pub const OPERATION_ID: &str = "getPolicyTransfer";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_2::PolicyTransferView;
}

/// Export this realm's policies as a signed JSON document
pub mod export_policies {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/transfer/export";
    pub const OPERATION_ID: &str = "exportPolicies";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The policies to carry, each by its kind and its name. Absent: every
        /// policy this realm stores. A name this realm does not store is refused
        /// (STS-ADMIN-0937) and nothing is exported.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policies: Option<Vec<sts_model_management_components_2::PolicySelection>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_2::PolicyTransferAnswer;
}

/// Import a policy export into this realm
pub mod import_policies {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/transfer/import";
    pub const OPERATION_ID: &str = "importPolicies";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The export, as the JSON object `export` answered in `document` or as
        /// that JSON in a string.
        pub document: sts_model_management_components_2::PolicyTransferValue,
        /// An administrator's yes to trusting another realm's signer for policy
        /// imports in this realm. Ignored for this realm's own signer.
        #[serde(rename = "trustSigner", default, skip_serializing_if = "Option::is_none")]
        pub trust_signer: Option<bool>,
        /// With `trustSigner`: the SHA-256 fingerprint of the Issuing CA the
        /// inspection showed, in either spelling.
        #[serde(rename = "issuerFingerprint", default, skip_serializing_if = "Option::is_none")]
        pub issuer_fingerprint: Option<String>,
        /// The profiles to write, each by its kind and its name, as `inspect` lists
        /// them in `profiles`. Absent: every profile the export carries. A name the
        /// export does not carry is refused (STS-ADMIN-0938) before anything is
        /// trusted or written; the rest of the export is left unwritten.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policies: Option<Vec<sts_model_management_components_2::PolicySelection>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_2::PolicyTransferAnswer;
}

/// Verify a policy export and say who signed it, writing nothing
pub mod inspect_policy_export {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/transfer/inspect";
    pub const OPERATION_ID: &str = "inspectPolicyExport";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The export, as the JSON object `export` answered in `document` or as
        /// that JSON in a string.
        pub document: sts_model_management_components_2::PolicyTransferValue,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_2::PolicyTransferAnswer;
}

/// Change a custom attribute of this realm
pub mod update_person_attribute {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/policies/update-person-attribute";
    pub const OPERATION_ID: &str = "updatePersonAttribute";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The attribute's name.
        pub name: String,
        /// What the pages draw beside the name. Kept when not sent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        /// What it is for; empty removes it. Kept when not sent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        /// Whether a person sees their own values on the user portal. Kept when not
        /// sent; false also turns `portalEditable` off unless that is sent true.
        #[serde(rename = "portalVisible", default, skip_serializing_if = "Option::is_none")]
        pub portal_visible: Option<bool>,
        /// Whether a person may change their own values on the user portal. Kept
        /// when not sent; true turns `portalVisible` on.
        #[serde(rename = "portalEditable", default, skip_serializing_if = "Option::is_none")]
        pub portal_editable: Option<bool>,
        /// Whether the console and the user portal draw its values masked, with a
        /// Show control (ASVS 5.0.0 14.2.6). Kept when not sent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub masked: Option<bool>,
        /// Accepted only as the definition's own syntax; any other is refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub syntax: Option<String>,
        /// Accepted only as the definition's own cardinality; any other is refused.
        #[serde(rename = "multiValued", default, skip_serializing_if = "Option::is_none")]
        pub multi_valued: Option<sts_model_base::unions::BoolOrString>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors150;
}

/// Named truststores and the use cases that trust them (#2118)
pub mod get_truststores {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/truststores";
    pub const OPERATION_ID: &str = "getTruststores";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200StoresItemCertificatesItem {
        /// `anchor` or `intermediate`.
        pub kind: String,
        pub subject: String,
        pub issuer: String,
        /// Milliseconds since the epoch.
        #[serde(rename = "notBefore")]
        pub not_before: f64,
        /// Milliseconds since the epoch.
        #[serde(rename = "notAfter")]
        pub not_after: f64,
        /// SHA-256, upper-case hex without colons: what
        /// `removeTruststoreCertificate` names.
        pub fingerprint256: String,
        /// The certificate as PEM; left out where the caller asked for none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pem: Option<String>,
        /// Why a block is no certificate, in English.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unadmittable: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200StoresItem {
        /// Unique in its realm. A built-in (`system`, `service-root`, …), a view
        /// (`signers`, `client-certificates`), a legacy setting (`setting:<key>`),
        /// a SPIFFE bundle (`spiffe:<trust domain>`) or a named truststore.
        pub name: String,
        /// `built-in`, `view`, `setting`, `spiffe` or `named`.
        pub kind: String,
        /// `service` (the default realm's, nameable by a handshake or outbound use
        /// case) or `realm`.
        pub scope: String,
        /// Whether this realm may change it here: built-ins, views and settings are
        /// changed where they are kept, and a service-wide named truststore only
        /// from the default realm.
        #[serde(rename = "readOnly")]
        pub read_only: bool,
        pub description: String,
        /// The self-issued certificates it holds.
        pub anchors: i64,
        /// The certificates it holds that are steps on a path, not anchors.
        pub intermediates: i64,
        /// Why what it names could not be read (an unreadable legacy file), in
        /// English; empty where nothing is wrong.
        pub problem: String,
        /// Who created a named truststore, by name.
        #[serde(rename = "addedBy", default, skip_serializing_if = "Option::is_none")]
        pub added_by: Option<String>,
        /// A SPIFFE bundle truststore's trust domain.
        #[serde(rename = "trustDomain", default, skip_serializing_if = "Option::is_none")]
        pub trust_domain: Option<String>,
        /// A SPIFFE bundle truststore's JWT-SVID keys, counted.
        #[serde(rename = "jwtKeys", default, skip_serializing_if = "Option::is_none")]
        pub jwt_keys: Option<i64>,
        /// What it holds where that is not certificates: `jwks`, a key set (#2149),
        /// `ssh`, SSH certificate authority keys (#2151), or `cosign`,
        /// `sigstore-root` or `tuf-root`, Sigstore trust material held as a
        /// document (#2152).
        #[serde(rename = "storeKind", default, skip_serializing_if = "Option::is_none")]
        pub store_kind: Option<String>,
        /// A key-set truststore's party, the one whose JSON Web Tokens its keys may
        /// verify: `client:<client_id>`, `federation:<relationship id>`,
        /// `claims-provider:<provider id>`, `oidfed-anchor:<entity id>` or
        /// `actor-issuer:<iss>`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub party: Option<String>,
        /// A key-set truststore's pasted keys, counted, 0 for one that is fetched;
        /// an SSH CA truststore's keys, counted; or a document truststore's
        /// documents (a setting's files), counted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub keys: Option<i64>,
        /// A key-set truststore's jwks_uri, where its keys are fetched rather than
        /// pasted.
        #[serde(rename = "jwksUri", default, skip_serializing_if = "Option::is_none")]
        pub jwks_uri: Option<String>,
        /// The use cases that trust it in this realm, assigned or by default.
        #[serde(rename = "usedBy")]
        pub used_by: Vec<String>,
        /// A named truststore's certificates, without PEM; absent for any other
        /// kind (`showTruststore` answers any truststore whole).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub certificates: Option<Vec<Answer200StoresItemCertificatesItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200UseCasesItem {
        pub id: String,
        pub title: String,
        /// `service` (decided with no realm in hand, so it names only the default
        /// realm's truststores) or `realm`.
        pub scope: String,
        /// `x509`, `spiffe` (names SPIFFE bundles only), `pins` (trusts what each
        /// entry registers), `fixed` (this service's own hierarchy) or `admission`.
        pub kind: String,
        /// `inbound` (a certificate presented to this service) or `outbound` (the
        /// server this service dials).
        pub direction: String,
        /// What it trusts now, in order: its assignment, or its default.
        pub names: Vec<String>,
        pub defaults: Vec<String>,
        /// What it falls back to when its default list yields no anchor; never used
        /// for an assignment.
        pub fallback: Vec<String>,
        /// Whether `names` is an assignment rather than the default.
        pub assigned: bool,
        /// Whether it may be assigned truststores at all.
        pub assignable: bool,
        /// Whether a realm other than the default may give it a list of its own,
        /// for that realm's own outbound connections (#2148).
        pub overridable: bool,
        /// Whether this realm has given it a list of its own; false in the default
        /// realm.
        #[serde(rename = "realmOverride")]
        pub realm_override: bool,
        /// Where it is decided, by source file.
        pub sites: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Limits {
        /// Named truststores per realm.
        #[serde(rename = "maxStores")]
        pub max_stores: i64,
        /// Anchors per named truststore.
        #[serde(rename = "maxAnchors")]
        pub max_anchors: i64,
        /// Intermediates per named truststore.
        #[serde(rename = "maxIntermediates")]
        pub max_intermediates: i64,
        /// Whether the directory that keeps named truststores is installed in this
        /// process.
        pub installed: bool,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SystemCertificatesItem {
        /// `anchor` or `intermediate`.
        pub kind: String,
        pub subject: String,
        pub issuer: String,
        /// Milliseconds since the epoch.
        #[serde(rename = "notBefore")]
        pub not_before: f64,
        /// Milliseconds since the epoch.
        #[serde(rename = "notAfter")]
        pub not_after: f64,
        /// SHA-256, upper-case hex without colons: what
        /// `removeTruststoreCertificate` names.
        pub fingerprint256: String,
        /// The certificate as PEM; left out where the caller asked for none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pem: Option<String>,
        /// Why a block is no certificate, in English.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unadmittable: Option<String>,
    }

    /// Node's default store, what the built-in `system` holds: the roots bundled
    /// with node plus NODE_EXTRA_CA_CERTS, sorted by subject, without PEM.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200System {
        pub count: i64,
        pub certificates: Vec<Answer200SystemCertificatesItem>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub realm: String,
        pub stores: Vec<Answer200StoresItem>,
        #[serde(rename = "useCases")]
        pub use_cases: Vec<Answer200UseCasesItem>,
        pub limits: Answer200Limits,
        /// Node's default store, what the built-in `system` holds: the roots
        /// bundled with node plus NODE_EXTRA_CA_CERTS, sorted by subject, without
        /// PEM.
        pub system: Answer200System,
        pub actions: Vec<String>,
    }
}

/// Add certificates to a named truststore (#2118)
pub mod add_truststore_certificates {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/truststores/add";
    pub const OPERATION_ID: &str = "addTruststoreCertificates";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyCertificates {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The truststore's name.
        pub name: String,
        /// One or more PEM blocks, as one string or a list.
        pub certificates: BodyCertificates,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AddedItem {
        /// `anchor` or `intermediate`.
        pub kind: String,
        pub subject: String,
        pub issuer: String,
        /// Milliseconds since the epoch.
        #[serde(rename = "notBefore")]
        pub not_before: f64,
        /// Milliseconds since the epoch.
        #[serde(rename = "notAfter")]
        pub not_after: f64,
        /// SHA-256, upper-case hex without colons: what
        /// `removeTruststoreCertificate` names.
        pub fingerprint256: String,
        /// The certificate as PEM; left out where the caller asked for none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pem: Option<String>,
        /// Why a block is no certificate, in English.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unadmittable: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RefusedItem {
        pub subject: String,
        pub why: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        pub name: String,
        pub added: Vec<Answer200AddedItem>,
        pub duplicates: i64,
        pub refused: Vec<Answer200RefusedItem>,
    }
}

/// Assign a use case its truststores (#2118)
pub mod assign_truststores {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/truststores/assign";
    pub const OPERATION_ID: &str = "assignTruststores";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyTruststores {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The use case, by id.
        #[serde(rename = "useCase")]
        pub use_case: String,
        /// The truststores, in order: a list, or one string separated by commas or
        /// spaces.
        pub truststores: BodyTruststores,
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
        pub message: String,
        #[serde(rename = "useCase")]
        pub use_case: String,
        pub names: Vec<String>,
    }
}

/// Create a named truststore (#2118)
pub mod create_truststore {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/truststores/create";
    pub const OPERATION_ID: &str = "createTruststore";

    /// `x509` (the default: certificates), `jwks`: a key set bound to one party
    /// (#2149), `ssh`: SSH certificate authority keys (#2151), or `cosign`,
    /// `sigstore-root` or `tuf-root`: a document of Sigstore trust material
    /// (#2152).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKind {
        #[serde(rename = "x509")]
        X509,
        #[serde(rename = "jwks")]
        Jwks,
        #[serde(rename = "ssh")]
        Ssh,
        #[serde(rename = "cosign")]
        Cosign,
        #[serde(rename = "sigstore-root")]
        SigstoreRoot,
        #[serde(rename = "tuf-root")]
        TufRoot,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The truststore's name: once trimmed, 1 to 63 lower-case letters, digits
        /// and hyphens, starting with a letter or digit, and not one of the
        /// built-in names. A name this realm already holds is refused.
        pub name: String,
        /// What it is for, for a reader.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
        /// `x509` (the default: certificates), `jwks`: a key set bound to one party
        /// (#2149), `ssh`: SSH certificate authority keys (#2151), or `cosign`,
        /// `sigstore-root` or `tuf-root`: a document of Sigstore trust material
        /// (#2152).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<BodyKind>,
        /// A key set's party: `client:<client_id>`, `federation:<relationship id>`,
        /// `claims-provider:<provider id>`, `oidfed-anchor:<entity id>` or
        /// `actor-issuer:<iss>`. Fixed once created.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub party: Option<String>,
        /// A key set's public keys, as a JSON Web Key Set (JSON text or the
        /// object); not with `jwksUri`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub jwks: Option<sts_model_base::unions::StringOrObject>,
        /// A key set's jwks_uri, fetched under the outbound policy; not with
        /// `jwks`.
        #[serde(rename = "jwksUri", default, skip_serializing_if = "Option::is_none")]
        pub jwks_uri: Option<String>,
        /// An `ssh` truststore's SSH CA public keys, in authorized_keys form, one
        /// per line (#2151).
        #[serde(rename = "sshKeys", default, skip_serializing_if = "Option::is_none")]
        pub ssh_keys: Option<String>,
        /// A document truststore's document: PEM public keys (`cosign`), a
        /// trusted_root.json (`sigstore-root`) or a TUF root.json (`tuf-root`), as
        /// text (#2152).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub document: Option<String>,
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
        pub message: String,
        pub name: String,
    }
}

/// Delete a named truststore (#2118)
pub mod delete_truststore {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/truststores/delete";
    pub const OPERATION_ID: &str = "deleteTruststore";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The truststore's name.
        pub name: String,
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
        pub message: String,
        pub name: String,
    }
}

/// Remove a certificate from a named truststore (#2118)
pub mod remove_truststore_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/truststores/remove";
    pub const OPERATION_ID: &str = "removeTruststoreCertificate";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The truststore's name.
        pub name: String,
        /// The SHA-256 fingerprint, with or without colons.
        pub fingerprint: String,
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
        pub message: String,
        pub name: String,
        pub fingerprint: String,
    }
}

/// Replace a key-set truststore's keys (#2149)
pub mod set_truststore_keys {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/truststores/set-keys";
    pub const OPERATION_ID: &str = "setTruststoreKeys";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The key-set truststore's name.
        pub name: String,
        /// The public keys, as a JSON Web Key Set (JSON text or the object); not
        /// with `jwksUri`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub jwks: Option<sts_model_base::unions::StringOrObject>,
        /// A jwks_uri, fetched under the outbound policy; not with `jwks`.
        #[serde(rename = "jwksUri", default, skip_serializing_if = "Option::is_none")]
        pub jwks_uri: Option<String>,
        /// For an `ssh` truststore: its SSH CA public keys, in authorized_keys
        /// form, one per line (#2151).
        #[serde(rename = "sshKeys", default, skip_serializing_if = "Option::is_none")]
        pub ssh_keys: Option<String>,
        /// For a document truststore: its new document, as text (#2152).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub document: Option<String>,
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
        pub message: String,
        pub name: String,
    }
}

/// One truststore, with what it holds (#2118)
pub mod show_truststore {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/truststores/show";
    pub const OPERATION_ID: &str = "showTruststore";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The truststore's name.
        pub name: String,
        /// False leaves each certificate's PEM out, for a large store such as
        /// `system`.
        #[serde(rename = "withPem", default, skip_serializing_if = "Option::is_none")]
        pub with_pem: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TruststoreCertificatesItem {
        /// `anchor` or `intermediate`.
        pub kind: String,
        pub subject: String,
        pub issuer: String,
        /// Milliseconds since the epoch.
        #[serde(rename = "notBefore")]
        pub not_before: f64,
        /// Milliseconds since the epoch.
        #[serde(rename = "notAfter")]
        pub not_after: f64,
        /// SHA-256, upper-case hex without colons: what
        /// `removeTruststoreCertificate` names.
        pub fingerprint256: String,
        /// The certificate as PEM; left out where the caller asked for none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pem: Option<String>,
        /// Why a block is no certificate, in English.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unadmittable: Option<String>,
    }

    /// One JWT-SVID key of a SPIFFE bundle, as a JWK (RFC 7517): its public members
    /// only.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TruststoreJwksItem {
        pub kty: String,
        #[serde(rename = "use", default, skip_serializing_if = "Option::is_none")]
        pub use_: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub alg: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub crv: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub x: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub y: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub n: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub e: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub x5c: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub x5t: Option<String>,
        #[serde(rename = "x5t#S256", default, skip_serializing_if = "Option::is_none")]
        pub x5t_s256: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Truststore {
        pub name: String,
        pub kind: String,
        pub scope: String,
        #[serde(rename = "readOnly")]
        pub read_only: bool,
        pub description: String,
        pub anchors: i64,
        pub intermediates: i64,
        pub problem: String,
        #[serde(rename = "addedBy", default, skip_serializing_if = "Option::is_none")]
        pub added_by: Option<String>,
        #[serde(rename = "trustDomain", default, skip_serializing_if = "Option::is_none")]
        pub trust_domain: Option<String>,
        #[serde(rename = "jwtKeys", default, skip_serializing_if = "Option::is_none")]
        pub jwt_keys: Option<i64>,
        #[serde(rename = "usedBy")]
        pub used_by: Vec<String>,
        pub certificates: Vec<Answer200TruststoreCertificatesItem>,
        /// A SPIFFE bundle truststore's JWT-SVID keys, as JWKs; empty for any
        /// other.
        pub jwks: Vec<Answer200TruststoreJwksItem>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
        pub truststore: Answer200Truststore,
    }
}

/// Return a use case to its default truststores (#2118)
pub mod unassign_truststores {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/truststores/unassign";
    pub const OPERATION_ID: &str = "unassignTruststores";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The use case, by id.
        #[serde(rename = "useCase")]
        pub use_case: String,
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
        pub message: String,
        #[serde(rename = "useCase")]
        pub use_case: String,
        pub names: Vec<String>,
    }
}

/// Reads `value` as the JSON body of `operation_id`; `None` when the
/// operation takes no JSON body.
pub fn read_body(operation_id: &str, value: &serde_json::Value)
    -> Option<Result<(), serde_json::Error>> {
    match operation_id {
        "addOidfedHeldMark" => Some(serde_json::from_value::<add_oidfed_held_mark::Body>(value.clone()).map(|_| ())),
        "addOidfedMarkType" => Some(serde_json::from_value::<add_oidfed_mark_type::Body>(value.clone()).map(|_| ())),
        "addOidfedSubordinate" => Some(serde_json::from_value::<add_oidfed_subordinate::Body>(value.clone()).map(|_| ())),
        "addOidfedTrustAnchor" => Some(serde_json::from_value::<add_oidfed_trust_anchor::Body>(value.clone()).map(|_| ())),
        "crawlOidfedCollection" => Some(serde_json::from_value::<crawl_oidfed_collection::Body>(value.clone()).map(|_| ())),
        "issueOidfedTrustMark" => Some(serde_json::from_value::<issue_oidfed_trust_mark::Body>(value.clone()).map(|_| ())),
        "reinstateOidfedSubordinate" => Some(serde_json::from_value::<reinstate_oidfed_subordinate::Body>(value.clone()).map(|_| ())),
        "removeOidfedHeldMark" => Some(serde_json::from_value::<remove_oidfed_held_mark::Body>(value.clone()).map(|_| ())),
        "removeOidfedMarkPolicy" => Some(serde_json::from_value::<remove_oidfed_mark_policy::Body>(value.clone()).map(|_| ())),
        "removeOidfedMarkType" => Some(serde_json::from_value::<remove_oidfed_mark_type::Body>(value.clone()).map(|_| ())),
        "removeOidfedSubordinate" => Some(serde_json::from_value::<remove_oidfed_subordinate::Body>(value.clone()).map(|_| ())),
        "removeOidfedTrustAnchor" => Some(serde_json::from_value::<remove_oidfed_trust_anchor::Body>(value.clone()).map(|_| ())),
        "resolveOidfedEntity" => Some(serde_json::from_value::<resolve_oidfed_entity::Body>(value.clone()).map(|_| ())),
        "revokeOidfedKey" => Some(serde_json::from_value::<revoke_oidfed_key::Body>(value.clone()).map(|_| ())),
        "revokeOidfedTrustMark" => Some(serde_json::from_value::<revoke_oidfed_trust_mark::Body>(value.clone()).map(|_| ())),
        "rotateOidfedKey" => Some(serde_json::from_value::<rotate_oidfed_key::Body>(value.clone()).map(|_| ())),
        "setOidfedMarkPolicy" => Some(serde_json::from_value::<set_oidfed_mark_policy::Body>(value.clone()).map(|_| ())),
        "suspendOidfedSubordinate" => Some(serde_json::from_value::<suspend_oidfed_subordinate::Body>(value.clone()).map(|_| ())),
        "setOwnerProtected" => Some(serde_json::from_value::<set_owner_protected::Body>(value.clone()).map(|_| ())),
        "buildPkiChain" => Some(serde_json::from_value::<build_pki_chain::Body>(value.clone()).map(|_| ())),
        "buildPkiRoot" => Some(serde_json::from_value::<build_pki_root::Body>(value.clone()).map(|_| ())),
        "buildPkiScope" => Some(serde_json::from_value::<build_pki_scope::Body>(value.clone()).map(|_| ())),
        "clearPkiChain" => Some(serde_json::from_value::<clear_pki_chain::Body>(value.clone()).map(|_| ())),
        "clearPkiObjects" => Some(serde_json::from_value::<clear_pki_objects::Body>(value.clone()).map(|_| ())),
        "exportPkiKeyPair" => Some(serde_json::from_value::<export_pki_key_pair::Body>(value.clone()).map(|_| ())),
        "importPkiCa" => Some(serde_json::from_value::<import_pki_ca::Body>(value.clone()).map(|_| ())),
        "issuePkiKeyPair" => Some(serde_json::from_value::<issue_pki_key_pair::Body>(value.clone()).map(|_| ())),
        "issuePkiCertificate" => Some(serde_json::from_value::<issue_pki_certificate::Body>(value.clone()).map(|_| ())),
        "pinPkiKeyPair" => Some(serde_json::from_value::<pin_pki_key_pair::Body>(value.clone()).map(|_| ())),
        "recertifyPkiUseCase" => Some(serde_json::from_value::<recertify_pki_use_case::Body>(value.clone()).map(|_| ())),
        "reissuePkiUseCase" => Some(serde_json::from_value::<reissue_pki_use_case::Body>(value.clone()).map(|_| ())),
        "rekeyPkiCaIntoHsm" => Some(serde_json::from_value::<rekey_pki_ca_into_hsm::Body>(value.clone()).map(|_| ())),
        "releasePkiCertificateHold" => Some(serde_json::from_value::<release_pki_certificate_hold::Body>(value.clone()).map(|_| ())),
        "removePkiObject" => Some(serde_json::from_value::<remove_pki_object::Body>(value.clone()).map(|_| ())),
        "revokePkiKeyPair" => Some(serde_json::from_value::<revoke_pki_key_pair::Body>(value.clone()).map(|_| ())),
        "revokePkiCertificate" => Some(serde_json::from_value::<revoke_pki_certificate::Body>(value.clone()).map(|_| ())),
        "addSignerTrustAnchors" => Some(serde_json::from_value::<add_signer_trust_anchors::Body>(value.clone()).map(|_| ())),
        "recheckPinnedCertificates" => Some(serde_json::from_value::<recheck_pinned_certificates::Body>(value.clone()).map(|_| ())),
        "removeSignerTrustAnchor" => Some(serde_json::from_value::<remove_signer_trust_anchor::Body>(value.clone()).map(|_| ())),
        "setParanoidPkiRow" => Some(serde_json::from_value::<set_paranoid_pki_row::Body>(value.clone()).map(|_| ())),
        "unpinPkiKeyPair" => Some(serde_json::from_value::<unpin_pki_key_pair::Body>(value.clone()).map(|_| ())),
        "uploadPkiCertificate" => Some(serde_json::from_value::<upload_pki_certificate::Body>(value.clone()).map(|_| ())),
        "clearPasskeyClient" => Some(serde_json::from_value::<clear_passkey_client::Body>(value.clone()).map(|_| ())),
        "clearPasskeyClients" => Some(serde_json::from_value::<clear_passkey_clients::Body>(value.clone()).map(|_| ())),
        "definePersonAttribute" => Some(serde_json::from_value::<define_person_attribute::Body>(value.clone()).map(|_| ())),
        "deleteNamedAuthnPolicy" => Some(serde_json::from_value::<delete_named_authn_policy::Body>(value.clone()).map(|_| ())),
        "removePersonAttribute" => Some(serde_json::from_value::<remove_person_attribute::Body>(value.clone()).map(|_| ())),
        "resetAttributesPolicy" => Some(serde_json::from_value::<reset_attributes_policy::Body>(value.clone()).map(|_| ())),
        "resetAuthnPolicy" => Some(serde_json::from_value::<reset_authn_policy::Body>(value.clone()).map(|_| ())),
        "resetLocalePolicy" => Some(serde_json::from_value::<reset_locale_policy::Body>(value.clone()).map(|_| ())),
        "resetPasskeyPolicy" => Some(serde_json::from_value::<reset_passkey_policy::Body>(value.clone()).map(|_| ())),
        "resetPasswordPolicy" => Some(serde_json::from_value::<reset_password_policy::Body>(value.clone()).map(|_| ())),
        "resetPostLoginPolicy" => Some(serde_json::from_value::<reset_post_login_policy::Body>(value.clone()).map(|_| ())),
        "resetServiceAccountPolicy" => Some(serde_json::from_value::<reset_service_account_policy::Body>(value.clone()).map(|_| ())),
        "saveAttributesPolicy" => Some(serde_json::from_value::<save_attributes_policy::Body>(value.clone()).map(|_| ())),
        "saveAuthnPolicy" => Some(serde_json::from_value::<save_authn_policy::Body>(value.clone()).map(|_| ())),
        "saveLocalePolicy" => Some(serde_json::from_value::<save_locale_policy::Body>(value.clone()).map(|_| ())),
        "saveNamedAuthnPolicy" => Some(serde_json::from_value::<save_named_authn_policy::Body>(value.clone()).map(|_| ())),
        "savePasskeyPolicy" => Some(serde_json::from_value::<save_passkey_policy::Body>(value.clone()).map(|_| ())),
        "savePasswordPolicy" => Some(serde_json::from_value::<save_password_policy::Body>(value.clone()).map(|_| ())),
        "savePostLoginPolicy" => Some(serde_json::from_value::<save_post_login_policy::Body>(value.clone()).map(|_| ())),
        "saveServiceAccountPolicy" => Some(serde_json::from_value::<save_service_account_policy::Body>(value.clone()).map(|_| ())),
        "exportPolicies" => Some(serde_json::from_value::<export_policies::Body>(value.clone()).map(|_| ())),
        "importPolicies" => Some(serde_json::from_value::<import_policies::Body>(value.clone()).map(|_| ())),
        "inspectPolicyExport" => Some(serde_json::from_value::<inspect_policy_export::Body>(value.clone()).map(|_| ())),
        "updatePersonAttribute" => Some(serde_json::from_value::<update_person_attribute::Body>(value.clone()).map(|_| ())),
        "addTruststoreCertificates" => Some(serde_json::from_value::<add_truststore_certificates::Body>(value.clone()).map(|_| ())),
        "assignTruststores" => Some(serde_json::from_value::<assign_truststores::Body>(value.clone()).map(|_| ())),
        "createTruststore" => Some(serde_json::from_value::<create_truststore::Body>(value.clone()).map(|_| ())),
        "deleteTruststore" => Some(serde_json::from_value::<delete_truststore::Body>(value.clone()).map(|_| ())),
        "removeTruststoreCertificate" => Some(serde_json::from_value::<remove_truststore_certificate::Body>(value.clone()).map(|_| ())),
        "setTruststoreKeys" => Some(serde_json::from_value::<set_truststore_keys::Body>(value.clone()).map(|_| ())),
        "showTruststore" => Some(serde_json::from_value::<show_truststore::Body>(value.clone()).map(|_| ())),
        "unassignTruststores" => Some(serde_json::from_value::<unassign_truststores::Body>(value.clone()).map(|_| ())),
        _ => None,
    }
}

/// Reads `value` as the JSON answer of `operation_id` for `status`;
/// `None` when the model gives that status no JSON answer.
pub fn read_answer(operation_id: &str, status: u16, value: &serde_json::Value)
    -> Option<Result<(), serde_json::Error>> {
    match (operation_id, status) {
        ("getCertificates", 200) => Some(serde_json::from_value::<get_certificates::Answer200>(value.clone()).map(|_| ())),
        ("getMdocIaca", 200) => Some(serde_json::from_value::<get_mdoc_iaca::Answer200>(value.clone()).map(|_| ())),
        ("getOid4vciSettings", 200) => Some(serde_json::from_value::<get_oid4vci_settings::Answer200>(value.clone()).map(|_| ())),
        ("getLastCredentialRequest", 200) => Some(serde_json::from_value::<get_last_credential_request::Answer200>(value.clone()).map(|_| ())),
        ("getCredentialNotification", 200) => Some(serde_json::from_value::<get_credential_notification::Answer200>(value.clone()).map(|_| ())),
        ("getOid4vpSettings", 200) => Some(serde_json::from_value::<get_oid4vp_settings::Answer200>(value.clone()).map(|_| ())),
        ("getOidfed", 200) => Some(serde_json::from_value::<get_oidfed::Answer200>(value.clone()).map(|_| ())),
        ("addOidfedHeldMark", 200) => Some(serde_json::from_value::<add_oidfed_held_mark::Answer200>(value.clone()).map(|_| ())),
        ("addOidfedMarkType", 200) => Some(serde_json::from_value::<add_oidfed_mark_type::Answer200>(value.clone()).map(|_| ())),
        ("addOidfedSubordinate", 200) => Some(serde_json::from_value::<add_oidfed_subordinate::Answer200>(value.clone()).map(|_| ())),
        ("addOidfedTrustAnchor", 200) => Some(serde_json::from_value::<add_oidfed_trust_anchor::Answer200>(value.clone()).map(|_| ())),
        ("crawlOidfedCollection", 200) => Some(serde_json::from_value::<crawl_oidfed_collection::Answer200>(value.clone()).map(|_| ())),
        ("issueOidfedTrustMark", 200) => Some(serde_json::from_value::<issue_oidfed_trust_mark::Answer200>(value.clone()).map(|_| ())),
        ("reinstateOidfedSubordinate", 200) => Some(serde_json::from_value::<reinstate_oidfed_subordinate::Answer200>(value.clone()).map(|_| ())),
        ("removeOidfedHeldMark", 200) => Some(serde_json::from_value::<remove_oidfed_held_mark::Answer200>(value.clone()).map(|_| ())),
        ("removeOidfedMarkPolicy", 200) => Some(serde_json::from_value::<remove_oidfed_mark_policy::Answer200>(value.clone()).map(|_| ())),
        ("removeOidfedMarkType", 200) => Some(serde_json::from_value::<remove_oidfed_mark_type::Answer200>(value.clone()).map(|_| ())),
        ("removeOidfedSubordinate", 200) => Some(serde_json::from_value::<remove_oidfed_subordinate::Answer200>(value.clone()).map(|_| ())),
        ("removeOidfedTrustAnchor", 200) => Some(serde_json::from_value::<remove_oidfed_trust_anchor::Answer200>(value.clone()).map(|_| ())),
        ("resolveOidfedEntity", 200) => Some(serde_json::from_value::<resolve_oidfed_entity::Answer200>(value.clone()).map(|_| ())),
        ("revokeOidfedKey", 200) => Some(serde_json::from_value::<revoke_oidfed_key::Answer200>(value.clone()).map(|_| ())),
        ("revokeOidfedTrustMark", 200) => Some(serde_json::from_value::<revoke_oidfed_trust_mark::Answer200>(value.clone()).map(|_| ())),
        ("rotateOidfedKey", 200) => Some(serde_json::from_value::<rotate_oidfed_key::Answer200>(value.clone()).map(|_| ())),
        ("setOidfedMarkPolicy", 200) => Some(serde_json::from_value::<set_oidfed_mark_policy::Answer200>(value.clone()).map(|_| ())),
        ("suspendOidfedSubordinate", 200) => Some(serde_json::from_value::<suspend_oidfed_subordinate::Answer200>(value.clone()).map(|_| ())),
        ("getOpenPgpSettings", 200) => Some(serde_json::from_value::<get_open_pgp_settings::Answer200>(value.clone()).map(|_| ())),
        ("getOwnership", 200) => Some(serde_json::from_value::<get_ownership::Answer200>(value.clone()).map(|_| ())),
        ("setOwnerProtected", 200) => Some(serde_json::from_value::<set_owner_protected::Answer200>(value.clone()).map(|_| ())),
        ("getPersistenceSettings", 200) => Some(serde_json::from_value::<get_persistence_settings::Answer200>(value.clone()).map(|_| ())),
        ("getPki", 200) => Some(serde_json::from_value::<get_pki::Answer200>(value.clone()).map(|_| ())),
        ("buildPkiChain", 200) => Some(serde_json::from_value::<build_pki_chain::Answer200>(value.clone()).map(|_| ())),
        ("buildPkiRoot", 200) => Some(serde_json::from_value::<build_pki_root::Answer200>(value.clone()).map(|_| ())),
        ("buildPkiRoot", 202) => Some(serde_json::from_value::<build_pki_root::Answer202>(value.clone()).map(|_| ())),
        ("buildPkiScope", 200) => Some(serde_json::from_value::<build_pki_scope::Answer200>(value.clone()).map(|_| ())),
        ("buildPkiScope", 202) => Some(serde_json::from_value::<build_pki_scope::Answer202>(value.clone()).map(|_| ())),
        ("clearPkiChain", 200) => Some(serde_json::from_value::<clear_pki_chain::Answer200>(value.clone()).map(|_| ())),
        ("clearPkiObjects", 200) => Some(serde_json::from_value::<clear_pki_objects::Answer200>(value.clone()).map(|_| ())),
        ("exportPkiKeyPair", 200) => Some(serde_json::from_value::<export_pki_key_pair::Answer200>(value.clone()).map(|_| ())),
        ("importPkiCa", 200) => Some(serde_json::from_value::<import_pki_ca::Answer200>(value.clone()).map(|_| ())),
        ("importPkiCa", 202) => Some(serde_json::from_value::<import_pki_ca::Answer202>(value.clone()).map(|_| ())),
        ("issuePkiKeyPair", 200) => Some(serde_json::from_value::<issue_pki_key_pair::Answer200>(value.clone()).map(|_| ())),
        ("issuePkiCertificate", 200) => Some(serde_json::from_value::<issue_pki_certificate::Answer200>(value.clone()).map(|_| ())),
        ("pinPkiKeyPair", 200) => Some(serde_json::from_value::<pin_pki_key_pair::Answer200>(value.clone()).map(|_| ())),
        ("pinPkiKeyPair", 202) => Some(serde_json::from_value::<pin_pki_key_pair::Answer202>(value.clone()).map(|_| ())),
        ("recertifyPkiUseCase", 200) => Some(serde_json::from_value::<recertify_pki_use_case::Answer200>(value.clone()).map(|_| ())),
        ("reissuePkiUseCase", 200) => Some(serde_json::from_value::<reissue_pki_use_case::Answer200>(value.clone()).map(|_| ())),
        ("reissuePkiUseCase", 202) => Some(serde_json::from_value::<reissue_pki_use_case::Answer202>(value.clone()).map(|_| ())),
        ("rekeyPkiCaIntoHsm", 200) => Some(serde_json::from_value::<rekey_pki_ca_into_hsm::Answer200>(value.clone()).map(|_| ())),
        ("rekeyPkiCaIntoHsm", 202) => Some(serde_json::from_value::<rekey_pki_ca_into_hsm::Answer202>(value.clone()).map(|_| ())),
        ("releasePkiCertificateHold", 200) => Some(serde_json::from_value::<release_pki_certificate_hold::Answer200>(value.clone()).map(|_| ())),
        ("removePkiObject", 200) => Some(serde_json::from_value::<remove_pki_object::Answer200>(value.clone()).map(|_| ())),
        ("revokePkiKeyPair", 200) => Some(serde_json::from_value::<revoke_pki_key_pair::Answer200>(value.clone()).map(|_| ())),
        ("revokePkiCertificate", 200) => Some(serde_json::from_value::<revoke_pki_certificate::Answer200>(value.clone()).map(|_| ())),
        ("revokePkiCertificate", 202) => Some(serde_json::from_value::<revoke_pki_certificate::Answer202>(value.clone()).map(|_| ())),
        ("getPkiTrust", 200) => Some(serde_json::from_value::<get_pki_trust::Answer200>(value.clone()).map(|_| ())),
        ("addSignerTrustAnchors", 200) => Some(serde_json::from_value::<add_signer_trust_anchors::Answer200>(value.clone()).map(|_| ())),
        ("addSignerTrustAnchors", 202) => Some(serde_json::from_value::<add_signer_trust_anchors::Answer202>(value.clone()).map(|_| ())),
        ("recheckPinnedCertificates", 200) => Some(serde_json::from_value::<recheck_pinned_certificates::Answer200>(value.clone()).map(|_| ())),
        ("removeSignerTrustAnchor", 200) => Some(serde_json::from_value::<remove_signer_trust_anchor::Answer200>(value.clone()).map(|_| ())),
        ("removeSignerTrustAnchor", 202) => Some(serde_json::from_value::<remove_signer_trust_anchor::Answer202>(value.clone()).map(|_| ())),
        ("setParanoidPkiRow", 200) => Some(serde_json::from_value::<set_paranoid_pki_row::Answer200>(value.clone()).map(|_| ())),
        ("unpinPkiKeyPair", 200) => Some(serde_json::from_value::<unpin_pki_key_pair::Answer200>(value.clone()).map(|_| ())),
        ("unpinPkiKeyPair", 202) => Some(serde_json::from_value::<unpin_pki_key_pair::Answer202>(value.clone()).map(|_| ())),
        ("uploadPkiCertificate", 200) => Some(serde_json::from_value::<upload_pki_certificate::Answer200>(value.clone()).map(|_| ())),
        ("getPolicies", 200) => Some(serde_json::from_value::<get_policies::Answer200>(value.clone()).map(|_| ())),
        ("clearPasskeyClient", 200) => Some(serde_json::from_value::<clear_passkey_client::Answer200>(value.clone()).map(|_| ())),
        ("clearPasskeyClients", 200) => Some(serde_json::from_value::<clear_passkey_clients::Answer200>(value.clone()).map(|_| ())),
        ("definePersonAttribute", 200) => Some(serde_json::from_value::<define_person_attribute::Answer200>(value.clone()).map(|_| ())),
        ("deleteNamedAuthnPolicy", 200) => Some(serde_json::from_value::<delete_named_authn_policy::Answer200>(value.clone()).map(|_| ())),
        ("getNewPolicyForm", 200) => Some(serde_json::from_value::<get_new_policy_form::Answer200>(value.clone()).map(|_| ())),
        ("removePersonAttribute", 200) => Some(serde_json::from_value::<remove_person_attribute::Answer200>(value.clone()).map(|_| ())),
        ("resetAttributesPolicy", 200) => Some(serde_json::from_value::<reset_attributes_policy::Answer200>(value.clone()).map(|_| ())),
        ("resetAuthnPolicy", 200) => Some(serde_json::from_value::<reset_authn_policy::Answer200>(value.clone()).map(|_| ())),
        ("resetLocalePolicy", 200) => Some(serde_json::from_value::<reset_locale_policy::Answer200>(value.clone()).map(|_| ())),
        ("resetPasskeyPolicy", 200) => Some(serde_json::from_value::<reset_passkey_policy::Answer200>(value.clone()).map(|_| ())),
        ("resetPasswordPolicy", 200) => Some(serde_json::from_value::<reset_password_policy::Answer200>(value.clone()).map(|_| ())),
        ("resetPostLoginPolicy", 200) => Some(serde_json::from_value::<reset_post_login_policy::Answer200>(value.clone()).map(|_| ())),
        ("resetServiceAccountPolicy", 200) => Some(serde_json::from_value::<reset_service_account_policy::Answer200>(value.clone()).map(|_| ())),
        ("saveAttributesPolicy", 200) => Some(serde_json::from_value::<save_attributes_policy::Answer200>(value.clone()).map(|_| ())),
        ("saveAuthnPolicy", 200) => Some(serde_json::from_value::<save_authn_policy::Answer200>(value.clone()).map(|_| ())),
        ("saveLocalePolicy", 200) => Some(serde_json::from_value::<save_locale_policy::Answer200>(value.clone()).map(|_| ())),
        ("saveNamedAuthnPolicy", 200) => Some(serde_json::from_value::<save_named_authn_policy::Answer200>(value.clone()).map(|_| ())),
        ("savePasskeyPolicy", 200) => Some(serde_json::from_value::<save_passkey_policy::Answer200>(value.clone()).map(|_| ())),
        ("savePasswordPolicy", 200) => Some(serde_json::from_value::<save_password_policy::Answer200>(value.clone()).map(|_| ())),
        ("savePostLoginPolicy", 200) => Some(serde_json::from_value::<save_post_login_policy::Answer200>(value.clone()).map(|_| ())),
        ("saveServiceAccountPolicy", 200) => Some(serde_json::from_value::<save_service_account_policy::Answer200>(value.clone()).map(|_| ())),
        ("getPolicyTransfer", 200) => Some(serde_json::from_value::<get_policy_transfer::Answer200>(value.clone()).map(|_| ())),
        ("exportPolicies", 200) => Some(serde_json::from_value::<export_policies::Answer200>(value.clone()).map(|_| ())),
        ("importPolicies", 200) => Some(serde_json::from_value::<import_policies::Answer200>(value.clone()).map(|_| ())),
        ("inspectPolicyExport", 200) => Some(serde_json::from_value::<inspect_policy_export::Answer200>(value.clone()).map(|_| ())),
        ("updatePersonAttribute", 200) => Some(serde_json::from_value::<update_person_attribute::Answer200>(value.clone()).map(|_| ())),
        ("getTruststores", 200) => Some(serde_json::from_value::<get_truststores::Answer200>(value.clone()).map(|_| ())),
        ("addTruststoreCertificates", 200) => Some(serde_json::from_value::<add_truststore_certificates::Answer200>(value.clone()).map(|_| ())),
        ("assignTruststores", 200) => Some(serde_json::from_value::<assign_truststores::Answer200>(value.clone()).map(|_| ())),
        ("createTruststore", 200) => Some(serde_json::from_value::<create_truststore::Answer200>(value.clone()).map(|_| ())),
        ("deleteTruststore", 200) => Some(serde_json::from_value::<delete_truststore::Answer200>(value.clone()).map(|_| ())),
        ("removeTruststoreCertificate", 200) => Some(serde_json::from_value::<remove_truststore_certificate::Answer200>(value.clone()).map(|_| ())),
        ("setTruststoreKeys", 200) => Some(serde_json::from_value::<set_truststore_keys::Answer200>(value.clone()).map(|_| ())),
        ("showTruststore", 200) => Some(serde_json::from_value::<show_truststore::Answer200>(value.clone()).map(|_| ())),
        ("unassignTruststores", 200) => Some(serde_json::from_value::<unassign_truststores::Answer200>(value.clone()).map(|_| ())),
        _ => None,
    }
}
