// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// GENERATED from models/api/ (#1390, #444) by models/lib/rust_lib.mjs.
// Do not edit: change the model and run
// tests/tools/regenerate-model-docs.sh. tests/model_domain.js fails when
// this differs.

/// The realm's dormant or disabled accounts, a page at a time
pub mod get_account_review {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/account-review";
    pub const OPERATION_ID: &str = "getAccountReview";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryList {
        #[serde(rename = "dormant")]
        Dormant,
        #[serde(rename = "disabled")]
        Disabled,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub list: Option<QueryList>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub after: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200List {
        #[serde(rename = "dormant")]
        Dormant,
        #[serde(rename = "disabled")]
        Disabled,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200RowsItemBasis {
        #[serde(rename = "sign-in")]
        SignIn,
        #[serde(rename = "mfa")]
        Mfa,
        #[serde(rename = "created")]
        Created,
        #[serde(rename = "backfill")]
        Backfill,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RowsItem {
        pub username: String,
        pub subject: String,
        pub day: String,
        #[serde(rename = "lastSignIn")]
        pub last_sign_in: Option<String>,
        pub basis: Answer200RowsItemBasis,
        pub tracked: Option<String>,
        #[serde(rename = "disabledAt")]
        pub disabled_at: Option<String>,
        #[serde(rename = "idleDays")]
        pub idle_days: i64,
        pub service: bool,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200DeleteIncludesItem {
        #[serde(rename = "administrators")]
        Administrators,
        #[serde(rename = "scim")]
        Scim,
        #[serde(rename = "federated")]
        Federated,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub list: Answer200List,
        pub days: i64,
        pub cutoff: String,
        pub per: i64,
        pub rows: Vec<Answer200RowsItem>,
        pub next: String,
        pub complete: bool,
        pub lookups: i64,
        #[serde(rename = "dormantAfterDays")]
        pub dormant_after_days: i64,
        #[serde(rename = "disabledReviewAfterDays")]
        pub disabled_review_after_days: i64,
        #[serde(rename = "deleteDormantAfterDays")]
        pub delete_dormant_after_days: i64,
        #[serde(rename = "deleteIncludes")]
        pub delete_includes: Vec<Answer200DeleteIncludesItem>,
        pub deleting: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsPageDrawsDescribedSame>,
    }
}

/// The SQL databases this realm reads people's attributes from (#94)
pub mod get_attribute_sources {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/attribute-sources";
    pub const OPERATION_ID: &str = "getAttributeSources";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(rename = "sourcesPage", default, skip_serializing_if = "Option::is_none")]
        pub sources_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SourcesItemStatus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cursor: Option<String>,
        #[serde(rename = "cursorKind", default, skip_serializing_if = "Option::is_none")]
        pub cursor_kind: Option<String>,
        #[serde(rename = "cursorOpen", default, skip_serializing_if = "Option::is_none")]
        pub cursor_open: Option<bool>,
        #[serde(rename = "cycleEndedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub cycle_ended_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(rename = "lastRunAt", default, skip_serializing_if = "Option::is_none")]
        pub last_run_at: Option<String>,
        #[serde(rename = "lastRunPeople", default, skip_serializing_if = "Option::is_none")]
        pub last_run_people: Option<f64>,
        #[serde(rename = "lastError", default, skip_serializing_if = "Option::is_none")]
        pub last_error: Option<String>,
        #[serde(rename = "lastCode", default, skip_serializing_if = "Option::is_none")]
        pub last_code: Option<String>,
        #[serde(rename = "lastErrorAt", default, skip_serializing_if = "Option::is_none")]
        pub last_error_at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub failures: Option<f64>,
        #[serde(rename = "lastOkAt", default, skip_serializing_if = "Option::is_none")]
        pub last_ok_at: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SourcesItemTrustCertificatesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
        #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
        pub not_before: Option<String>,
        #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
        pub not_after: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expired: Option<bool>,
        #[serde(rename = "notYetValid", default, skip_serializing_if = "Option::is_none")]
        pub not_yet_valid: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ca: Option<bool>,
        #[serde(rename = "selfSigned", default, skip_serializing_if = "Option::is_none")]
        pub self_signed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sha256: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SourcesItemTrust {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub certificates: Option<Vec<Answer200SourcesItemTrustCertificatesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unreadable: Option<f64>,
        #[serde(rename = "caFile", default, skip_serializing_if = "Option::is_none")]
        pub ca_file: Option<String>,
        #[serde(rename = "publicRoots", default, skip_serializing_if = "Option::is_none")]
        pub public_roots: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SourcesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<Answer200SourcesItemStatus>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub trust: Option<Answer200SourcesItemTrust>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dialect: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub database: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        #[serde(rename = "passwordProvider", default, skip_serializing_if = "Option::is_none")]
        pub password_provider: Option<String>,
        #[serde(rename = "passwordRef", default, skip_serializing_if = "Option::is_none")]
        pub password_ref: Option<String>,
        #[serde(rename = "passwordField", default, skip_serializing_if = "Option::is_none")]
        pub password_field: Option<String>,
        #[serde(rename = "caFile", default, skip_serializing_if = "Option::is_none")]
        pub ca_file: Option<String>,
        #[serde(rename = "caCertificates", default, skip_serializing_if = "Option::is_none")]
        pub ca_certificates: Option<String>,
        #[serde(rename = "trustPublicRoots", default, skip_serializing_if = "Option::is_none")]
        pub trust_public_roots: Option<bool>,
        #[serde(rename = "serverName", default, skip_serializing_if = "Option::is_none")]
        pub server_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub table: Option<String>,
        #[serde(rename = "keyColumn", default, skip_serializing_if = "Option::is_none")]
        pub key_column: Option<String>,
        #[serde(rename = "keyAttribute", default, skip_serializing_if = "Option::is_none")]
        pub key_attribute: Option<String>,
        /// The attribute each column of the operator's table is written onto.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub columns: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refresh: Option<Vec<String>>,
        #[serde(rename = "scheduleS", default, skip_serializing_if = "Option::is_none")]
        pub schedule_s: Option<f64>,
        #[serde(rename = "timeoutMs", default, skip_serializing_if = "Option::is_none")]
        pub timeout_ms: Option<f64>,
        #[serde(rename = "onFailure", default, skip_serializing_if = "Option::is_none")]
        pub on_failure: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Refused {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub names: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub prefixes: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sources: Option<Vec<Answer200SourcesItem>>,
        #[serde(rename = "sourcesPaging", default, skip_serializing_if = "Option::is_none")]
        pub sources_paging: Option<sts_model_management_components_4::WithPagePagesPerPage2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dialects: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub modes: Option<Vec<String>>,
        #[serde(rename = "onFailure", default, skip_serializing_if = "Option::is_none")]
        pub on_failure: Option<Vec<String>>,
        #[serde(rename = "passwordProviders", default, skip_serializing_if = "Option::is_none")]
        pub password_providers: Option<Vec<String>>,
        #[serde(rename = "hostPatterns", default, skip_serializing_if = "Option::is_none")]
        pub host_patterns: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refused: Option<Answer200Refused>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub job: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsValue4>,
    }
}

/// Add an attribute source
pub mod add_attribute_source {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/attribute-sources/add-source";
    pub const OPERATION_ID: &str = "addAttributeSource";

    /// PostgreSQL, or MySQL / MariaDB: `postgres` when absent. Sent empty, it is
    /// refused.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyDialect {
        #[serde(rename = "postgres")]
        Postgres,
        #[serde(rename = "mysql")]
        Mysql,
    }

    /// Where the password is read from, through common/secrets.js; never stored
    /// here.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyPasswordProvider {
        #[serde(rename = "none")]
        None,
        #[serde(rename = "file")]
        File,
        #[serde(rename = "aws")]
        Aws,
        #[serde(rename = "gcp")]
        Gcp,
        #[serde(rename = "azure")]
        Azure,
        #[serde(rename = "vault")]
        Vault,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyRefreshItem {
        #[serde(rename = "once")]
        Once,
        #[serde(rename = "sign-in")]
        SignIn,
        #[serde(rename = "schedule")]
        Schedule,
        #[serde(rename = "on-demand")]
        OnDemand,
    }

    /// keep: the stored values stand and the sign-in proceeds; refuse: the sign-in
    /// is refused.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyOnFailure {
        #[serde(rename = "keep")]
        Keep,
        #[serde(rename = "refuse")]
        Refuse,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The source's id in this realm.
        pub id: String,
        /// PostgreSQL, or MySQL / MariaDB: `postgres` when absent. Sent empty, it
        /// is refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dialect: Option<BodyDialect>,
        /// The database host; attributeSources.hostPatterns may narrow it.
        pub host: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<i64>,
        pub database: String,
        pub user: String,
        /// Where the password is read from, through common/secrets.js; never stored
        /// here.
        #[serde(rename = "passwordProvider", default, skip_serializing_if = "Option::is_none")]
        pub password_provider: Option<BodyPasswordProvider>,
        /// A path (file) or a secret's name; empty is the key-encryption key's
        /// location.
        #[serde(rename = "passwordRef", default, skip_serializing_if = "Option::is_none")]
        pub password_ref: Option<String>,
        /// The field, where the secret is a JSON object.
        #[serde(rename = "passwordField", default, skip_serializing_if = "Option::is_none")]
        pub password_field: Option<String>,
        /// A PEM file of CA certificates on this service's disk, added to
        /// caCertificates. TLS is always verified.
        #[serde(rename = "caFile", default, skip_serializing_if = "Option::is_none")]
        pub ca_file: Option<String>,
        /// The database's trust chain as PEM certificates, stored with the source.
        /// Trusted ALONE unless trustPublicRoots; with no chain and no caFile, the
        /// public roots are used. An empty string clears it. A block that does not
        /// parse, or an expired certificate, is refused.
        #[serde(rename = "caCertificates", default, skip_serializing_if = "Option::is_none")]
        pub ca_certificates: Option<String>,
        /// Trust node's public roots beside caCertificates. Off by default.
        #[serde(rename = "trustPublicRoots", default, skip_serializing_if = "Option::is_none")]
        pub trust_public_roots: Option<bool>,
        /// The name the certificate is checked against; the host when empty.
        #[serde(rename = "serverName", default, skip_serializing_if = "Option::is_none")]
        pub server_name: Option<String>,
        /// A table or view, optionally schema.table.
        pub table: String,
        #[serde(rename = "keyColumn")]
        pub key_column: String,
        /// The person's attribute the key column holds (uid, employeeNumber,
        /// entryUUID…).
        #[serde(rename = "keyAttribute", default, skip_serializing_if = "Option::is_none")]
        pub key_attribute: Option<String>,
        /// { "<column>": "<directory attribute>" }. No attribute this service
        /// keeps, no identity or group membership, no mail; an attribute has one
        /// source.
        pub columns: serde_json::Map<String, serde_json::Value>,
        /// When a person is read.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refresh: Option<Vec<BodyRefreshItem>>,
        /// The scheduled refresh's interval.
        #[serde(rename = "scheduleS", default, skip_serializing_if = "Option::is_none")]
        pub schedule_s: Option<i64>,
        #[serde(rename = "timeoutMs", default, skip_serializing_if = "Option::is_none")]
        pub timeout_ms: Option<i64>,
        /// keep: the stored values stand and the sign-in proceeds; refuse: the
        /// sign-in is refused.
        #[serde(rename = "onFailure", default, skip_serializing_if = "Option::is_none")]
        pub on_failure: Option<BodyOnFailure>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors176;
}

/// What an attribute source may be added with, and which of it is required
pub mod get_new_attribute_source_form {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/attribute-sources/new";
    pub const OPERATION_ID: &str = "getNewAttributeSourceForm";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_2::NewAttributeSourceForm;
}

/// Read one person from the sources now
pub mod refresh_attribute_source_person {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/attribute-sources/refresh-person";
    pub const OPERATION_ID: &str = "refreshAttributeSourcePerson";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub username: String,
        /// The source's id in this realm.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors176;
}

/// Read every person from a source now
pub mod refresh_attribute_source {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/attribute-sources/refresh-source";
    pub const OPERATION_ID: &str = "refreshAttributeSource";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The source's id in this realm.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors176;
}

/// Remove an attribute source
pub mod remove_attribute_source {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/attribute-sources/remove-source";
    pub const OPERATION_ID: &str = "removeAttributeSource";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The source's id in this realm.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors176;
}

/// Connect to a source and read one row, writing nothing
pub mod test_attribute_source {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/attribute-sources/test-source";
    pub const OPERATION_ID: &str = "testAttributeSource";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The source's id in this realm.
        pub id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors176;
}

/// Change an attribute source
pub mod update_attribute_source {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/attribute-sources/update-source";
    pub const OPERATION_ID: &str = "updateAttributeSource";

    /// PostgreSQL, or MySQL / MariaDB.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyDialect {
        #[serde(rename = "postgres")]
        Postgres,
        #[serde(rename = "mysql")]
        Mysql,
    }

    /// Where the password is read from, through common/secrets.js; never stored
    /// here.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyPasswordProvider {
        #[serde(rename = "none")]
        None,
        #[serde(rename = "file")]
        File,
        #[serde(rename = "aws")]
        Aws,
        #[serde(rename = "gcp")]
        Gcp,
        #[serde(rename = "azure")]
        Azure,
        #[serde(rename = "vault")]
        Vault,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyRefreshItem {
        #[serde(rename = "once")]
        Once,
        #[serde(rename = "sign-in")]
        SignIn,
        #[serde(rename = "schedule")]
        Schedule,
        #[serde(rename = "on-demand")]
        OnDemand,
    }

    /// keep: the stored values stand and the sign-in proceeds; refuse: the sign-in
    /// is refused.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyOnFailure {
        #[serde(rename = "keep")]
        Keep,
        #[serde(rename = "refuse")]
        Refuse,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The source's id in this realm.
        pub id: String,
        /// PostgreSQL, or MySQL / MariaDB.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dialect: Option<BodyDialect>,
        /// The database host; attributeSources.hostPatterns may narrow it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub database: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        /// Where the password is read from, through common/secrets.js; never stored
        /// here.
        #[serde(rename = "passwordProvider", default, skip_serializing_if = "Option::is_none")]
        pub password_provider: Option<BodyPasswordProvider>,
        /// A path (file) or a secret's name; empty is the key-encryption key's
        /// location.
        #[serde(rename = "passwordRef", default, skip_serializing_if = "Option::is_none")]
        pub password_ref: Option<String>,
        /// The field, where the secret is a JSON object.
        #[serde(rename = "passwordField", default, skip_serializing_if = "Option::is_none")]
        pub password_field: Option<String>,
        /// A PEM file of CA certificates on this service's disk, added to
        /// caCertificates. TLS is always verified.
        #[serde(rename = "caFile", default, skip_serializing_if = "Option::is_none")]
        pub ca_file: Option<String>,
        /// The database's trust chain as PEM certificates, stored with the source.
        /// Trusted ALONE unless trustPublicRoots; with no chain and no caFile, the
        /// public roots are used. An empty string clears it. A block that does not
        /// parse, or an expired certificate, is refused.
        #[serde(rename = "caCertificates", default, skip_serializing_if = "Option::is_none")]
        pub ca_certificates: Option<String>,
        /// Trust node's public roots beside caCertificates. Off by default.
        #[serde(rename = "trustPublicRoots", default, skip_serializing_if = "Option::is_none")]
        pub trust_public_roots: Option<bool>,
        /// The name the certificate is checked against; the host when empty.
        #[serde(rename = "serverName", default, skip_serializing_if = "Option::is_none")]
        pub server_name: Option<String>,
        /// A table or view, optionally schema.table.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub table: Option<String>,
        #[serde(rename = "keyColumn", default, skip_serializing_if = "Option::is_none")]
        pub key_column: Option<String>,
        /// The person's attribute the key column holds (uid, employeeNumber,
        /// entryUUID…).
        #[serde(rename = "keyAttribute", default, skip_serializing_if = "Option::is_none")]
        pub key_attribute: Option<String>,
        /// { "<column>": "<directory attribute>" }. No attribute this service
        /// keeps, no identity or group membership, no mail; an attribute has one
        /// source.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub columns: Option<serde_json::Map<String, serde_json::Value>>,
        /// When a person is read.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refresh: Option<Vec<BodyRefreshItem>>,
        /// The scheduled refresh's interval.
        #[serde(rename = "scheduleS", default, skip_serializing_if = "Option::is_none")]
        pub schedule_s: Option<i64>,
        #[serde(rename = "timeoutMs", default, skip_serializing_if = "Option::is_none")]
        pub timeout_ms: Option<i64>,
        /// keep: the stored values stand and the sign-in proceeds; refuse: the
        /// sign-in is refused.
        #[serde(rename = "onFailure", default, skip_serializing_if = "Option::is_none")]
        pub on_failure: Option<BodyOnFailure>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors176;
}

/// What people agreed applications may ask for on their behalf
pub mod get_consent {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/consent";
    pub const OPERATION_ID: &str = "getConsent";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(rename = "globalsPage", default, skip_serializing_if = "Option::is_none")]
        pub globals_page: Option<i64>,
        #[serde(rename = "usersPage", default, skip_serializing_if = "Option::is_none")]
        pub users_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GlobalsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client: Option<String>,
        #[serde(rename = "clientName", default, skip_serializing_if = "Option::is_none")]
        pub client_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub permission: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub granted: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200UsersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dn: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub raw: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unreadable: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Counts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub globals: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub consents: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub people: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unreadable: Option<i64>,
        #[serde(rename = "countsOf", default, skip_serializing_if = "Option::is_none")]
        pub counts_of: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Search {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub exact: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scanned: Option<i64>,
        #[serde(rename = "scanLimit", default, skip_serializing_if = "Option::is_none")]
        pub scan_limit: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub holders: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub complete: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ApplicationChoicesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub required: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub storable: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attribute: Option<String>,
        #[serde(rename = "globalAttribute", default, skip_serializing_if = "Option::is_none")]
        pub global_attribute: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub globals: Option<Vec<Answer200GlobalsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub users: Option<Vec<Answer200UsersItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counts: Option<Answer200Counts>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub matched: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub windowed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub search: Option<Answer200Search>,
        #[serde(rename = "globalsPaging", default, skip_serializing_if = "Option::is_none")]
        pub globals_paging: Option<sts_model_management_components_4::WithPagePagesPerPage2>,
        #[serde(rename = "usersPaging", default, skip_serializing_if = "Option::is_none")]
        pub users_paging: Option<sts_model_management_components_4::WithPagePagesPerPage2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub query: Option<Answer200Query>,
        #[serde(rename = "withdrawnAttribute", default, skip_serializing_if = "Option::is_none")]
        pub withdrawn_attribute: Option<String>,
        #[serde(rename = "applicationChoices", default, skip_serializing_if = "Option::is_none")]
        pub application_choices: Option<Vec<Answer200ApplicationChoicesItem>>,
    }
}

/// Forget everything one person agreed to
pub mod forget_user_consent {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/consent/forget-user-consent";
    pub const OPERATION_ID: &str = "forgetUserConsent";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person whose answers are forgotten.
        pub username: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors152;
}

/// Consent a scope for everybody who signs in to an application
pub mod grant_global_consent {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/consent/grant-global-consent";
    pub const OPERATION_ID: &str = "grantGlobalConsent";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The application people sign in to, by its identifier exactly as
        /// `ou=applications` holds it. This is the CLIENT — the party that will
        /// name the scope in a request — and not the resource that exposes it.
        pub client: String,
        /// The scope, exactly as a client puts it in a `scope` parameter. A
        /// delegated permission is its WHOLE identifier.
        pub scope: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors152;
}

/// Withdraw everything one person agreed to for one application
pub mod revoke_application_consent {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/consent/revoke-application-consent";
    pub const OPERATION_ID: &str = "revokeApplicationConsent";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, exactly as /admin/users names them.
        pub username: String,
        /// The application whose every consent is withdrawn.
        pub client: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors152;
}

/// Take back one answer one person gave
pub mod revoke_consent {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/consent/revoke-consent";
    pub const OPERATION_ID: &str = "revokeConsent";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, exactly as /admin/users names them. It is normalised the
        /// same way every identity here is, so `alice` and her urn:uuid: subject
        /// are one person.
        pub username: String,
        /// The application they consented it to.
        pub client: String,
        /// The scope they consented.
        pub scope: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors152;
}

/// Stop consenting a scope for everybody
pub mod revoke_global_consent {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/consent/revoke-global-consent";
    pub const OPERATION_ID: &str = "revokeGlobalConsent";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The application holding it.
        pub client: String,
        /// The scope to stop consenting.
        pub scope: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors152;
}

/// Who acted on whose behalf, through what, to reach what
pub mod get_delegation {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/delegation";
    pub const OPERATION_ID: &str = "getDelegation";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryType {
        #[serde(rename = "krb5-s4u2self")]
        Krb5S4u2self,
        #[serde(rename = "krb5-s4u2proxy-classic")]
        Krb5S4u2proxyClassic,
        #[serde(rename = "krb5-s4u2proxy-rbcd")]
        Krb5S4u2proxyRbcd,
        #[serde(rename = "krb5-forwarded")]
        Krb5Forwarded,
        #[serde(rename = "wstrust-onbehalfof")]
        WstrustOnbehalfof,
        #[serde(rename = "wstrust-actas")]
        WstrustActas,
        #[serde(rename = "oauth-impersonation")]
        OauthImpersonation,
        #[serde(rename = "oauth-delegation")]
        OauthDelegation,
        #[serde(rename = "oauth-assertion-grant")]
        OauthAssertionGrant,
        #[serde(rename = "oauth-saml-assertion-grant")]
        OauthSamlAssertionGrant,
        #[serde(rename = "gnap-impersonation")]
        GnapImpersonation,
        #[serde(rename = "gnap-derivation")]
        GnapDerivation,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryMode {
        #[serde(rename = "impersonation")]
        Impersonation,
        #[serde(rename = "delegation")]
        Delegation,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryOutcome {
        #[serde(rename = "issued")]
        Issued,
        #[serde(rename = "refused")]
        Refused,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<QueryType>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<QueryMode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub outcome: Option<QueryOutcome>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub permq: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub grantq: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub appq: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub userq: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub appfrom: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub userfrom: Option<i64>,
        #[serde(rename = "chainsPage", default, skip_serializing_if = "Option::is_none")]
        pub chains_page: Option<i64>,
        #[serde(rename = "permissionsPage", default, skip_serializing_if = "Option::is_none")]
        pub permissions_page: Option<i64>,
        #[serde(rename = "grantsPage", default, skip_serializing_if = "Option::is_none")]
        pub grants_page: Option<i64>,
        #[serde(rename = "pairsPage", default, skip_serializing_if = "Option::is_none")]
        pub pairs_page: Option<i64>,
        #[serde(rename = "flagsPage", default, skip_serializing_if = "Option::is_none")]
        pub flags_page: Option<i64>,
        #[serde(rename = "mechanismsPage", default, skip_serializing_if = "Option::is_none")]
        pub mechanisms_page: Option<i64>,
        #[serde(rename = "policyPairsPage", default, skip_serializing_if = "Option::is_none")]
        pub policy_pairs_page: Option<i64>,
        #[serde(rename = "intermediariesPage", default, skip_serializing_if = "Option::is_none")]
        pub intermediaries_page: Option<i64>,
        #[serde(rename = "peoplePage", default, skip_serializing_if = "Option::is_none")]
        pub people_page: Option<i64>,
        #[serde(rename = "groupsPage", default, skip_serializing_if = "Option::is_none")]
        pub groups_page: Option<i64>,
        #[serde(rename = "groupGrantsPage", default, skip_serializing_if = "Option::is_none")]
        pub group_grants_page: Option<i64>,
        #[serde(rename = "groupPermissionsPage", default, skip_serializing_if = "Option::is_none")]
        pub group_permissions_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_2::DelegationList;
}

/// Everything delegated through one application or to it
pub mod get_delegation_application {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/delegation/application";
    pub const OPERATION_ID: &str = "getDelegationApplication";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryType {
        #[serde(rename = "krb5-s4u2self")]
        Krb5S4u2self,
        #[serde(rename = "krb5-s4u2proxy-classic")]
        Krb5S4u2proxyClassic,
        #[serde(rename = "krb5-s4u2proxy-rbcd")]
        Krb5S4u2proxyRbcd,
        #[serde(rename = "krb5-forwarded")]
        Krb5Forwarded,
        #[serde(rename = "wstrust-onbehalfof")]
        WstrustOnbehalfof,
        #[serde(rename = "wstrust-actas")]
        WstrustActas,
        #[serde(rename = "oauth-impersonation")]
        OauthImpersonation,
        #[serde(rename = "oauth-delegation")]
        OauthDelegation,
        #[serde(rename = "oauth-assertion-grant")]
        OauthAssertionGrant,
        #[serde(rename = "oauth-saml-assertion-grant")]
        OauthSamlAssertionGrant,
        #[serde(rename = "gnap-impersonation")]
        GnapImpersonation,
        #[serde(rename = "gnap-derivation")]
        GnapDerivation,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryMode {
        #[serde(rename = "impersonation")]
        Impersonation,
        #[serde(rename = "delegation")]
        Delegation,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryOutcome {
        #[serde(rename = "issued")]
        Issued,
        #[serde(rename = "refused")]
        Refused,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<QueryType>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<QueryMode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub outcome: Option<QueryOutcome>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub permq: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub grantq: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub appq: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub userq: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub appfrom: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub userfrom: Option<i64>,
        #[serde(rename = "chainsPage", default, skip_serializing_if = "Option::is_none")]
        pub chains_page: Option<i64>,
        #[serde(rename = "permissionsPage", default, skip_serializing_if = "Option::is_none")]
        pub permissions_page: Option<i64>,
        #[serde(rename = "grantsPage", default, skip_serializing_if = "Option::is_none")]
        pub grants_page: Option<i64>,
        #[serde(rename = "pairsPage", default, skip_serializing_if = "Option::is_none")]
        pub pairs_page: Option<i64>,
        #[serde(rename = "flagsPage", default, skip_serializing_if = "Option::is_none")]
        pub flags_page: Option<i64>,
        #[serde(rename = "mechanismsPage", default, skip_serializing_if = "Option::is_none")]
        pub mechanisms_page: Option<i64>,
        #[serde(rename = "policyPairsPage", default, skip_serializing_if = "Option::is_none")]
        pub policy_pairs_page: Option<i64>,
        #[serde(rename = "intermediariesPage", default, skip_serializing_if = "Option::is_none")]
        pub intermediaries_page: Option<i64>,
        #[serde(rename = "peoplePage", default, skip_serializing_if = "Option::is_none")]
        pub people_page: Option<i64>,
        #[serde(rename = "groupsPage", default, skip_serializing_if = "Option::is_none")]
        pub groups_page: Option<i64>,
        #[serde(rename = "groupGrantsPage", default, skip_serializing_if = "Option::is_none")]
        pub group_grants_page: Option<i64>,
        #[serde(rename = "groupPermissionsPage", default, skip_serializing_if = "Option::is_none")]
        pub group_permissions_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ApplicationRoles {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub initial: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub intermediary: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub target: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Application {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub spellings: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub roles: Option<Answer200ApplicationRoles>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocols: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acts: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issued: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refused: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub credentials: Option<i64>,
        #[serde(rename = "firstAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub first_at: Option<Option<f64>>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_at: Option<Option<f64>>,
        #[serde(rename = "identityKey", default, skip_serializing_if = "Option::is_none")]
        pub identity_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chains: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ApplicationsItemRoles {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub initial: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub intermediary: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub target: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ApplicationsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub spellings: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub roles: Option<Answer200ApplicationsItemRoles>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocols: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acts: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issued: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refused: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub credentials: Option<i64>,
        #[serde(rename = "firstAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub first_at: Option<Option<f64>>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_at: Option<Option<f64>>,
        #[serde(rename = "identityKey", default, skip_serializing_if = "Option::is_none")]
        pub identity_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chains: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RolesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub role: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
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
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<Answer200Application>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub asked: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub key: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub registered: Option<bool>,
        #[serde(rename = "registeredName", default, skip_serializing_if = "Option::is_none")]
        pub registered_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acts: Option<sts_model_management_components_4::WithIdKindKey>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub graph: Option<sts_model_management_components_4::WithRealmIssuerNodes2>,
        #[serde(rename = "rolesBySeq", default, skip_serializing_if = "Option::is_none")]
        pub roles_by_seq: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub applications: Option<Vec<Answer200ApplicationsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub held: Option<i64>,
        #[serde(rename = "maxRecords", default, skip_serializing_if = "Option::is_none")]
        pub max_records: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub roles: Option<Vec<Answer200RolesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub drawing: Option<Answer200Drawing>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub looks: Option<sts_model_management_components_4::WithKeyNamesLabel>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub svg: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chooser: Option<sts_model_management_components_4::WithTotalEntriesSlice>,
        #[serde(rename = "mapKey", default, skip_serializing_if = "Option::is_none")]
        pub map_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub facts: Option<sts_model_management_components_4::WithUsersAppsName>,
    }
}

/// Who may act for whom at WS-Trust and the token exchange
pub mod get_delegation_policy {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/delegation/policy";
    pub const OPERATION_ID: &str = "getDelegationPolicy";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(rename = "policyPairsPage", default, skip_serializing_if = "Option::is_none")]
        pub policy_pairs_page: Option<i64>,
        #[serde(rename = "intermediariesPage", default, skip_serializing_if = "Option::is_none")]
        pub intermediaries_page: Option<i64>,
        #[serde(rename = "peoplePage", default, skip_serializing_if = "Option::is_none")]
        pub people_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PairsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mechanism: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub intermediary: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub target: Option<String>,
        #[serde(rename = "targetApplication", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub target_application: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attribute: Option<String>,
        #[serde(rename = "setOn", default, skip_serializing_if = "Option::is_none")]
        pub set_on: Option<String>,
        #[serde(rename = "setOnRole", default, skip_serializing_if = "Option::is_none")]
        pub set_on_role: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub impersonates: Option<bool>,
        #[serde(rename = "subjectGroups", default, skip_serializing_if = "Option::is_none")]
        pub subject_groups: Option<Vec<String>>,
        #[serde(rename = "targetKnown", default, skip_serializing_if = "Option::is_none")]
        pub target_known: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub warning: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200IntermediariesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub impersonates: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub semantics: Option<Vec<String>>,
        #[serde(rename = "defaultSemantics", default, skip_serializing_if = "Option::is_none")]
        pub default_semantics: Option<String>,
        #[serde(rename = "notDelegated", default, skip_serializing_if = "Option::is_none")]
        pub not_delegated: Option<bool>,
        #[serde(rename = "subjectGroups", default, skip_serializing_if = "Option::is_none")]
        pub subject_groups: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PeopleItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dn: Option<String>,
        #[serde(rename = "notDelegated", default, skip_serializing_if = "Option::is_none")]
        pub not_delegated: Option<bool>,
        #[serde(rename = "mayAct", default, skip_serializing_if = "Option::is_none")]
        pub may_act: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub semantics: Option<Vec<String>>,
        #[serde(rename = "defaultSemantics", default, skip_serializing_if = "Option::is_none")]
        pub default_semantics: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enforced: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attributes: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "protectedGroups", default, skip_serializing_if = "Option::is_none")]
        pub protected_groups: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pairs: Option<Vec<Answer200PairsItem>>,
        #[serde(rename = "pairsPaging", default, skip_serializing_if = "Option::is_none")]
        pub pairs_paging: Option<sts_model_management_components_4::WithPagePagesPerPage2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub intermediaries: Option<Vec<Answer200IntermediariesItem>>,
        #[serde(rename = "intermediariesPaging", default, skip_serializing_if = "Option::is_none")]
        pub intermediaries_paging: Option<sts_model_management_components_4::WithPagePagesPerPage2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub people: Option<Vec<Answer200PeopleItem>>,
        #[serde(rename = "peoplePaging", default, skip_serializing_if = "Option::is_none")]
        pub people_paging: Option<sts_model_management_components_4::WithPagePagesPerPage2>,
    }
}

/// Everything issued and delegated in one person's name
pub mod get_delegation_user {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/delegation/user";
    pub const OPERATION_ID: &str = "getDelegationUser";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryType {
        #[serde(rename = "krb5-s4u2self")]
        Krb5S4u2self,
        #[serde(rename = "krb5-s4u2proxy-classic")]
        Krb5S4u2proxyClassic,
        #[serde(rename = "krb5-s4u2proxy-rbcd")]
        Krb5S4u2proxyRbcd,
        #[serde(rename = "krb5-forwarded")]
        Krb5Forwarded,
        #[serde(rename = "wstrust-onbehalfof")]
        WstrustOnbehalfof,
        #[serde(rename = "wstrust-actas")]
        WstrustActas,
        #[serde(rename = "oauth-impersonation")]
        OauthImpersonation,
        #[serde(rename = "oauth-delegation")]
        OauthDelegation,
        #[serde(rename = "oauth-assertion-grant")]
        OauthAssertionGrant,
        #[serde(rename = "oauth-saml-assertion-grant")]
        OauthSamlAssertionGrant,
        #[serde(rename = "gnap-impersonation")]
        GnapImpersonation,
        #[serde(rename = "gnap-derivation")]
        GnapDerivation,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryMode {
        #[serde(rename = "impersonation")]
        Impersonation,
        #[serde(rename = "delegation")]
        Delegation,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryOutcome {
        #[serde(rename = "issued")]
        Issued,
        #[serde(rename = "refused")]
        Refused,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<QueryType>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<QueryMode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub outcome: Option<QueryOutcome>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocol: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub permq: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub grantq: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub appq: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub userq: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub appfrom: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub userfrom: Option<i64>,
        #[serde(rename = "chainsPage", default, skip_serializing_if = "Option::is_none")]
        pub chains_page: Option<i64>,
        #[serde(rename = "permissionsPage", default, skip_serializing_if = "Option::is_none")]
        pub permissions_page: Option<i64>,
        #[serde(rename = "grantsPage", default, skip_serializing_if = "Option::is_none")]
        pub grants_page: Option<i64>,
        #[serde(rename = "pairsPage", default, skip_serializing_if = "Option::is_none")]
        pub pairs_page: Option<i64>,
        #[serde(rename = "flagsPage", default, skip_serializing_if = "Option::is_none")]
        pub flags_page: Option<i64>,
        #[serde(rename = "mechanismsPage", default, skip_serializing_if = "Option::is_none")]
        pub mechanisms_page: Option<i64>,
        #[serde(rename = "policyPairsPage", default, skip_serializing_if = "Option::is_none")]
        pub policy_pairs_page: Option<i64>,
        #[serde(rename = "intermediariesPage", default, skip_serializing_if = "Option::is_none")]
        pub intermediaries_page: Option<i64>,
        #[serde(rename = "peoplePage", default, skip_serializing_if = "Option::is_none")]
        pub people_page: Option<i64>,
        #[serde(rename = "groupsPage", default, skip_serializing_if = "Option::is_none")]
        pub groups_page: Option<i64>,
        #[serde(rename = "groupGrantsPage", default, skip_serializing_if = "Option::is_none")]
        pub group_grants_page: Option<i64>,
        #[serde(rename = "groupPermissionsPage", default, skip_serializing_if = "Option::is_none")]
        pub group_permissions_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200UserTokens {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issued: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub valid: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expired: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revoked: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub other: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200UserRoles {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub initial: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub intermediary: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub target: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200User {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub name: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub presented: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub forms: Option<Vec<Option<String>>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authenticated: Option<bool>,
        #[serde(rename = "isClient", default, skip_serializing_if = "Option::is_none")]
        pub is_client: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authentications: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocols: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tokens: Option<Answer200UserTokens>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub artifacts: Option<i64>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_at: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub delegated: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acts: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issued: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refused: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chains: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub roles: Option<Answer200UserRoles>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200FlowsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub flow: Option<String>,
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
    pub struct Answer200Counts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub credentials: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acts: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chains: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authentications: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub applications: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200UsersItemTokens {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issued: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub valid: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expired: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub revoked: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub other: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200UsersItemRoles {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub initial: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub intermediary: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub target: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200UsersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub name: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub presented: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub forms: Option<Vec<Option<String>>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authenticated: Option<bool>,
        #[serde(rename = "isClient", default, skip_serializing_if = "Option::is_none")]
        pub is_client: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authentications: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub protocols: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tokens: Option<Answer200UsersItemTokens>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub artifacts: Option<i64>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_at: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub delegated: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acts: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issued: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refused: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chains: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub roles: Option<Answer200UsersItemRoles>,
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
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<Answer200User>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub asked: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub key: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub credentials: Option<sts_model_management_components_4::WithSeqOriginAt2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub flows: Option<Vec<Answer200FlowsItem>>,
        #[serde(rename = "onDelegationLines", default, skip_serializing_if = "Option::is_none")]
        pub on_delegation_lines: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acts: Option<sts_model_management_components_4::WithIdKindKey>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub graph: Option<sts_model_management_components_4::WithRealmIssuerNodes2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counts: Option<Answer200Counts>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub users: Option<Vec<Answer200UsersItem>>,
        #[serde(rename = "usersComplete", default, skip_serializing_if = "Option::is_none")]
        pub users_complete: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub drawing: Option<Answer200Drawing>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub looks: Option<sts_model_management_components_4::WithKeyNamesLabel>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub svg: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chooser: Option<sts_model_management_components_4::WithTotalEntriesSlice>,
        #[serde(rename = "mapKey", default, skip_serializing_if = "Option::is_none")]
        pub map_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub facts: Option<sts_model_management_components_4::WithUsersAppsName>,
    }
}

/// Report device compliance (an MDM or posture feed)
pub mod report_device_compliance {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/device-compliance";
    pub const OPERATION_ID: &str = "reportDeviceCompliance";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKeyKind {
        #[serde(rename = "x509")]
        X509,
        #[serde(rename = "jwk")]
        Jwk,
        #[serde(rename = "webauthn")]
        Webauthn,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyStatus {
        #[serde(rename = "compliant")]
        Compliant,
        #[serde(rename = "not-compliant")]
        NotCompliant,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyReportsItemKeyKind {
        #[serde(rename = "x509")]
        X509,
        #[serde(rename = "jwk")]
        Jwk,
        #[serde(rename = "webauthn")]
        Webauthn,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyReportsItemStatus {
        #[serde(rename = "compliant")]
        Compliant,
        #[serde(rename = "not-compliant")]
        NotCompliant,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct BodyReportsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub thumbprint: Option<String>,
        #[serde(rename = "keyKind", default, skip_serializing_if = "Option::is_none")]
        pub key_kind: Option<BodyReportsItemKeyKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub certificate: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<BodyReportsItemStatus>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub thumbprint: Option<String>,
        #[serde(rename = "keyKind", default, skip_serializing_if = "Option::is_none")]
        pub key_kind: Option<BodyKeyKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub certificate: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<BodyStatus>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reports: Option<Vec<BodyReportsItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors12;
}

/// How a device is registered and recognised here
pub mod get_device_registration {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/device-registration";
    pub const OPERATION_ID: &str = "getDeviceRegistration";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200EnrolmentItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub method: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub built: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RecognitionItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub built: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub what: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200MdmFeed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub built: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub role: Option<String>,
        #[serde(rename = "maxReports", default, skip_serializing_if = "Option::is_none")]
        pub max_reports: Option<f64>,
        #[serde(rename = "identifiedBy", default, skip_serializing_if = "Option::is_none")]
        pub identified_by: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ReceivedCaep {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub built: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub via: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Signals {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub caep: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub risc: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RecordedAt {
        #[serde(rename = "signIn", default, skip_serializing_if = "Option::is_none")]
        pub sign_in: Option<String>,
        #[serde(rename = "tokenEndpoint", default, skip_serializing_if = "Option::is_none")]
        pub token_endpoint: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DecisionsAdminDevice {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub setting: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<String>,
        #[serde(rename = "inForce", default, skip_serializing_if = "Option::is_none")]
        pub in_force: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub armed: Option<bool>,
        #[serde(rename = "armedAt", default, skip_serializing_if = "Option::is_none")]
        pub armed_at: Option<String>,
        #[serde(rename = "windowSetting", default, skip_serializing_if = "Option::is_none")]
        pub window_setting: Option<String>,
        #[serde(rename = "armAfterDays", default, skip_serializing_if = "Option::is_none")]
        pub arm_after_days: Option<f64>,
        #[serde(rename = "windowStartedAt", default, skip_serializing_if = "Option::is_none")]
        pub window_started_at: Option<String>,
        #[serde(rename = "armsAt", default, skip_serializing_if = "Option::is_none")]
        pub arms_at: Option<String>,
        #[serde(rename = "armsInSeconds", default, skip_serializing_if = "Option::is_none")]
        pub arms_in_seconds: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Decisions {
        #[serde(rename = "riskSignals", default, skip_serializing_if = "Option::is_none")]
        pub risk_signals: Option<Vec<String>>,
        #[serde(rename = "expectRegistered", default, skip_serializing_if = "Option::is_none")]
        pub expect_registered: Option<bool>,
        #[serde(rename = "refuseCompromised", default, skip_serializing_if = "Option::is_none")]
        pub refuse_compromised: Option<bool>,
        #[serde(rename = "requireCompliantDevice", default, skip_serializing_if = "Option::is_none")]
        pub require_compliant_device: Option<bool>,
        #[serde(rename = "compliantDeviceAttested", default, skip_serializing_if = "Option::is_none")]
        pub compliant_device_attested: Option<bool>,
        #[serde(rename = "adminDevice", default, skip_serializing_if = "Option::is_none")]
        pub admin_device: Option<Answer200DecisionsAdminDevice>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub policy: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub acr: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claim: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200UnattestedKeys {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub accepted: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub predicate: Option<String>,
        #[serde(rename = "adminKeys", default, skip_serializing_if = "Option::is_none")]
        pub admin_keys: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200FreshKeyAttestation {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub required: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub predicate: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub nonce: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scep: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TrustAnchorsItemShippedItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub subject: Option<String>,
        #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
        pub not_after: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sha256: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub used: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TrustAnchorsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub setting: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub count: Option<Option<i64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub shipped: Option<Vec<Answer200TrustAnchorsItemShippedItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Challenges {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub store: Option<String>,
        #[serde(rename = "perRealm", default, skip_serializing_if = "Option::is_none")]
        pub per_realm: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub persisted: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub live: Option<i64>,
        #[serde(rename = "ttlSeconds", default, skip_serializing_if = "Option::is_none")]
        pub ttl_seconds: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub max: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub purposes: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AndroidStatus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub active: Option<String>,
        #[serde(rename = "loadedAt", default, skip_serializing_if = "Option::is_none")]
        pub loaded_at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub stale: Option<bool>,
        #[serde(rename = "staleAfterHours", default, skip_serializing_if = "Option::is_none")]
        pub stale_after_hours: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub required: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub job: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub error: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enrolment: Option<Vec<Answer200EnrolmentItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub recognition: Option<Vec<Answer200RecognitionItem>>,
        #[serde(rename = "ownerKinds", default, skip_serializing_if = "Option::is_none")]
        pub owner_kinds: Option<Vec<String>>,
        #[serde(rename = "keyKinds", default, skip_serializing_if = "Option::is_none")]
        pub key_kinds: Option<Vec<String>>,
        #[serde(rename = "keyProofs", default, skip_serializing_if = "Option::is_none")]
        pub key_proofs: Option<Vec<String>>,
        #[serde(rename = "attestationLevels", default, skip_serializing_if = "Option::is_none")]
        pub attestation_levels: Option<Vec<String>>,
        #[serde(rename = "attestationFormats", default, skip_serializing_if = "Option::is_none")]
        pub attestation_formats: Option<Vec<String>>,
        #[serde(rename = "complianceStates", default, skip_serializing_if = "Option::is_none")]
        pub compliance_states: Option<Vec<String>>,
        #[serde(rename = "complianceSources", default, skip_serializing_if = "Option::is_none")]
        pub compliance_sources: Option<Vec<String>>,
        #[serde(rename = "mdmFeed", default, skip_serializing_if = "Option::is_none")]
        pub mdm_feed: Option<Answer200MdmFeed>,
        #[serde(rename = "receivedCaep", default, skip_serializing_if = "Option::is_none")]
        pub received_caep: Option<Answer200ReceivedCaep>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub signals: Option<Answer200Signals>,
        #[serde(rename = "recordedAt", default, skip_serializing_if = "Option::is_none")]
        pub recorded_at: Option<Answer200RecordedAt>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub decisions: Option<Answer200Decisions>,
        #[serde(rename = "unattestedKeys", default, skip_serializing_if = "Option::is_none")]
        pub unattested_keys: Option<Answer200UnattestedKeys>,
        #[serde(rename = "freshKeyAttestation", default, skip_serializing_if = "Option::is_none")]
        pub fresh_key_attestation: Option<Answer200FreshKeyAttestation>,
        #[serde(rename = "trustAnchors", default, skip_serializing_if = "Option::is_none")]
        pub trust_anchors: Option<Vec<Answer200TrustAnchorsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub challenges: Option<Answer200Challenges>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsPageDrawsDescribedSame>,
        #[serde(rename = "androidStatus", default, skip_serializing_if = "Option::is_none")]
        pub android_status: Option<Answer200AndroidStatus>,
    }
}

/// Every device in this realm, paged and filtered, or one
pub mod get_devices {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/devices";
    pub const OPERATION_ID: &str = "getDevices";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryOwnerKind {
        #[serde(rename = "person")]
        Person,
        #[serde(rename = "application")]
        Application,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryCompliance {
        #[serde(rename = "compliant")]
        Compliant,
        #[serde(rename = "not-compliant")]
        NotCompliant,
        #[serde(rename = "unknown")]
        Unknown,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryAttestation {
        #[serde(rename = "attested")]
        Attested,
        #[serde(rename = "self-asserted")]
        SelfAsserted,
        #[serde(rename = "bearer")]
        Bearer,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryKeyKind {
        #[serde(rename = "x509")]
        X509,
        #[serde(rename = "jwk")]
        Jwk,
        #[serde(rename = "webauthn")]
        Webauthn,
        #[serde(rename = "native-sso")]
        NativeSso,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryStatus {
        #[serde(rename = "active")]
        Active,
        #[serde(rename = "compromised")]
        Compromised,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub device: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(rename = "ownerKind", default, skip_serializing_if = "Option::is_none")]
        pub owner_kind: Option<QueryOwnerKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub owner: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub compliance: Option<QueryCompliance>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attestation: Option<QueryAttestation>,
        #[serde(rename = "keyKind", default, skip_serializing_if = "Option::is_none")]
        pub key_kind: Option<QueryKeyKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<QueryStatus>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DeviceAttestation {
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
    pub struct Answer200DeviceComplianceChange {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub previous: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DeviceStatusChange {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub previous: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DeviceEnrolment {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub method: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actor: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DeviceRememberedBrowser {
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
    pub struct Answer200Device {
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
        pub keys: Option<sts_model_management_components_2::WithAdditionalPropertiesPropertiesLevel>,
        #[serde(rename = "keyKinds", default, skip_serializing_if = "Option::is_none")]
        pub key_kinds: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attestation: Option<Answer200DeviceAttestation>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub compliance: Option<String>,
        #[serde(rename = "complianceChange", default, skip_serializing_if = "Option::is_none")]
        pub compliance_change: Option<Answer200DeviceComplianceChange>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<String>,
        #[serde(rename = "statusChange", default, skip_serializing_if = "Option::is_none")]
        pub status_change: Option<Answer200DeviceStatusChange>,
        #[serde(rename = "riskLevel", default, skip_serializing_if = "Option::is_none")]
        pub risk_level: Option<String>,
        #[serde(rename = "riskChange", default, skip_serializing_if = "Option::is_none")]
        pub risk_change: Option<sts_model_management_components_2::RiskChangeValue>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub platform: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub model: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub os: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enrolment: Option<Answer200DeviceEnrolment>,
        #[serde(rename = "nativeSso", default, skip_serializing_if = "Option::is_none")]
        pub native_sso: Option<bool>,
        #[serde(rename = "rememberedBrowser", default, skip_serializing_if = "Option::is_none")]
        pub remembered_browser: Option<Answer200DeviceRememberedBrowser>,
        #[serde(rename = "sessionLive", default, skip_serializing_if = "Option::is_none")]
        pub session_live: Option<bool>,
        #[serde(rename = "lastUsed", default, skip_serializing_if = "Option::is_none")]
        pub last_used: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub created: Option<String>,
        #[serde(rename = "ownerName", default, skip_serializing_if = "Option::is_none")]
        pub owner_name: Option<String>,
        #[serde(rename = "ownerFound", default, skip_serializing_if = "Option::is_none")]
        pub owner_found: Option<bool>,
        #[serde(rename = "applicationNames", default, skip_serializing_if = "Option::is_none")]
        pub application_names: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Vocabulary {
        #[serde(rename = "ownerKinds", default, skip_serializing_if = "Option::is_none")]
        pub owner_kinds: Option<Vec<String>>,
        #[serde(rename = "keyKinds", default, skip_serializing_if = "Option::is_none")]
        pub key_kinds: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub compliance: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attestation: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub statuses: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub platforms: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub found: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub device: Option<Answer200Device>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub vocabulary: Option<Answer200Vocabulary>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub matched: Option<i64>,
        /// What the list was narrowed by.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub filter: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub devices: Option<Vec<sts_model_management_components_2::DeviceView>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pages: Option<i64>,
        #[serde(rename = "perPage", default, skip_serializing_if = "Option::is_none")]
        pub per_page: Option<i64>,
        #[serde(rename = "devicesPaging", default, skip_serializing_if = "Option::is_none")]
        pub devices_paging: Option<sts_model_management_components_2::PageHowManyQueryParameter>,
    }
}

/// Add a key a device is recognised by
pub mod add_device_key {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/devices/add-key";
    pub const OPERATION_ID: &str = "addDeviceKey";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKind {
        #[serde(rename = "x509")]
        X509,
        #[serde(rename = "jwk")]
        Jwk,
        #[serde(rename = "webauthn")]
        Webauthn,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The device id.
        pub id: String,
        pub kind: BodyKind,
        /// PEM, JWK (object or JSON) or credential id.
        pub value: serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors10;
}

/// Register a device, owned by a person or an application
pub mod create_device {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/devices/create";
    pub const OPERATION_ID: &str = "createDevice";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyOwnerKind {
        #[serde(rename = "person")]
        Person,
        #[serde(rename = "application")]
        Application,
    }

    /// Required in each key: a key with no kind is refused (STS-DEVICE-0004).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKeysItemKind {
        #[serde(rename = "x509")]
        X509,
        #[serde(rename = "jwk")]
        Jwk,
        #[serde(rename = "webauthn")]
        Webauthn,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct BodyKeysItem {
        /// Required in each key: a key with no kind is refused (STS-DEVICE-0004).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<BodyKeysItemKind>,
        /// PEM, JWK (object or JSON) or credential id. Required in each key: a key
        /// with nothing readable is refused (STS-DEVICE-0004).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub value: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKeyKind {
        #[serde(rename = "x509")]
        X509,
        #[serde(rename = "jwk")]
        Jwk,
        #[serde(rename = "webauthn")]
        Webauthn,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// A username, an application identifier or a DN.
        pub owner: String,
        #[serde(rename = "ownerKind", default, skip_serializing_if = "Option::is_none")]
        pub owner_kind: Option<BodyOwnerKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        /// ios, ipados, android, macos, windows, linux, chromeos, other or empty.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub platform: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub model: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub os: Option<String>,
        /// Client ids or application identifiers: an array, or one string, comma
        /// separated.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub applications: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub keys: Option<Vec<BodyKeysItem>>,
        #[serde(rename = "keyKind", default, skip_serializing_if = "Option::is_none")]
        pub key_kind: Option<BodyKeyKind>,
        /// One key, with keyKind.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<serde_json::Value>,
        #[serde(rename = "keyLabel", default, skip_serializing_if = "Option::is_none")]
        pub key_label: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors10;
}

/// The device register counted, and its events day by day
pub mod get_devices_monitor {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/devices/monitor";
    pub const OPERATION_ID: &str = "getDevicesMonitor";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub days: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200CountsNativeSso {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub live: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ended: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub none: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Counts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<f64>,
        #[serde(rename = "byOwnerKind", default, skip_serializing_if = "Option::is_none")]
        pub by_owner_kind: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "byCompliance", default, skip_serializing_if = "Option::is_none")]
        pub by_compliance: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "byAttestation", default, skip_serializing_if = "Option::is_none")]
        pub by_attestation: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "byKeyKind", default, skip_serializing_if = "Option::is_none")]
        pub by_key_kind: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "byEnrolment", default, skip_serializing_if = "Option::is_none")]
        pub by_enrolment: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "byStatus", default, skip_serializing_if = "Option::is_none")]
        pub by_status: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "byRiskLevel", default, skip_serializing_if = "Option::is_none")]
        pub by_risk_level: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "byKeyAttestationFormat", default, skip_serializing_if = "Option::is_none")]
        pub by_key_attestation_format: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub keys: Option<f64>,
        #[serde(rename = "nativeSso", default, skip_serializing_if = "Option::is_none")]
        pub native_sso: Option<Answer200CountsNativeSso>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub windowed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counted: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub complete: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TimelineRowsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub day: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub created: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub removed: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evicted: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub compliance: Option<serde_json::Map<String, serde_json::Value>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TimelineTotals {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub created: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub removed: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evicted: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub compliance: Option<serde_json::Map<String, serde_json::Value>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Timeline {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub days: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<Vec<Answer200TimelineRowsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub totals: Option<Answer200TimelineTotals>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub since: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Activity {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub recognitions: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enrolments: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "attestationLevels", default, skip_serializing_if = "Option::is_none")]
        pub attestation_levels: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "attestationFormats", default, skip_serializing_if = "Option::is_none")]
        pub attestation_formats: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "attestationRefusals", default, skip_serializing_if = "Option::is_none")]
        pub attestation_refusals: Option<serde_json::Map<String, serde_json::Value>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counts: Option<Answer200Counts>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub timeline: Option<Answer200Timeline>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub activity: Option<Answer200Activity>,
        #[serde(rename = "complianceSources", default, skip_serializing_if = "Option::is_none")]
        pub compliance_sources: Option<Vec<String>>,
    }
}

/// What a device may be registered with, and which of it is required
pub mod get_new_device_form {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/devices/new";
    pub const OPERATION_ID: &str = "getNewDeviceForm";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_2::NewDeviceForm;
}

/// Remove a device
pub mod remove_device {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/devices/remove";
    pub const OPERATION_ID: &str = "removeDevice";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The device id.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors10;
}

/// Remove one of a device's keys
pub mod remove_device_key {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/devices/remove-key";
    pub const OPERATION_ID: &str = "removeDeviceKey";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The device id.
        pub id: String,
        /// The key id or thumbprint.
        pub key: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors10;
}

/// Set a device's compliance, as an administrator
pub mod set_device_compliance {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/devices/set-compliance";
    pub const OPERATION_ID: &str = "setDeviceCompliance";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyStatus {
        #[serde(rename = "compliant")]
        Compliant,
        #[serde(rename = "not-compliant")]
        NotCompliant,
        #[serde(rename = "unknown")]
        Unknown,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The device id.
        pub id: String,
        pub status: BodyStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors10;
}

/// Mark a device compromised, or restore it
pub mod set_device_status {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/devices/set-status";
    pub const OPERATION_ID: &str = "setDeviceStatus";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyStatus {
        #[serde(rename = "active")]
        Active,
        #[serde(rename = "compromised")]
        Compromised,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The device id.
        pub id: String,
        pub status: BodyStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors10;
}

/// Change a device's label, owner or description
pub mod update_device {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/devices/update";
    pub const OPERATION_ID: &str = "updateDevice";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyOwnerKind {
        #[serde(rename = "person")]
        Person,
        #[serde(rename = "application")]
        Application,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The device id.
        pub id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub owner: Option<String>,
        #[serde(rename = "ownerKind", default, skip_serializing_if = "Option::is_none")]
        pub owner_kind: Option<BodyOwnerKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub platform: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub model: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub os: Option<String>,
        /// The whole list, as on create.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub applications: Option<serde_json::Value>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors10;
}

/// The realm's hardware tokens (#1955)
pub mod get_hardware_tokens {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/hardware-tokens";
    pub const OPERATION_ID: &str = "getHardwareTokens";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryStatus {
        #[serde(rename = "")]
        Empty,
        #[serde(rename = "active")]
        Active,
        #[serde(rename = "lost")]
        Lost,
        #[serde(rename = "shared")]
        Shared,
        #[serde(rename = "duplicate")]
        Duplicate,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<QueryStatus>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200BlockCheckWhy {
        #[serde(rename = "")]
        Empty,
        #[serde(rename = "switched-off")]
        SwitchedOff,
        #[serde(rename = "behind")]
        Behind,
    }

    /// Whether the process that answered can tell which devices were reported lost
    /// or stolen on other nodes (#3147). `refusing` true: it cannot, and the realm
    /// is in product mode, so it refuses sign-ins and enrolments with a passkey,
    /// client certificate or imported code token. In development mode `refusing` is
    /// always false and `why` still says so. `why` is `switched-off` (its
    /// change-log pull is switched off in the scheduler), `behind` (no pull has
    /// completed for a minute) or empty. `lastHeardAt` is when it last read the
    /// others' changes, null where it does not coordinate.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200BlockCheck {
        pub refusing: bool,
        pub why: Answer200BlockCheckWhy,
        #[serde(rename = "lastHeardAt")]
        pub last_heard_at: Option<String>,
    }

    /// What the PIV enrolment form may issue here (#1955 P2).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Piv {
        /// The PIV slot profiles this realm's EST may issue (est.allowedProfiles).
        pub profiles: Vec<String>,
        /// Whether a PIV profile needs a YubiKey PIV attestation
        /// (piv.requireAttestation).
        #[serde(rename = "requireAttestation")]
        pub require_attestation: bool,
        /// Whether piv-key-management keys may be escrowed (piv.keyEscrow).
        #[serde(rename = "keyEscrow")]
        pub key_escrow: bool,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200EscrowedItem {
        /// The certificate's serial, lower-case hex: what `recoverEscrowedPivKey`
        /// names.
        #[serde(rename = "serialHex")]
        pub serial_hex: String,
        pub profile: String,
        pub subject: String,
        #[serde(rename = "notAfter")]
        pub not_after: String,
        #[serde(rename = "issuedAt")]
        pub issued_at: String,
        /// Whether the certificate was revoked; its escrowed key is still
        /// recoverable.
        pub revoked: bool,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SshCertificatesItem {
        /// The serial, lower-case hex: what `revokeUserSshCertificate` names.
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
        /// Whether verified hardware evidence covered the key.
        #[serde(rename = "hardwareBound")]
        pub hardware_bound: bool,
        /// `classical`, or `ssh-mldsa-65` for a certificate the ML-DSA authority
        /// signed.
        pub authority: String,
        pub revoked: bool,
        /// When it was revoked; empty for one that was not.
        #[serde(rename = "revokedAt")]
        pub revoked_at: String,
    }

    /// What `sameSerial` leaves out: empty for nothing, `more` where the serial
    /// number is on more records than were read, `unchecked` where the register
    /// could not be read just now.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200TokensItemSameSerialCheck {
        #[serde(rename = "")]
        Empty,
        #[serde(rename = "more")]
        More,
        #[serde(rename = "unchecked")]
        Unchecked,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TokensItemCredentialsItem {
        /// `fido`, `x509`, or since #1955 P4 `hotp` or `totp` (an imported OATH
        /// token), and since P5 `yubico-otp` (later `ssh`, `openpgp`).
        pub kind: String,
        /// The credential id, the certificate's serial in lower-case hex, or an
        /// imported OATH token's inventory key.
        #[serde(rename = "ref")]
        pub ref_: String,
        pub label: String,
        /// Who registered it, by username.
        pub holder: String,
        #[serde(rename = "addedAt")]
        pub added_at: String,
        /// The evidence source it was recorded from.
        pub source: String,
        /// Whether the evidence says its key is on a smart card.
        #[serde(rename = "smartCard")]
        pub smart_card: bool,
        /// Whether the lost-key act retired it.
        pub retired: bool,
        /// The signature algorithm recorded for it, when the door that wrote it
        /// named one (an ML-DSA passkey's COSE algorithm). Absent where the
        /// credential has none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub algorithm: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TokensItem {
        /// `<vendor>/<serial>`, what `reportHardwareTokenLost` names.
        pub key: String,
        pub vendor: String,
        pub serial: String,
        pub model: String,
        pub firmware: String,
        #[serde(rename = "formFactor")]
        pub form_factor: String,
        /// Who holds it, by username; empty for an entry since deleted.
        pub holder: String,
        /// Whether more than one person has a credential on it (#3168). In product
        /// mode, with `allowSharedDevices` off in the default passkey policy, such
        /// a device keeps working for them and takes no new holder.
        pub shared: bool,
        pub attested: bool,
        /// Where its serial came from: `fido-enterprise-attestation`,
        /// `piv-attestation`, `openpgp-attestation`, `vendor-import`,
        /// `pskc-import`, `yubiotp-import`, `ssh-security-key-attestation`.
        #[serde(rename = "evidenceSources")]
        pub evidence_sources: Vec<String>,
        /// `active` or `lost`.
        pub status: String,
        #[serde(rename = "lostAt")]
        pub lost_at: String,
        #[serde(rename = "lostBy")]
        pub lost_by: String,
        /// What was reported: `lost` or `stolen`; empty where nothing was (#3147).
        #[serde(rename = "lossReason")]
        pub loss_reason: String,
        /// Whether the device is refused in this realm now: reported lost or
        /// stolen, and not unblocked since.
        pub blocked: bool,
        /// When an administrator unblocked it, or empty.
        #[serde(rename = "unblockedAt")]
        pub unblocked_at: String,
        /// Who unblocked it, or empty.
        #[serde(rename = "unblockedBy")]
        pub unblocked_by: String,
        /// The reason they gave, or empty.
        #[serde(rename = "unblockReason")]
        pub unblock_reason: String,
        /// For a blocked token, the tokens in use that have the same serial number
        /// under another maker (#3182), by `key`. They are not blocked: two makers
        /// can use one number. If one is the same device, report it too.
        #[serde(rename = "sameSerial")]
        pub same_serial: Vec<String>,
        /// What `sameSerial` leaves out: empty for nothing, `more` where the serial
        /// number is on more records than were read, `unchecked` where the register
        /// could not be read just now.
        #[serde(rename = "sameSerialCheck")]
        pub same_serial_check: Answer200TokensItemSameSerialCheck,
        /// Whether the device may have a second record in this realm (#3195): the
        /// same serial number, and one of the two names no maker, or their makers'
        /// names are spellings of one. A few minutes pass before a new record says
        /// so.
        #[serde(rename = "possibleDuplicate")]
        pub possible_duplicate: bool,
        /// Those records, by `key`, for `mergeHardwareTokens`. Filled only in a
        /// list asked for with `status` `duplicate`.
        #[serde(rename = "duplicateOf")]
        pub duplicate_of: Vec<String>,
        /// Whether the record names the device's maker (#3195). One from a seed
        /// file that named none does not: name it with `nameHardwareTokenMaker`.
        #[serde(rename = "namesMaker")]
        pub names_maker: bool,
        #[serde(rename = "registeredAt")]
        pub registered_at: String,
        #[serde(rename = "updatedAt")]
        pub updated_at: String,
        pub credentials: Vec<Answer200TokensItemCredentialsItem>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Paging {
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
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub param: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub noun: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        /// Whether the process that answered can tell which devices were reported
        /// lost or stolen on other nodes (#3147). `refusing` true: it cannot, and
        /// the realm is in product mode, so it refuses sign-ins and enrolments with
        /// a passkey, client certificate or imported code token. In development
        /// mode `refusing` is always false and `why` still says so. `why` is
        /// `switched-off` (its change-log pull is switched off in the scheduler),
        /// `behind` (no pull has completed for a minute) or empty. `lastHeardAt` is
        /// when it last read the others' changes, null where it does not
        /// coordinate.
        #[serde(rename = "blockCheck")]
        pub block_check: Answer200BlockCheck,
        /// What the PIV enrolment form may issue here (#1955 P2).
        pub piv: Answer200Piv,
        /// The escrowed piv-key-management certificates of the person `q` names;
        /// empty for a serial, nobody, or no search.
        pub escrowed: Vec<Answer200EscrowedItem>,
        /// The SSH user certificates of the person `q` names that have not expired,
        /// revoked ones marked; empty for a serial, nobody, or no search.
        #[serde(rename = "sshCertificates")]
        pub ssh_certificates: Vec<Answer200SshCertificatesItem>,
        pub tokens: Vec<Answer200TokensItem>,
        pub paging: Answer200Paging,
        pub capped: bool,
        pub q: String,
        pub status: String,
    }
}

/// Assign an imported OATH token to a person (#1955)
pub mod assign_oath_token {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/hardware-tokens/assign-oath";
    pub const OPERATION_ID: &str = "assignOathToken";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The token, `<vendor>/<serial>/<key id>`.
        pub key: String,
        /// The person it is given to.
        pub username: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Token {
        /// `<vendor>/<serial>/<key id>`, what `assignOathToken` and
        /// `removeOathToken` name.
        pub key: String,
        /// `hotp` or `totp`.
        pub kind: String,
        pub vendor: String,
        /// The device serial the seed file's DeviceInfo names: what is printed on
        /// the token, and what a person claims it by.
        pub serial: String,
        pub model: String,
        /// The key's Id in the seed file.
        #[serde(rename = "keyId")]
        pub key_id: String,
        pub issuer: String,
        pub digits: i64,
        /// The HMAC: `SHA1`, `SHA256` or `SHA512`.
        pub algorithm: String,
        /// A TOTP token's time step in seconds; 0 for HOTP.
        pub period: i64,
        /// `unassigned`, `assigned` or `retired` (its hardware token was reported
        /// lost).
        pub status: String,
        /// Who it is assigned to, by username; empty while unassigned.
        pub holder: String,
        #[serde(rename = "importedAt")]
        pub imported_at: String,
        #[serde(rename = "importedBy")]
        pub imported_by: String,
        /// How the seed file protected it: `none`, `pre-shared` or `pbe`.
        pub protection: String,
        #[serde(rename = "assignedAt")]
        pub assigned_at: String,
        /// `api`, `console` or `claim` (the person took it on the portal).
        #[serde(rename = "assignedVia")]
        pub assigned_via: String,
        #[serde(rename = "retiredAt")]
        pub retired_at: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        pub token: Answer200Token,
    }
}

/// Assign an imported YubiKey OTP to a person (#1955)
pub mod assign_yubi_otp {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/hardware-tokens/assign-yubiotp";
    pub const OPERATION_ID: &str = "assignYubiOtp";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The token's serial.
        pub serial: String,
        /// The person it is given to.
        pub username: String,
        /// One OTP the key types, which is spent.
        pub otp: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Token {
        pub serial: String,
        #[serde(rename = "publicId")]
        pub public_id: String,
        pub holder: String,
        pub status: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        pub token: Answer200Token,
    }
}

/// Issue a PIV slot certificate to a person (#1955)
pub mod enrol_piv_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/hardware-tokens/enrol-piv";
    pub const OPERATION_ID: &str = "enrolPivCertificate";

    /// piv-auth, piv-sign, piv-key-management or piv-card-auth.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyProfile {
        #[serde(rename = "piv-auth")]
        PivAuth,
        #[serde(rename = "piv-sign")]
        PivSign,
        #[serde(rename = "piv-key-management")]
        PivKeyManagement,
        #[serde(rename = "piv-card-auth")]
        PivCardAuth,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person the certificate is for.
        pub username: String,
        /// piv-auth, piv-sign, piv-key-management or piv-card-auth.
        pub profile: BodyProfile,
        /// The PKCS#10 certificate request, PEM. A PEM `CERTIFICATE REQUEST` block
        /// (or base64 DER) holding a readable PKCS#10 request, as `ykman piv
        /// certificates request` writes it.
        pub csr: String,
        /// The slot's attestation certificate, PEM (ykman piv keys attest).
        #[serde(rename = "attestationCertificate", default, skip_serializing_if = "Option::is_none")]
        pub attestation_certificate: Option<String>,
        /// The f9 attestation certificate, PEM (ykman piv certificates export f9),
        /// and any intermediate after it.
        #[serde(rename = "attestationIssuer", default, skip_serializing_if = "Option::is_none")]
        pub attestation_issuer: Option<String>,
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
        /// The issued certificate's serial, lower-case hex.
        #[serde(rename = "serialHex")]
        pub serial_hex: String,
        pub profile: String,
        #[serde(rename = "certificatePem")]
        pub certificate_pem: String,
        #[serde(rename = "chainPem")]
        pub chain_pem: Vec<String>,
        /// Whether a YubiKey PIV attestation of the key verified.
        pub attested: bool,
        /// The hardware token the certificate was recorded on, or empty.
        pub token: String,
    }
}

/// A person's escrowed PIV key-management certificates (#1955)
pub mod get_escrowed_piv_keys {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/hardware-tokens/escrowed";
    pub const OPERATION_ID: &str = "getEscrowedPivKeys";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        pub username: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200EscrowedItem {
        /// The certificate's serial, lower-case hex: what `recoverEscrowedPivKey`
        /// names.
        #[serde(rename = "serialHex")]
        pub serial_hex: String,
        pub profile: String,
        pub subject: String,
        #[serde(rename = "notAfter")]
        pub not_after: String,
        #[serde(rename = "issuedAt")]
        pub issued_at: String,
        /// Whether the certificate was revoked; its escrowed key is still
        /// recoverable.
        pub revoked: bool,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub username: String,
        pub escrowed: Vec<Answer200EscrowedItem>,
    }
}

/// Import a vendor's PSKC seed file (#1955)
pub mod import_pskc_seed_file {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/hardware-tokens/import-pskc";
    pub const OPERATION_ID: &str = "importPskcSeedFile";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The seed file's XML text. Well-formed XML with no DOCTYPE or entity
        /// declarations: an RFC 6030 `KeyContainer` (version 1.0, namespace
        /// urn:ietf:params:xml:ns:keyprov:pskc) holding from 1 to 2000 `KeyPackage`
        /// elements.
        pub pskc: String,
        /// The pre-shared key (16, 24 or 32 octets), in hexadecimal or base64, for
        /// a file encrypted under one.
        #[serde(rename = "preSharedKey", default, skip_serializing_if = "Option::is_none")]
        pub pre_shared_key: Option<String>,
        /// The password, for a file protected by one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub password: Option<String>,
        /// The maker of the keys whose package names none (#3195). A key that names
        /// one keeps it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub manufacturer: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ImportedItem {
        /// `<vendor>/<serial>/<key id>`, what `assignOathToken` and
        /// `removeOathToken` name.
        pub key: String,
        /// `hotp` or `totp`.
        pub kind: String,
        pub vendor: String,
        /// The device serial the seed file's DeviceInfo names: what is printed on
        /// the token, and what a person claims it by.
        pub serial: String,
        pub model: String,
        /// The key's Id in the seed file.
        #[serde(rename = "keyId")]
        pub key_id: String,
        pub issuer: String,
        pub digits: i64,
        /// The HMAC: `SHA1`, `SHA256` or `SHA512`.
        pub algorithm: String,
        /// A TOTP token's time step in seconds; 0 for HOTP.
        pub period: i64,
        /// `unassigned`, `assigned` or `retired` (its hardware token was reported
        /// lost).
        pub status: String,
        /// Who it is assigned to, by username; empty while unassigned.
        pub holder: String,
        #[serde(rename = "importedAt")]
        pub imported_at: String,
        #[serde(rename = "importedBy")]
        pub imported_by: String,
        /// How the seed file protected it: `none`, `pre-shared` or `pbe`.
        pub protection: String,
        #[serde(rename = "assignedAt")]
        pub assigned_at: String,
        /// `api`, `console` or `claim` (the person took it on the portal).
        #[serde(rename = "assignedVia")]
        pub assigned_via: String,
        #[serde(rename = "retiredAt")]
        pub retired_at: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SkippedItem {
        /// The key package's place in the file, from 0.
        pub index: i64,
        pub serial: String,
        #[serde(rename = "keyId")]
        pub key_id: String,
        /// Why it was not imported, in English.
        pub why: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        /// The imported tokens with no maker, by `key` (#3195).
        #[serde(rename = "noMaker")]
        pub no_maker: Vec<String>,
        /// `none`, `pre-shared` or `pbe`.
        pub protection: String,
        pub imported: Vec<Answer200ImportedItem>,
        pub skipped: Vec<Answer200SkippedItem>,
    }
}

/// Import a YubiKey OTP CSV (#1955)
pub mod import_yubi_otp_csv {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/hardware-tokens/import-yubiotp";
    pub const OPERATION_ID: &str = "importYubiOtpCsv";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The CSV text. Columns are serial, modhex public id, hexadecimal private
        /// id and hexadecimal AES key.
        pub csv: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ImportedItem {
        pub serial: String,
        #[serde(rename = "publicId")]
        pub public_id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SkippedItem {
        pub serial: String,
        pub why: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        pub imported: Vec<Answer200ImportedItem>,
        pub skipped: Vec<Answer200SkippedItem>,
    }
}

/// Issue an SSH user certificate to a person (#2071)
pub mod issue_user_ssh_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/hardware-tokens/issue-ssh";
    pub const OPERATION_ID: &str = "issueUserSshCertificate";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum BodyPrincipals {
        V1(Vec<String>),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person the certificate is issued to.
        pub username: String,
        /// One OpenSSH public key line; certificate keys and authorized-key options
        /// are not accepted. Exactly one line of an OpenSSH public key of a
        /// supported type (`<type> <base64> [comment]`, the first word matching the
        /// key's own type); an OpenSSH certificate, or a key with authorized-keys
        /// options, is refused.
        #[serde(rename = "publicKey")]
        pub public_key: String,
        /// The principals: a list, or the console's text separated by commas. Each
        /// must be the person's uid or a group of theirs that
        /// pki.sshGroupPrincipals names; none is their uid.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub principals: Option<BodyPrincipals>,
        /// Certificate lifetime in seconds, or the console's text of one; empty or
        /// absent is pki.sshSoftwareLifetimeSeconds. At most that for an ordinary
        /// key, and pki.sshHardwareLifetimeSeconds with verified hardware evidence.
        #[serde(rename = "lifetimeS", default, skip_serializing_if = "Option::is_none")]
        pub lifetime_s: Option<sts_model_base::unions::IntegerOrString>,
        /// Base64 of the OpenSSH security-key attestation file (`ssh-keygen -O
        /// write-attestation=`), for an `sk-*` key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attestation: Option<String>,
        /// Base64 of the challenge ssh-keygen was given (`-O challenge=`), which
        /// the attestation signed; required with `attestation`.
        #[serde(rename = "attestationChallenge", default, skip_serializing_if = "Option::is_none")]
        pub attestation_challenge: Option<String>,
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
        /// Who it was issued to.
        pub username: String,
        /// The OpenSSH user certificate, in authorized-key format.
        pub certificate: String,
        /// The serial, lower-case hex: what `revokeUserSshCertificate` names.
        #[serde(rename = "serialHex")]
        pub serial_hex: String,
        /// Seconds since the epoch.
        #[serde(rename = "validAfter")]
        pub valid_after: i64,
        /// Seconds since the epoch.
        #[serde(rename = "validBefore")]
        pub valid_before: i64,
        /// Whether verified hardware evidence covered the key.
        #[serde(rename = "hardwareBound")]
        pub hardware_bound: bool,
        /// The ML-DSA certificate issued beside the classical one, where
        /// pki.sshUserCaPqcAlongsideClassical is on.
        #[serde(rename = "pqcCertificate", default, skip_serializing_if = "Option::is_none")]
        pub pqc_certificate: Option<String>,
        #[serde(rename = "pqcSerialHex", default, skip_serializing_if = "Option::is_none")]
        pub pqc_serial_hex: Option<String>,
    }
}

/// Report a hardware token lost or stolen (#1955, #3147)
pub mod report_hardware_token_lost {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/hardware-tokens/lost";
    pub const OPERATION_ID: &str = "reportHardwareTokenLost";

    /// What happened to it; `lost` where none is given.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyReason {
        #[serde(rename = "lost")]
        Lost,
        #[serde(rename = "stolen")]
        Stolen,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The token: its `<vendor>/<serial>`, or the `key` the PSKC import
        /// answered for an OATH token on it (`<vendor>/<serial>/<key id>`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        /// What happened to it; `lost` where none is given.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reason: Option<BodyReason>,
        /// With `credentialId` and no `key`: whose passkey it is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        /// A passkey whose device gave no serial, by its credential id (base64url).
        #[serde(rename = "credentialId", default, skip_serializing_if = "Option::is_none")]
        pub credential_id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    /// What `sameSerial` leaves out: empty for nothing, `more` where the serial
    /// number is on more records than were read, `unchecked` where the register
    /// could not be read just now.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200TokenSameSerialCheck {
        #[serde(rename = "")]
        Empty,
        #[serde(rename = "more")]
        More,
        #[serde(rename = "unchecked")]
        Unchecked,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TokenCredentialsItem {
        /// `fido`, `x509`, or since #1955 P4 `hotp` or `totp` (an imported OATH
        /// token), and since P5 `yubico-otp` (later `ssh`, `openpgp`).
        pub kind: String,
        /// The credential id, the certificate's serial in lower-case hex, or an
        /// imported OATH token's inventory key.
        #[serde(rename = "ref")]
        pub ref_: String,
        pub label: String,
        /// Who registered it, by username.
        pub holder: String,
        #[serde(rename = "addedAt")]
        pub added_at: String,
        /// The evidence source it was recorded from.
        pub source: String,
        /// Whether the evidence says its key is on a smart card.
        #[serde(rename = "smartCard")]
        pub smart_card: bool,
        /// Whether the lost-key act retired it.
        pub retired: bool,
        /// The signature algorithm recorded for it, when the door that wrote it
        /// named one (an ML-DSA passkey's COSE algorithm). Absent where the
        /// credential has none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub algorithm: Option<String>,
    }

    /// The token as it now is. For a passkey whose device gave no serial, the same
    /// members with `key`, `vendor` and `serial` empty: the passkey is refused
    /// while `blocked` is true, and a new one made on that device cannot be
    /// recognized. `blocked` is false where too many such passkeys of one person
    /// were reported in a year: the passkey is removed, and its key is not refused
    /// (#3147).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Token {
        /// `<vendor>/<serial>`, what `reportHardwareTokenLost` names.
        pub key: String,
        pub vendor: String,
        pub serial: String,
        pub model: String,
        pub firmware: String,
        #[serde(rename = "formFactor")]
        pub form_factor: String,
        /// Who holds it, by username; empty for an entry since deleted.
        pub holder: String,
        /// Whether more than one person has a credential on it (#3168). In product
        /// mode, with `allowSharedDevices` off in the default passkey policy, such
        /// a device keeps working for them and takes no new holder.
        pub shared: bool,
        pub attested: bool,
        /// Where its serial came from: `fido-enterprise-attestation`,
        /// `piv-attestation`, `openpgp-attestation`, `vendor-import`,
        /// `pskc-import`, `yubiotp-import`, `ssh-security-key-attestation`.
        #[serde(rename = "evidenceSources")]
        pub evidence_sources: Vec<String>,
        /// `active` or `lost`.
        pub status: String,
        #[serde(rename = "lostAt")]
        pub lost_at: String,
        #[serde(rename = "lostBy")]
        pub lost_by: String,
        /// What was reported: `lost` or `stolen`; empty where nothing was (#3147).
        #[serde(rename = "lossReason")]
        pub loss_reason: String,
        /// Whether the device is refused in this realm now: reported lost or
        /// stolen, and not unblocked since.
        pub blocked: bool,
        /// When an administrator unblocked it, or empty.
        #[serde(rename = "unblockedAt")]
        pub unblocked_at: String,
        /// Who unblocked it, or empty.
        #[serde(rename = "unblockedBy")]
        pub unblocked_by: String,
        /// The reason they gave, or empty.
        #[serde(rename = "unblockReason")]
        pub unblock_reason: String,
        /// For a blocked token, the tokens in use that have the same serial number
        /// under another maker (#3182), by `key`. They are not blocked: two makers
        /// can use one number. If one is the same device, report it too.
        #[serde(rename = "sameSerial")]
        pub same_serial: Vec<String>,
        /// What `sameSerial` leaves out: empty for nothing, `more` where the serial
        /// number is on more records than were read, `unchecked` where the register
        /// could not be read just now.
        #[serde(rename = "sameSerialCheck")]
        pub same_serial_check: Answer200TokenSameSerialCheck,
        /// Whether the device may have a second record in this realm (#3195): the
        /// same serial number, and one of the two names no maker, or their makers'
        /// names are spellings of one. A few minutes pass before a new record says
        /// so.
        #[serde(rename = "possibleDuplicate")]
        pub possible_duplicate: bool,
        /// Those records, by `key`, for `mergeHardwareTokens`. Filled only in a
        /// list asked for with `status` `duplicate`.
        #[serde(rename = "duplicateOf")]
        pub duplicate_of: Vec<String>,
        /// Whether the record names the device's maker (#3195). One from a seed
        /// file that named none does not: name it with `nameHardwareTokenMaker`.
        #[serde(rename = "namesMaker")]
        pub names_maker: bool,
        #[serde(rename = "registeredAt")]
        pub registered_at: String,
        #[serde(rename = "updatedAt")]
        pub updated_at: String,
        pub credentials: Vec<Answer200TokenCredentialsItem>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RetiredItem {
        pub kind: String,
        #[serde(rename = "ref")]
        pub ref_: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ok: Option<bool>,
        /// Why it was not retired, in English; empty where it was.
        pub why: String,
        #[serde(rename = "sessionsEnded", default, skip_serializing_if = "Option::is_none")]
        pub sessions_ended: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200NotRetiredItem {
        pub kind: String,
        #[serde(rename = "ref")]
        pub ref_: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ok: Option<bool>,
        /// Why it was not retired, in English; empty where it was.
        pub why: String,
        #[serde(rename = "sessionsEnded", default, skip_serializing_if = "Option::is_none")]
        pub sessions_ended: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        /// The token as it now is. For a passkey whose device gave no serial, the
        /// same members with `key`, `vendor` and `serial` empty: the passkey is
        /// refused while `blocked` is true, and a new one made on that device
        /// cannot be recognized. `blocked` is false where too many such passkeys of
        /// one person were reported in a year: the passkey is removed, and its key
        /// is not refused (#3147).
        pub token: Answer200Token,
        pub retired: Vec<Answer200RetiredItem>,
        #[serde(rename = "notRetired")]
        pub not_retired: Vec<Answer200NotRetiredItem>,
    }
}

/// Merge two records of one hardware token (#3195)
pub mod merge_hardware_tokens {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/hardware-tokens/merge";
    pub const OPERATION_ID: &str = "mergeHardwareTokens";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The record that stays, `<vendor>/<serial>`.
        pub key: String,
        /// The record that is merged into it and removed.
        pub duplicate: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    /// What `sameSerial` leaves out: empty for nothing, `more` where the serial
    /// number is on more records than were read, `unchecked` where the register
    /// could not be read just now.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200TokenSameSerialCheck {
        #[serde(rename = "")]
        Empty,
        #[serde(rename = "more")]
        More,
        #[serde(rename = "unchecked")]
        Unchecked,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TokenCredentialsItem {
        /// `fido`, `x509`, or since #1955 P4 `hotp` or `totp` (an imported OATH
        /// token), and since P5 `yubico-otp` (later `ssh`, `openpgp`).
        pub kind: String,
        /// The credential id, the certificate's serial in lower-case hex, or an
        /// imported OATH token's inventory key.
        #[serde(rename = "ref")]
        pub ref_: String,
        pub label: String,
        /// Who registered it, by username.
        pub holder: String,
        #[serde(rename = "addedAt")]
        pub added_at: String,
        /// The evidence source it was recorded from.
        pub source: String,
        /// Whether the evidence says its key is on a smart card.
        #[serde(rename = "smartCard")]
        pub smart_card: bool,
        /// Whether the lost-key act retired it.
        pub retired: bool,
        /// The signature algorithm recorded for it, when the door that wrote it
        /// named one (an ML-DSA passkey's COSE algorithm). Absent where the
        /// credential has none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub algorithm: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Token {
        /// `<vendor>/<serial>`, what `reportHardwareTokenLost` names.
        pub key: String,
        pub vendor: String,
        pub serial: String,
        pub model: String,
        pub firmware: String,
        #[serde(rename = "formFactor")]
        pub form_factor: String,
        /// Who holds it, by username; empty for an entry since deleted.
        pub holder: String,
        /// Whether more than one person has a credential on it (#3168). In product
        /// mode, with `allowSharedDevices` off in the default passkey policy, such
        /// a device keeps working for them and takes no new holder.
        pub shared: bool,
        pub attested: bool,
        /// Where its serial came from: `fido-enterprise-attestation`,
        /// `piv-attestation`, `openpgp-attestation`, `vendor-import`,
        /// `pskc-import`, `yubiotp-import`, `ssh-security-key-attestation`.
        #[serde(rename = "evidenceSources")]
        pub evidence_sources: Vec<String>,
        /// `active` or `lost`.
        pub status: String,
        #[serde(rename = "lostAt")]
        pub lost_at: String,
        #[serde(rename = "lostBy")]
        pub lost_by: String,
        /// What was reported: `lost` or `stolen`; empty where nothing was (#3147).
        #[serde(rename = "lossReason")]
        pub loss_reason: String,
        /// Whether the device is refused in this realm now: reported lost or
        /// stolen, and not unblocked since.
        pub blocked: bool,
        /// When an administrator unblocked it, or empty.
        #[serde(rename = "unblockedAt")]
        pub unblocked_at: String,
        /// Who unblocked it, or empty.
        #[serde(rename = "unblockedBy")]
        pub unblocked_by: String,
        /// The reason they gave, or empty.
        #[serde(rename = "unblockReason")]
        pub unblock_reason: String,
        /// For a blocked token, the tokens in use that have the same serial number
        /// under another maker (#3182), by `key`. They are not blocked: two makers
        /// can use one number. If one is the same device, report it too.
        #[serde(rename = "sameSerial")]
        pub same_serial: Vec<String>,
        /// What `sameSerial` leaves out: empty for nothing, `more` where the serial
        /// number is on more records than were read, `unchecked` where the register
        /// could not be read just now.
        #[serde(rename = "sameSerialCheck")]
        pub same_serial_check: Answer200TokenSameSerialCheck,
        /// Whether the device may have a second record in this realm (#3195): the
        /// same serial number, and one of the two names no maker, or their makers'
        /// names are spellings of one. A few minutes pass before a new record says
        /// so.
        #[serde(rename = "possibleDuplicate")]
        pub possible_duplicate: bool,
        /// Those records, by `key`, for `mergeHardwareTokens`. Filled only in a
        /// list asked for with `status` `duplicate`.
        #[serde(rename = "duplicateOf")]
        pub duplicate_of: Vec<String>,
        /// Whether the record names the device's maker (#3195). One from a seed
        /// file that named none does not: name it with `nameHardwareTokenMaker`.
        #[serde(rename = "namesMaker")]
        pub names_maker: bool,
        #[serde(rename = "registeredAt")]
        pub registered_at: String,
        #[serde(rename = "updatedAt")]
        pub updated_at: String,
        pub credentials: Vec<Answer200TokenCredentialsItem>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RetiredItem {
        pub kind: String,
        #[serde(rename = "ref")]
        pub ref_: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ok: Option<bool>,
        /// Why it was not retired, in English; empty where it was.
        pub why: String,
        #[serde(rename = "sessionsEnded", default, skip_serializing_if = "Option::is_none")]
        pub sessions_ended: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200NotRetiredItem {
        pub kind: String,
        #[serde(rename = "ref")]
        pub ref_: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ok: Option<bool>,
        /// Why it was not retired, in English; empty where it was.
        pub why: String,
        #[serde(rename = "sessionsEnded", default, skip_serializing_if = "Option::is_none")]
        pub sessions_ended: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        pub token: Answer200Token,
        /// The credentials retired because the device was reported lost under the
        /// other record.
        pub retired: Vec<Answer200RetiredItem>,
        /// The ones that could not be retired: each is still live.
        #[serde(rename = "notRetired")]
        pub not_retired: Vec<Answer200NotRetiredItem>,
    }
}

/// Name the maker of a hardware token (#3195)
pub mod name_hardware_token_maker {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/hardware-tokens/name-maker";
    pub const OPERATION_ID: &str = "nameHardwareTokenMaker";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The token, `unknown/<serial>`.
        pub key: String,
        /// The maker's name.
        pub manufacturer: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    /// What `sameSerial` leaves out: empty for nothing, `more` where the serial
    /// number is on more records than were read, `unchecked` where the register
    /// could not be read just now.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200TokenSameSerialCheck {
        #[serde(rename = "")]
        Empty,
        #[serde(rename = "more")]
        More,
        #[serde(rename = "unchecked")]
        Unchecked,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TokenCredentialsItem {
        /// `fido`, `x509`, or since #1955 P4 `hotp` or `totp` (an imported OATH
        /// token), and since P5 `yubico-otp` (later `ssh`, `openpgp`).
        pub kind: String,
        /// The credential id, the certificate's serial in lower-case hex, or an
        /// imported OATH token's inventory key.
        #[serde(rename = "ref")]
        pub ref_: String,
        pub label: String,
        /// Who registered it, by username.
        pub holder: String,
        #[serde(rename = "addedAt")]
        pub added_at: String,
        /// The evidence source it was recorded from.
        pub source: String,
        /// Whether the evidence says its key is on a smart card.
        #[serde(rename = "smartCard")]
        pub smart_card: bool,
        /// Whether the lost-key act retired it.
        pub retired: bool,
        /// The signature algorithm recorded for it, when the door that wrote it
        /// named one (an ML-DSA passkey's COSE algorithm). Absent where the
        /// credential has none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub algorithm: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Token {
        /// `<vendor>/<serial>`, what `reportHardwareTokenLost` names.
        pub key: String,
        pub vendor: String,
        pub serial: String,
        pub model: String,
        pub firmware: String,
        #[serde(rename = "formFactor")]
        pub form_factor: String,
        /// Who holds it, by username; empty for an entry since deleted.
        pub holder: String,
        /// Whether more than one person has a credential on it (#3168). In product
        /// mode, with `allowSharedDevices` off in the default passkey policy, such
        /// a device keeps working for them and takes no new holder.
        pub shared: bool,
        pub attested: bool,
        /// Where its serial came from: `fido-enterprise-attestation`,
        /// `piv-attestation`, `openpgp-attestation`, `vendor-import`,
        /// `pskc-import`, `yubiotp-import`, `ssh-security-key-attestation`.
        #[serde(rename = "evidenceSources")]
        pub evidence_sources: Vec<String>,
        /// `active` or `lost`.
        pub status: String,
        #[serde(rename = "lostAt")]
        pub lost_at: String,
        #[serde(rename = "lostBy")]
        pub lost_by: String,
        /// What was reported: `lost` or `stolen`; empty where nothing was (#3147).
        #[serde(rename = "lossReason")]
        pub loss_reason: String,
        /// Whether the device is refused in this realm now: reported lost or
        /// stolen, and not unblocked since.
        pub blocked: bool,
        /// When an administrator unblocked it, or empty.
        #[serde(rename = "unblockedAt")]
        pub unblocked_at: String,
        /// Who unblocked it, or empty.
        #[serde(rename = "unblockedBy")]
        pub unblocked_by: String,
        /// The reason they gave, or empty.
        #[serde(rename = "unblockReason")]
        pub unblock_reason: String,
        /// For a blocked token, the tokens in use that have the same serial number
        /// under another maker (#3182), by `key`. They are not blocked: two makers
        /// can use one number. If one is the same device, report it too.
        #[serde(rename = "sameSerial")]
        pub same_serial: Vec<String>,
        /// What `sameSerial` leaves out: empty for nothing, `more` where the serial
        /// number is on more records than were read, `unchecked` where the register
        /// could not be read just now.
        #[serde(rename = "sameSerialCheck")]
        pub same_serial_check: Answer200TokenSameSerialCheck,
        /// Whether the device may have a second record in this realm (#3195): the
        /// same serial number, and one of the two names no maker, or their makers'
        /// names are spellings of one. A few minutes pass before a new record says
        /// so.
        #[serde(rename = "possibleDuplicate")]
        pub possible_duplicate: bool,
        /// Those records, by `key`, for `mergeHardwareTokens`. Filled only in a
        /// list asked for with `status` `duplicate`.
        #[serde(rename = "duplicateOf")]
        pub duplicate_of: Vec<String>,
        /// Whether the record names the device's maker (#3195). One from a seed
        /// file that named none does not: name it with `nameHardwareTokenMaker`.
        #[serde(rename = "namesMaker")]
        pub names_maker: bool,
        #[serde(rename = "registeredAt")]
        pub registered_at: String,
        #[serde(rename = "updatedAt")]
        pub updated_at: String,
        pub credentials: Vec<Answer200TokenCredentialsItem>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        pub token: Answer200Token,
    }
}

/// Name the maker of an imported OATH token (#3195)
pub mod name_oath_token_maker {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/hardware-tokens/name-oath-maker";
    pub const OPERATION_ID: &str = "nameOathTokenMaker";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The token, `unknown/<serial>/<key id>`.
        pub key: String,
        /// The maker's name.
        pub manufacturer: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Token {
        /// `<vendor>/<serial>/<key id>`, what `assignOathToken` and
        /// `removeOathToken` name.
        pub key: String,
        /// `hotp` or `totp`.
        pub kind: String,
        pub vendor: String,
        /// The device serial the seed file's DeviceInfo names: what is printed on
        /// the token, and what a person claims it by.
        pub serial: String,
        pub model: String,
        /// The key's Id in the seed file.
        #[serde(rename = "keyId")]
        pub key_id: String,
        pub issuer: String,
        pub digits: i64,
        /// The HMAC: `SHA1`, `SHA256` or `SHA512`.
        pub algorithm: String,
        /// A TOTP token's time step in seconds; 0 for HOTP.
        pub period: i64,
        /// `unassigned`, `assigned` or `retired` (its hardware token was reported
        /// lost).
        pub status: String,
        /// Who it is assigned to, by username; empty while unassigned.
        pub holder: String,
        #[serde(rename = "importedAt")]
        pub imported_at: String,
        #[serde(rename = "importedBy")]
        pub imported_by: String,
        /// How the seed file protected it: `none`, `pre-shared` or `pbe`.
        pub protection: String,
        #[serde(rename = "assignedAt")]
        pub assigned_at: String,
        /// `api`, `console` or `claim` (the person took it on the portal).
        #[serde(rename = "assignedVia")]
        pub assigned_via: String,
        #[serde(rename = "retiredAt")]
        pub retired_at: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        pub token: Answer200Token,
    }
}

/// The realm's imported OATH tokens (#1955)
pub mod get_oath_tokens {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/hardware-tokens/oath";
    pub const OPERATION_ID: &str = "getOathTokens";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryStatus {
        #[serde(rename = "")]
        Empty,
        #[serde(rename = "unassigned")]
        Unassigned,
        #[serde(rename = "assigned")]
        Assigned,
        #[serde(rename = "retired")]
        Retired,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<QueryStatus>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TokensItem {
        /// `<vendor>/<serial>/<key id>`, what `assignOathToken` and
        /// `removeOathToken` name.
        pub key: String,
        /// `hotp` or `totp`.
        pub kind: String,
        pub vendor: String,
        /// The device serial the seed file's DeviceInfo names: what is printed on
        /// the token, and what a person claims it by.
        pub serial: String,
        pub model: String,
        /// The key's Id in the seed file.
        #[serde(rename = "keyId")]
        pub key_id: String,
        pub issuer: String,
        pub digits: i64,
        /// The HMAC: `SHA1`, `SHA256` or `SHA512`.
        pub algorithm: String,
        /// A TOTP token's time step in seconds; 0 for HOTP.
        pub period: i64,
        /// `unassigned`, `assigned` or `retired` (its hardware token was reported
        /// lost).
        pub status: String,
        /// Who it is assigned to, by username; empty while unassigned.
        pub holder: String,
        #[serde(rename = "importedAt")]
        pub imported_at: String,
        #[serde(rename = "importedBy")]
        pub imported_by: String,
        /// How the seed file protected it: `none`, `pre-shared` or `pbe`.
        pub protection: String,
        #[serde(rename = "assignedAt")]
        pub assigned_at: String,
        /// `api`, `console` or `claim` (the person took it on the portal).
        #[serde(rename = "assignedVia")]
        pub assigned_via: String,
        #[serde(rename = "retiredAt")]
        pub retired_at: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Paging {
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
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub param: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub noun: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub tokens: Vec<Answer200TokensItem>,
        pub paging: Answer200Paging,
        pub capped: bool,
        pub q: String,
        pub status: String,
    }
}

/// Recover a person's escrowed PIV key-management key (#1955)
pub mod recover_escrowed_piv_key {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/hardware-tokens/recover-key";
    pub const OPERATION_ID: &str = "recoverEscrowedPivKey";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person whose key it is.
        pub username: String,
        /// The escrowed certificate's serial, hex.
        pub serial: String,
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
        #[serde(rename = "serialHex")]
        pub serial_hex: String,
        /// The escrowed private key, PEM.
        #[serde(rename = "privateKeyPem")]
        pub private_key_pem: String,
        #[serde(rename = "certificatePem")]
        pub certificate_pem: String,
        #[serde(rename = "chainPem")]
        pub chain_pem: Vec<String>,
    }
}

/// Remove an unassigned OATH token from the inventory (#1955)
pub mod remove_oath_token {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/hardware-tokens/remove-oath";
    pub const OPERATION_ID: &str = "removeOathToken";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The token, `<vendor>/<serial>/<key id>`.
        pub key: String,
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
        pub key: String,
    }
}

/// Remove an unassigned YubiKey OTP from the inventory (#1955)
pub mod remove_yubi_otp {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/hardware-tokens/remove-yubiotp";
    pub const OPERATION_ID: &str = "removeYubiOtp";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The token's serial.
        pub serial: String,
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
        pub serial: String,
    }
}

/// Revoke a person's SSH user certificate
pub mod revoke_user_ssh_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/hardware-tokens/revoke-ssh";
    pub const OPERATION_ID: &str = "revokeUserSshCertificate";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person whose certificate it is.
        pub username: String,
        /// The certificate's serial, hex.
        pub serial: String,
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
        #[serde(rename = "serialHex")]
        pub serial_hex: String,
    }
}

/// A person's SSH user certificates
pub mod get_user_ssh_certificates {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/hardware-tokens/ssh-certificates";
    pub const OPERATION_ID: &str = "getUserSshCertificates";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        pub username: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200CertificatesItem {
        /// The serial, lower-case hex: what `revokeUserSshCertificate` names.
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
        /// Whether verified hardware evidence covered the key.
        #[serde(rename = "hardwareBound")]
        pub hardware_bound: bool,
        /// `classical`, or `ssh-mldsa-65` for a certificate the ML-DSA authority
        /// signed.
        pub authority: String,
        pub revoked: bool,
        /// When it was revoked; empty for one that was not.
        #[serde(rename = "revokedAt")]
        pub revoked_at: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub username: String,
        pub certificates: Vec<Answer200CertificatesItem>,
    }
}

/// Unblock a recovered hardware token (#3147)
pub mod unblock_hardware_token {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/hardware-tokens/unblock";
    pub const OPERATION_ID: &str = "unblockHardwareToken";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The token: its `<vendor>/<serial>`, or the `key` the PSKC import
        /// answered for an OATH token on it (`<vendor>/<serial>/<key id>`).
        pub key: String,
        /// Why it is unblocked.
        pub reason: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    /// What `sameSerial` leaves out: empty for nothing, `more` where the serial
    /// number is on more records than were read, `unchecked` where the register
    /// could not be read just now.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum Answer200TokenSameSerialCheck {
        #[serde(rename = "")]
        Empty,
        #[serde(rename = "more")]
        More,
        #[serde(rename = "unchecked")]
        Unchecked,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TokenCredentialsItem {
        /// `fido`, `x509`, or since #1955 P4 `hotp` or `totp` (an imported OATH
        /// token), and since P5 `yubico-otp` (later `ssh`, `openpgp`).
        pub kind: String,
        /// The credential id, the certificate's serial in lower-case hex, or an
        /// imported OATH token's inventory key.
        #[serde(rename = "ref")]
        pub ref_: String,
        pub label: String,
        /// Who registered it, by username.
        pub holder: String,
        #[serde(rename = "addedAt")]
        pub added_at: String,
        /// The evidence source it was recorded from.
        pub source: String,
        /// Whether the evidence says its key is on a smart card.
        #[serde(rename = "smartCard")]
        pub smart_card: bool,
        /// Whether the lost-key act retired it.
        pub retired: bool,
        /// The signature algorithm recorded for it, when the door that wrote it
        /// named one (an ML-DSA passkey's COSE algorithm). Absent where the
        /// credential has none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub algorithm: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Token {
        /// `<vendor>/<serial>`, what `reportHardwareTokenLost` names.
        pub key: String,
        pub vendor: String,
        pub serial: String,
        pub model: String,
        pub firmware: String,
        #[serde(rename = "formFactor")]
        pub form_factor: String,
        /// Who holds it, by username; empty for an entry since deleted.
        pub holder: String,
        /// Whether more than one person has a credential on it (#3168). In product
        /// mode, with `allowSharedDevices` off in the default passkey policy, such
        /// a device keeps working for them and takes no new holder.
        pub shared: bool,
        pub attested: bool,
        /// Where its serial came from: `fido-enterprise-attestation`,
        /// `piv-attestation`, `openpgp-attestation`, `vendor-import`,
        /// `pskc-import`, `yubiotp-import`, `ssh-security-key-attestation`.
        #[serde(rename = "evidenceSources")]
        pub evidence_sources: Vec<String>,
        /// `active` or `lost`.
        pub status: String,
        #[serde(rename = "lostAt")]
        pub lost_at: String,
        #[serde(rename = "lostBy")]
        pub lost_by: String,
        /// What was reported: `lost` or `stolen`; empty where nothing was (#3147).
        #[serde(rename = "lossReason")]
        pub loss_reason: String,
        /// Whether the device is refused in this realm now: reported lost or
        /// stolen, and not unblocked since.
        pub blocked: bool,
        /// When an administrator unblocked it, or empty.
        #[serde(rename = "unblockedAt")]
        pub unblocked_at: String,
        /// Who unblocked it, or empty.
        #[serde(rename = "unblockedBy")]
        pub unblocked_by: String,
        /// The reason they gave, or empty.
        #[serde(rename = "unblockReason")]
        pub unblock_reason: String,
        /// For a blocked token, the tokens in use that have the same serial number
        /// under another maker (#3182), by `key`. They are not blocked: two makers
        /// can use one number. If one is the same device, report it too.
        #[serde(rename = "sameSerial")]
        pub same_serial: Vec<String>,
        /// What `sameSerial` leaves out: empty for nothing, `more` where the serial
        /// number is on more records than were read, `unchecked` where the register
        /// could not be read just now.
        #[serde(rename = "sameSerialCheck")]
        pub same_serial_check: Answer200TokenSameSerialCheck,
        /// Whether the device may have a second record in this realm (#3195): the
        /// same serial number, and one of the two names no maker, or their makers'
        /// names are spellings of one. A few minutes pass before a new record says
        /// so.
        #[serde(rename = "possibleDuplicate")]
        pub possible_duplicate: bool,
        /// Those records, by `key`, for `mergeHardwareTokens`. Filled only in a
        /// list asked for with `status` `duplicate`.
        #[serde(rename = "duplicateOf")]
        pub duplicate_of: Vec<String>,
        /// Whether the record names the device's maker (#3195). One from a seed
        /// file that named none does not: name it with `nameHardwareTokenMaker`.
        #[serde(rename = "namesMaker")]
        pub names_maker: bool,
        #[serde(rename = "registeredAt")]
        pub registered_at: String,
        #[serde(rename = "updatedAt")]
        pub updated_at: String,
        pub credentials: Vec<Answer200TokenCredentialsItem>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        pub token: Answer200Token,
    }
}

/// Create a YK-VAL client (#1955)
pub mod add_ykval_client {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/hardware-tokens/ykval-client-add";
    pub const OPERATION_ID: &str = "addYkvalClient";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The client id, 1 to 16 digits.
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
        pub message: String,
        pub id: String,
        /// The HMAC-SHA1 key, base64, shown once.
        pub key: String,
    }
}

/// Remove a YK-VAL client (#1955)
pub mod remove_ykval_client {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/hardware-tokens/ykval-client-remove";
    pub const OPERATION_ID: &str = "removeYkvalClient";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The client id.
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
        pub message: String,
        pub id: String,
    }
}

/// The realm's imported YubiKey OTPs (#2071)
pub mod get_yubi_otp_tokens {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/hardware-tokens/yubiotp";
    pub const OPERATION_ID: &str = "getYubiOtpTokens";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryStatus {
        #[serde(rename = "")]
        Empty,
        #[serde(rename = "unassigned")]
        Unassigned,
        #[serde(rename = "assigned")]
        Assigned,
        #[serde(rename = "retired")]
        Retired,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<QueryStatus>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200TokensItem {
        /// The serial printed on the YubiKey: what `assignYubiOtp` and
        /// `removeYubiOtp` name.
        pub serial: String,
        /// The modhex public identity the key types first.
        #[serde(rename = "publicId")]
        pub public_id: String,
        /// `unassigned`, `assigned` or `retired` (its hardware token was reported
        /// lost, or its holder gave it up).
        pub status: String,
        /// Who it is assigned to, by username; empty while unassigned.
        pub holder: String,
        #[serde(rename = "importedAt")]
        pub imported_at: String,
        #[serde(rename = "assignedAt")]
        pub assigned_at: String,
        #[serde(rename = "retiredAt")]
        pub retired_at: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Paging {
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
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub param: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub noun: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub tokens: Vec<Answer200TokensItem>,
        pub paging: Answer200Paging,
        pub capped: bool,
        pub q: String,
        pub status: String,
    }
}

/// One person's OpenPGP key and mail encryption (#1955)
pub mod get_open_pgp_keys {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/openpgp";
    pub const OPERATION_ID: &str = "getOpenPgpKeys";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PersonKeyAttestedKeysItem {
        pub fingerprint: String,
        pub slot: String,
        #[serde(rename = "touchPolicy")]
        pub touch_policy: String,
    }

    /// What a YubiKey's verified attestation said of an OpenPGP key (#3148).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PersonKeyAttested {
        /// The device's serial number, as in the hardware token register.
        pub serial: String,
        /// Its firmware version; empty when not stated.
        pub firmware: String,
        /// Its form factor; empty when not stated.
        #[serde(rename = "formFactor")]
        pub form_factor: String,
        /// Whether every key of it that signs or is encrypted to was attested.
        pub whole: bool,
        /// The attested keys: the fingerprint, the device's slot (`SIG`, `DEC` or
        /// `AUT`) and its touch policy (`never`, `cached` or `always`).
        pub keys: Vec<Answer200PersonKeyAttestedKeysItem>,
        /// The fingerprints of the keys that sign or are encrypted to and were not
        /// attested.
        pub missing: Vec<String>,
        /// When it was verified, ISO 8601.
        #[serde(rename = "verifiedAt")]
        pub verified_at: String,
    }

    /// The person's registered OpenPGP public key (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PersonKey {
        /// The fingerprint, lower-case hex: 40 characters for a v4 key, 64 for a v6
        /// one.
        pub fingerprint: String,
        /// The key version, 4 or 6.
        pub version: i64,
        /// The primary key's algorithm, as openpgp.js names it (`ed25519`,
        /// `eddsaLegacy ed25519Legacy`, `ecdsa nistP256`, `rsaEncryptSign 4096`).
        pub algorithm: String,
        /// The encryption key's algorithm; empty for a key with none valid when
        /// registered.
        pub encryption: String,
        /// The user ids that carried the entry's address when it was registered.
        #[serde(rename = "userIds")]
        pub user_ids: Vec<String>,
        /// When the key was made, ISO 8601.
        pub created: String,
        /// When it expires, ISO 8601; empty for never.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
        /// When it was registered, ISO 8601.
        #[serde(rename = "registeredAt")]
        pub registered_at: String,
        /// Where: `portal` or `api`.
        #[serde(rename = "registeredVia")]
        pub registered_via: String,
        /// The public key, ASCII-armored.
        pub armored: String,
        /// Whether mail encrypted to this key is AEAD-protected (ASVS 5.0.0
        /// 11.3.5): true when this service writes a version 2 SEIPD packet to it
        /// (RFC 9580), which a key that advertises SEIPD version 2 in its
        /// self-signature's Features, and every post-quantum (RFC 9980) key, gets;
        /// false for a key that does not advertise it, which gets a version 1 SEIPD
        /// (CFB with a modification detection code). A newer OpenPGP key can enable
        /// it.
        pub aead: bool,
        /// The device that holds the key, as its attestation said (#3148); null
        /// when no device attested it.
        pub attested: Option<Answer200PersonKeyAttested>,
    }

    /// The person's outstanding registration challenge (#1955): the text to sign
    /// with `gpg --clearsign`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PersonChallenge {
        pub text: String,
        /// When it lapses, ISO 8601.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }

    /// The person's Web Key Directory publication (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PersonWkd {
        /// Whether the realm answers the Web Key Directory (`openpgp.wkd`).
        pub enabled: bool,
        /// Whether the person chose to publish their key.
        #[serde(rename = "optedIn")]
        pub opted_in: bool,
        /// Whether it is answered now: a key, the choice, the realm's switch and a
        /// domain the realm serves.
        pub published: bool,
        /// Whether the domain of the person's address is one the realm's directory
        /// serves.
        #[serde(rename = "domainServed")]
        pub domain_served: bool,
        /// The hashed local part of the person's address, z-base-32.
        pub hash: String,
        /// The advanced method's URL for the address; empty without one.
        pub url: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PersonMailEncryptionSmimeCertificate {
        pub subject: String,
        pub serial: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pem: Option<String>,
    }

    /// How mail to the person is encrypted (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PersonMailEncryption {
        /// `none`, `openpgp` or `smime`.
        pub choice: String,
        /// Whether the registered OpenPGP key has an encryption key valid now.
        #[serde(rename = "openpgpUsable")]
        pub openpgp_usable: bool,
        /// Whether the person's userSMIMECertificate holds a certificate that can
        /// receive now.
        #[serde(rename = "smimeUsable")]
        pub smime_usable: bool,
        /// That certificate's subject and serial, or null. `pem` is the certificate
        /// the portal's download saves.
        #[serde(rename = "smimeCertificate")]
        pub smime_certificate: Option<Answer200PersonMailEncryptionSmimeCertificate>,
        /// Why no S/MIME certificate on the entry can receive, in English; empty
        /// otherwise.
        #[serde(rename = "smimeProblem")]
        pub smime_problem: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Person {
        pub username: String,
        /// The address on the person's entry.
        pub mail: String,
        pub key: Option<Answer200PersonKey>,
        pub challenge: Option<Answer200PersonChallenge>,
        /// The person's Web Key Directory publication (#1955).
        pub wkd: Answer200PersonWkd,
        /// How mail to the person is encrypted (#1955).
        #[serde(rename = "mailEncryption")]
        pub mail_encryption: Answer200PersonMailEncryption,
    }

    /// The realm's Web Key Directory: its switch and the domains it serves.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Wkd {
        pub enabled: bool,
        pub domains: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        /// The person asked about; empty for none.
        pub user: String,
        /// Whether `user` names a person of this realm.
        pub found: bool,
        pub person: Option<Answer200Person>,
        /// The realm's Web Key Directory: its switch and the domains it serves.
        pub wkd: Answer200Wkd,
    }
}

/// Record the device that holds a person's OpenPGP key (#3148)
pub mod attest_open_pgp_key {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/openpgp/attest";
    pub const OPERATION_ID: &str = "attestOpenPgpKey";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, by username.
        pub user: String,
        /// A YubiKey's attestation of the key (#3148), as PEM: the certificate
        /// `ykman openpgp keys attest` writes for each key of it, and the device's
        /// own (`ykman openpgp certificates export att`).
        pub attestation: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    /// The person's outstanding registration challenge (#1955): the text to sign
    /// with `gpg --clearsign`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Challenge {
        pub text: String,
        /// When it lapses, ISO 8601.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKeyAttestedKeysItem {
        pub fingerprint: String,
        pub slot: String,
        #[serde(rename = "touchPolicy")]
        pub touch_policy: String,
    }

    /// What a YubiKey's verified attestation said of an OpenPGP key (#3148).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKeyAttested {
        /// The device's serial number, as in the hardware token register.
        pub serial: String,
        /// Its firmware version; empty when not stated.
        pub firmware: String,
        /// Its form factor; empty when not stated.
        #[serde(rename = "formFactor")]
        pub form_factor: String,
        /// Whether every key of it that signs or is encrypted to was attested.
        pub whole: bool,
        /// The attested keys: the fingerprint, the device's slot (`SIG`, `DEC` or
        /// `AUT`) and its touch policy (`never`, `cached` or `always`).
        pub keys: Vec<Answer200ViewPersonKeyAttestedKeysItem>,
        /// The fingerprints of the keys that sign or are encrypted to and were not
        /// attested.
        pub missing: Vec<String>,
        /// When it was verified, ISO 8601.
        #[serde(rename = "verifiedAt")]
        pub verified_at: String,
    }

    /// The person's registered OpenPGP public key (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKey {
        /// The fingerprint, lower-case hex: 40 characters for a v4 key, 64 for a v6
        /// one.
        pub fingerprint: String,
        /// The key version, 4 or 6.
        pub version: i64,
        /// The primary key's algorithm, as openpgp.js names it (`ed25519`,
        /// `eddsaLegacy ed25519Legacy`, `ecdsa nistP256`, `rsaEncryptSign 4096`).
        pub algorithm: String,
        /// The encryption key's algorithm; empty for a key with none valid when
        /// registered.
        pub encryption: String,
        /// The user ids that carried the entry's address when it was registered.
        #[serde(rename = "userIds")]
        pub user_ids: Vec<String>,
        /// When the key was made, ISO 8601.
        pub created: String,
        /// When it expires, ISO 8601; empty for never.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
        /// When it was registered, ISO 8601.
        #[serde(rename = "registeredAt")]
        pub registered_at: String,
        /// Where: `portal` or `api`.
        #[serde(rename = "registeredVia")]
        pub registered_via: String,
        /// The public key, ASCII-armored.
        pub armored: String,
        /// Whether mail encrypted to this key is AEAD-protected (ASVS 5.0.0
        /// 11.3.5): true when this service writes a version 2 SEIPD packet to it
        /// (RFC 9580), which a key that advertises SEIPD version 2 in its
        /// self-signature's Features, and every post-quantum (RFC 9980) key, gets;
        /// false for a key that does not advertise it, which gets a version 1 SEIPD
        /// (CFB with a modification detection code). A newer OpenPGP key can enable
        /// it.
        pub aead: bool,
        /// The device that holds the key, as its attestation said (#3148); null
        /// when no device attested it.
        pub attested: Option<Answer200ViewPersonKeyAttested>,
    }

    /// The person's outstanding registration challenge (#1955): the text to sign
    /// with `gpg --clearsign`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonChallenge {
        pub text: String,
        /// When it lapses, ISO 8601.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }

    /// The person's Web Key Directory publication (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonWkd {
        /// Whether the realm answers the Web Key Directory (`openpgp.wkd`).
        pub enabled: bool,
        /// Whether the person chose to publish their key.
        #[serde(rename = "optedIn")]
        pub opted_in: bool,
        /// Whether it is answered now: a key, the choice, the realm's switch and a
        /// domain the realm serves.
        pub published: bool,
        /// Whether the domain of the person's address is one the realm's directory
        /// serves.
        #[serde(rename = "domainServed")]
        pub domain_served: bool,
        /// The hashed local part of the person's address, z-base-32.
        pub hash: String,
        /// The advanced method's URL for the address; empty without one.
        pub url: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonMailEncryptionSmimeCertificate {
        pub subject: String,
        pub serial: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pem: Option<String>,
    }

    /// How mail to the person is encrypted (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonMailEncryption {
        /// `none`, `openpgp` or `smime`.
        pub choice: String,
        /// Whether the registered OpenPGP key has an encryption key valid now.
        #[serde(rename = "openpgpUsable")]
        pub openpgp_usable: bool,
        /// Whether the person's userSMIMECertificate holds a certificate that can
        /// receive now.
        #[serde(rename = "smimeUsable")]
        pub smime_usable: bool,
        /// That certificate's subject and serial, or null. `pem` is the certificate
        /// the portal's download saves.
        #[serde(rename = "smimeCertificate")]
        pub smime_certificate: Option<Answer200ViewPersonMailEncryptionSmimeCertificate>,
        /// Why no S/MIME certificate on the entry can receive, in English; empty
        /// otherwise.
        #[serde(rename = "smimeProblem")]
        pub smime_problem: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPerson {
        pub username: String,
        /// The address on the person's entry.
        pub mail: String,
        pub key: Option<Answer200ViewPersonKey>,
        pub challenge: Option<Answer200ViewPersonChallenge>,
        /// The person's Web Key Directory publication (#1955).
        pub wkd: Answer200ViewPersonWkd,
        /// How mail to the person is encrypted (#1955).
        #[serde(rename = "mailEncryption")]
        pub mail_encryption: Answer200ViewPersonMailEncryption,
    }

    /// The realm's Web Key Directory: its switch and the domains it serves.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewWkd {
        pub enabled: bool,
        pub domains: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200View {
        /// The person asked about; empty for none.
        pub user: String,
        /// Whether `user` names a person of this realm.
        pub found: bool,
        pub person: Option<Answer200ViewPerson>,
        /// The realm's Web Key Directory: its switch and the domains it serves.
        pub wkd: Answer200ViewWkd,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        /// `challenge`: the text the person signs, and when it lapses; null for
        /// every other act.
        pub challenge: Option<Answer200Challenge>,
        pub view: Answer200View,
    }
}

/// Issue a person an OpenPGP registration challenge (#1955)
pub mod issue_open_pgp_challenge {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/openpgp/challenge";
    pub const OPERATION_ID: &str = "issueOpenPgpChallenge";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, by username.
        pub user: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    /// The person's outstanding registration challenge (#1955): the text to sign
    /// with `gpg --clearsign`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Challenge {
        pub text: String,
        /// When it lapses, ISO 8601.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKeyAttestedKeysItem {
        pub fingerprint: String,
        pub slot: String,
        #[serde(rename = "touchPolicy")]
        pub touch_policy: String,
    }

    /// What a YubiKey's verified attestation said of an OpenPGP key (#3148).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKeyAttested {
        /// The device's serial number, as in the hardware token register.
        pub serial: String,
        /// Its firmware version; empty when not stated.
        pub firmware: String,
        /// Its form factor; empty when not stated.
        #[serde(rename = "formFactor")]
        pub form_factor: String,
        /// Whether every key of it that signs or is encrypted to was attested.
        pub whole: bool,
        /// The attested keys: the fingerprint, the device's slot (`SIG`, `DEC` or
        /// `AUT`) and its touch policy (`never`, `cached` or `always`).
        pub keys: Vec<Answer200ViewPersonKeyAttestedKeysItem>,
        /// The fingerprints of the keys that sign or are encrypted to and were not
        /// attested.
        pub missing: Vec<String>,
        /// When it was verified, ISO 8601.
        #[serde(rename = "verifiedAt")]
        pub verified_at: String,
    }

    /// The person's registered OpenPGP public key (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKey {
        /// The fingerprint, lower-case hex: 40 characters for a v4 key, 64 for a v6
        /// one.
        pub fingerprint: String,
        /// The key version, 4 or 6.
        pub version: i64,
        /// The primary key's algorithm, as openpgp.js names it (`ed25519`,
        /// `eddsaLegacy ed25519Legacy`, `ecdsa nistP256`, `rsaEncryptSign 4096`).
        pub algorithm: String,
        /// The encryption key's algorithm; empty for a key with none valid when
        /// registered.
        pub encryption: String,
        /// The user ids that carried the entry's address when it was registered.
        #[serde(rename = "userIds")]
        pub user_ids: Vec<String>,
        /// When the key was made, ISO 8601.
        pub created: String,
        /// When it expires, ISO 8601; empty for never.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
        /// When it was registered, ISO 8601.
        #[serde(rename = "registeredAt")]
        pub registered_at: String,
        /// Where: `portal` or `api`.
        #[serde(rename = "registeredVia")]
        pub registered_via: String,
        /// The public key, ASCII-armored.
        pub armored: String,
        /// Whether mail encrypted to this key is AEAD-protected (ASVS 5.0.0
        /// 11.3.5): true when this service writes a version 2 SEIPD packet to it
        /// (RFC 9580), which a key that advertises SEIPD version 2 in its
        /// self-signature's Features, and every post-quantum (RFC 9980) key, gets;
        /// false for a key that does not advertise it, which gets a version 1 SEIPD
        /// (CFB with a modification detection code). A newer OpenPGP key can enable
        /// it.
        pub aead: bool,
        /// The device that holds the key, as its attestation said (#3148); null
        /// when no device attested it.
        pub attested: Option<Answer200ViewPersonKeyAttested>,
    }

    /// The person's outstanding registration challenge (#1955): the text to sign
    /// with `gpg --clearsign`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonChallenge {
        pub text: String,
        /// When it lapses, ISO 8601.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }

    /// The person's Web Key Directory publication (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonWkd {
        /// Whether the realm answers the Web Key Directory (`openpgp.wkd`).
        pub enabled: bool,
        /// Whether the person chose to publish their key.
        #[serde(rename = "optedIn")]
        pub opted_in: bool,
        /// Whether it is answered now: a key, the choice, the realm's switch and a
        /// domain the realm serves.
        pub published: bool,
        /// Whether the domain of the person's address is one the realm's directory
        /// serves.
        #[serde(rename = "domainServed")]
        pub domain_served: bool,
        /// The hashed local part of the person's address, z-base-32.
        pub hash: String,
        /// The advanced method's URL for the address; empty without one.
        pub url: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonMailEncryptionSmimeCertificate {
        pub subject: String,
        pub serial: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pem: Option<String>,
    }

    /// How mail to the person is encrypted (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonMailEncryption {
        /// `none`, `openpgp` or `smime`.
        pub choice: String,
        /// Whether the registered OpenPGP key has an encryption key valid now.
        #[serde(rename = "openpgpUsable")]
        pub openpgp_usable: bool,
        /// Whether the person's userSMIMECertificate holds a certificate that can
        /// receive now.
        #[serde(rename = "smimeUsable")]
        pub smime_usable: bool,
        /// That certificate's subject and serial, or null. `pem` is the certificate
        /// the portal's download saves.
        #[serde(rename = "smimeCertificate")]
        pub smime_certificate: Option<Answer200ViewPersonMailEncryptionSmimeCertificate>,
        /// Why no S/MIME certificate on the entry can receive, in English; empty
        /// otherwise.
        #[serde(rename = "smimeProblem")]
        pub smime_problem: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPerson {
        pub username: String,
        /// The address on the person's entry.
        pub mail: String,
        pub key: Option<Answer200ViewPersonKey>,
        pub challenge: Option<Answer200ViewPersonChallenge>,
        /// The person's Web Key Directory publication (#1955).
        pub wkd: Answer200ViewPersonWkd,
        /// How mail to the person is encrypted (#1955).
        #[serde(rename = "mailEncryption")]
        pub mail_encryption: Answer200ViewPersonMailEncryption,
    }

    /// The realm's Web Key Directory: its switch and the domains it serves.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewWkd {
        pub enabled: bool,
        pub domains: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200View {
        /// The person asked about; empty for none.
        pub user: String,
        /// Whether `user` names a person of this realm.
        pub found: bool,
        pub person: Option<Answer200ViewPerson>,
        /// The realm's Web Key Directory: its switch and the domains it serves.
        pub wkd: Answer200ViewWkd,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        /// `challenge`: the text the person signs, and when it lapses; null for
        /// every other act.
        pub challenge: Option<Answer200Challenge>,
        pub view: Answer200View,
    }
}

/// Set how mail to a person is encrypted (#1955)
pub mod set_mail_encryption {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/openpgp/mail-encryption";
    pub const OPERATION_ID: &str = "setMailEncryption";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, by username.
        pub user: String,
        /// `none`, `openpgp` or `smime`.
        pub choice: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    /// The person's outstanding registration challenge (#1955): the text to sign
    /// with `gpg --clearsign`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Challenge {
        pub text: String,
        /// When it lapses, ISO 8601.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKeyAttestedKeysItem {
        pub fingerprint: String,
        pub slot: String,
        #[serde(rename = "touchPolicy")]
        pub touch_policy: String,
    }

    /// What a YubiKey's verified attestation said of an OpenPGP key (#3148).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKeyAttested {
        /// The device's serial number, as in the hardware token register.
        pub serial: String,
        /// Its firmware version; empty when not stated.
        pub firmware: String,
        /// Its form factor; empty when not stated.
        #[serde(rename = "formFactor")]
        pub form_factor: String,
        /// Whether every key of it that signs or is encrypted to was attested.
        pub whole: bool,
        /// The attested keys: the fingerprint, the device's slot (`SIG`, `DEC` or
        /// `AUT`) and its touch policy (`never`, `cached` or `always`).
        pub keys: Vec<Answer200ViewPersonKeyAttestedKeysItem>,
        /// The fingerprints of the keys that sign or are encrypted to and were not
        /// attested.
        pub missing: Vec<String>,
        /// When it was verified, ISO 8601.
        #[serde(rename = "verifiedAt")]
        pub verified_at: String,
    }

    /// The person's registered OpenPGP public key (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKey {
        /// The fingerprint, lower-case hex: 40 characters for a v4 key, 64 for a v6
        /// one.
        pub fingerprint: String,
        /// The key version, 4 or 6.
        pub version: i64,
        /// The primary key's algorithm, as openpgp.js names it (`ed25519`,
        /// `eddsaLegacy ed25519Legacy`, `ecdsa nistP256`, `rsaEncryptSign 4096`).
        pub algorithm: String,
        /// The encryption key's algorithm; empty for a key with none valid when
        /// registered.
        pub encryption: String,
        /// The user ids that carried the entry's address when it was registered.
        #[serde(rename = "userIds")]
        pub user_ids: Vec<String>,
        /// When the key was made, ISO 8601.
        pub created: String,
        /// When it expires, ISO 8601; empty for never.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
        /// When it was registered, ISO 8601.
        #[serde(rename = "registeredAt")]
        pub registered_at: String,
        /// Where: `portal` or `api`.
        #[serde(rename = "registeredVia")]
        pub registered_via: String,
        /// The public key, ASCII-armored.
        pub armored: String,
        /// Whether mail encrypted to this key is AEAD-protected (ASVS 5.0.0
        /// 11.3.5): true when this service writes a version 2 SEIPD packet to it
        /// (RFC 9580), which a key that advertises SEIPD version 2 in its
        /// self-signature's Features, and every post-quantum (RFC 9980) key, gets;
        /// false for a key that does not advertise it, which gets a version 1 SEIPD
        /// (CFB with a modification detection code). A newer OpenPGP key can enable
        /// it.
        pub aead: bool,
        /// The device that holds the key, as its attestation said (#3148); null
        /// when no device attested it.
        pub attested: Option<Answer200ViewPersonKeyAttested>,
    }

    /// The person's outstanding registration challenge (#1955): the text to sign
    /// with `gpg --clearsign`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonChallenge {
        pub text: String,
        /// When it lapses, ISO 8601.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }

    /// The person's Web Key Directory publication (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonWkd {
        /// Whether the realm answers the Web Key Directory (`openpgp.wkd`).
        pub enabled: bool,
        /// Whether the person chose to publish their key.
        #[serde(rename = "optedIn")]
        pub opted_in: bool,
        /// Whether it is answered now: a key, the choice, the realm's switch and a
        /// domain the realm serves.
        pub published: bool,
        /// Whether the domain of the person's address is one the realm's directory
        /// serves.
        #[serde(rename = "domainServed")]
        pub domain_served: bool,
        /// The hashed local part of the person's address, z-base-32.
        pub hash: String,
        /// The advanced method's URL for the address; empty without one.
        pub url: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonMailEncryptionSmimeCertificate {
        pub subject: String,
        pub serial: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pem: Option<String>,
    }

    /// How mail to the person is encrypted (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonMailEncryption {
        /// `none`, `openpgp` or `smime`.
        pub choice: String,
        /// Whether the registered OpenPGP key has an encryption key valid now.
        #[serde(rename = "openpgpUsable")]
        pub openpgp_usable: bool,
        /// Whether the person's userSMIMECertificate holds a certificate that can
        /// receive now.
        #[serde(rename = "smimeUsable")]
        pub smime_usable: bool,
        /// That certificate's subject and serial, or null. `pem` is the certificate
        /// the portal's download saves.
        #[serde(rename = "smimeCertificate")]
        pub smime_certificate: Option<Answer200ViewPersonMailEncryptionSmimeCertificate>,
        /// Why no S/MIME certificate on the entry can receive, in English; empty
        /// otherwise.
        #[serde(rename = "smimeProblem")]
        pub smime_problem: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPerson {
        pub username: String,
        /// The address on the person's entry.
        pub mail: String,
        pub key: Option<Answer200ViewPersonKey>,
        pub challenge: Option<Answer200ViewPersonChallenge>,
        /// The person's Web Key Directory publication (#1955).
        pub wkd: Answer200ViewPersonWkd,
        /// How mail to the person is encrypted (#1955).
        #[serde(rename = "mailEncryption")]
        pub mail_encryption: Answer200ViewPersonMailEncryption,
    }

    /// The realm's Web Key Directory: its switch and the domains it serves.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewWkd {
        pub enabled: bool,
        pub domains: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200View {
        /// The person asked about; empty for none.
        pub user: String,
        /// Whether `user` names a person of this realm.
        pub found: bool,
        pub person: Option<Answer200ViewPerson>,
        /// The realm's Web Key Directory: its switch and the domains it serves.
        pub wkd: Answer200ViewWkd,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        /// `challenge`: the text the person signs, and when it lapses; null for
        /// every other act.
        pub challenge: Option<Answer200Challenge>,
        pub view: Answer200View,
    }
}

/// Publish a person's OpenPGP key in the Web Key Directory (#1955)
pub mod publish_open_pgp_key {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/openpgp/publish";
    pub const OPERATION_ID: &str = "publishOpenPgpKey";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, by username.
        pub user: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    /// The person's outstanding registration challenge (#1955): the text to sign
    /// with `gpg --clearsign`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Challenge {
        pub text: String,
        /// When it lapses, ISO 8601.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKeyAttestedKeysItem {
        pub fingerprint: String,
        pub slot: String,
        #[serde(rename = "touchPolicy")]
        pub touch_policy: String,
    }

    /// What a YubiKey's verified attestation said of an OpenPGP key (#3148).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKeyAttested {
        /// The device's serial number, as in the hardware token register.
        pub serial: String,
        /// Its firmware version; empty when not stated.
        pub firmware: String,
        /// Its form factor; empty when not stated.
        #[serde(rename = "formFactor")]
        pub form_factor: String,
        /// Whether every key of it that signs or is encrypted to was attested.
        pub whole: bool,
        /// The attested keys: the fingerprint, the device's slot (`SIG`, `DEC` or
        /// `AUT`) and its touch policy (`never`, `cached` or `always`).
        pub keys: Vec<Answer200ViewPersonKeyAttestedKeysItem>,
        /// The fingerprints of the keys that sign or are encrypted to and were not
        /// attested.
        pub missing: Vec<String>,
        /// When it was verified, ISO 8601.
        #[serde(rename = "verifiedAt")]
        pub verified_at: String,
    }

    /// The person's registered OpenPGP public key (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKey {
        /// The fingerprint, lower-case hex: 40 characters for a v4 key, 64 for a v6
        /// one.
        pub fingerprint: String,
        /// The key version, 4 or 6.
        pub version: i64,
        /// The primary key's algorithm, as openpgp.js names it (`ed25519`,
        /// `eddsaLegacy ed25519Legacy`, `ecdsa nistP256`, `rsaEncryptSign 4096`).
        pub algorithm: String,
        /// The encryption key's algorithm; empty for a key with none valid when
        /// registered.
        pub encryption: String,
        /// The user ids that carried the entry's address when it was registered.
        #[serde(rename = "userIds")]
        pub user_ids: Vec<String>,
        /// When the key was made, ISO 8601.
        pub created: String,
        /// When it expires, ISO 8601; empty for never.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
        /// When it was registered, ISO 8601.
        #[serde(rename = "registeredAt")]
        pub registered_at: String,
        /// Where: `portal` or `api`.
        #[serde(rename = "registeredVia")]
        pub registered_via: String,
        /// The public key, ASCII-armored.
        pub armored: String,
        /// Whether mail encrypted to this key is AEAD-protected (ASVS 5.0.0
        /// 11.3.5): true when this service writes a version 2 SEIPD packet to it
        /// (RFC 9580), which a key that advertises SEIPD version 2 in its
        /// self-signature's Features, and every post-quantum (RFC 9980) key, gets;
        /// false for a key that does not advertise it, which gets a version 1 SEIPD
        /// (CFB with a modification detection code). A newer OpenPGP key can enable
        /// it.
        pub aead: bool,
        /// The device that holds the key, as its attestation said (#3148); null
        /// when no device attested it.
        pub attested: Option<Answer200ViewPersonKeyAttested>,
    }

    /// The person's outstanding registration challenge (#1955): the text to sign
    /// with `gpg --clearsign`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonChallenge {
        pub text: String,
        /// When it lapses, ISO 8601.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }

    /// The person's Web Key Directory publication (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonWkd {
        /// Whether the realm answers the Web Key Directory (`openpgp.wkd`).
        pub enabled: bool,
        /// Whether the person chose to publish their key.
        #[serde(rename = "optedIn")]
        pub opted_in: bool,
        /// Whether it is answered now: a key, the choice, the realm's switch and a
        /// domain the realm serves.
        pub published: bool,
        /// Whether the domain of the person's address is one the realm's directory
        /// serves.
        #[serde(rename = "domainServed")]
        pub domain_served: bool,
        /// The hashed local part of the person's address, z-base-32.
        pub hash: String,
        /// The advanced method's URL for the address; empty without one.
        pub url: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonMailEncryptionSmimeCertificate {
        pub subject: String,
        pub serial: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pem: Option<String>,
    }

    /// How mail to the person is encrypted (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonMailEncryption {
        /// `none`, `openpgp` or `smime`.
        pub choice: String,
        /// Whether the registered OpenPGP key has an encryption key valid now.
        #[serde(rename = "openpgpUsable")]
        pub openpgp_usable: bool,
        /// Whether the person's userSMIMECertificate holds a certificate that can
        /// receive now.
        #[serde(rename = "smimeUsable")]
        pub smime_usable: bool,
        /// That certificate's subject and serial, or null. `pem` is the certificate
        /// the portal's download saves.
        #[serde(rename = "smimeCertificate")]
        pub smime_certificate: Option<Answer200ViewPersonMailEncryptionSmimeCertificate>,
        /// Why no S/MIME certificate on the entry can receive, in English; empty
        /// otherwise.
        #[serde(rename = "smimeProblem")]
        pub smime_problem: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPerson {
        pub username: String,
        /// The address on the person's entry.
        pub mail: String,
        pub key: Option<Answer200ViewPersonKey>,
        pub challenge: Option<Answer200ViewPersonChallenge>,
        /// The person's Web Key Directory publication (#1955).
        pub wkd: Answer200ViewPersonWkd,
        /// How mail to the person is encrypted (#1955).
        #[serde(rename = "mailEncryption")]
        pub mail_encryption: Answer200ViewPersonMailEncryption,
    }

    /// The realm's Web Key Directory: its switch and the domains it serves.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewWkd {
        pub enabled: bool,
        pub domains: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200View {
        /// The person asked about; empty for none.
        pub user: String,
        /// Whether `user` names a person of this realm.
        pub found: bool,
        pub person: Option<Answer200ViewPerson>,
        /// The realm's Web Key Directory: its switch and the domains it serves.
        pub wkd: Answer200ViewWkd,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        /// `challenge`: the text the person signs, and when it lapses; null for
        /// every other act.
        pub challenge: Option<Answer200Challenge>,
        pub view: Answer200View,
    }
}

/// Register a person's OpenPGP key on their proof (#1955)
pub mod register_open_pgp_key {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/openpgp/register";
    pub const OPERATION_ID: &str = "registerOpenPgpKey";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, by username.
        pub user: String,
        /// The armored OpenPGP public key.
        #[serde(rename = "publicKey")]
        pub public_key: String,
        /// The person's challenge, signed with gpg --clearsign.
        pub signed: String,
        /// A YubiKey's attestation of the key (#3148), as PEM: the certificate
        /// `ykman openpgp keys attest` writes for each key of it, and the device's
        /// own (`ykman openpgp certificates export att`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attestation: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    /// The person's outstanding registration challenge (#1955): the text to sign
    /// with `gpg --clearsign`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Challenge {
        pub text: String,
        /// When it lapses, ISO 8601.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKeyAttestedKeysItem {
        pub fingerprint: String,
        pub slot: String,
        #[serde(rename = "touchPolicy")]
        pub touch_policy: String,
    }

    /// What a YubiKey's verified attestation said of an OpenPGP key (#3148).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKeyAttested {
        /// The device's serial number, as in the hardware token register.
        pub serial: String,
        /// Its firmware version; empty when not stated.
        pub firmware: String,
        /// Its form factor; empty when not stated.
        #[serde(rename = "formFactor")]
        pub form_factor: String,
        /// Whether every key of it that signs or is encrypted to was attested.
        pub whole: bool,
        /// The attested keys: the fingerprint, the device's slot (`SIG`, `DEC` or
        /// `AUT`) and its touch policy (`never`, `cached` or `always`).
        pub keys: Vec<Answer200ViewPersonKeyAttestedKeysItem>,
        /// The fingerprints of the keys that sign or are encrypted to and were not
        /// attested.
        pub missing: Vec<String>,
        /// When it was verified, ISO 8601.
        #[serde(rename = "verifiedAt")]
        pub verified_at: String,
    }

    /// The person's registered OpenPGP public key (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKey {
        /// The fingerprint, lower-case hex: 40 characters for a v4 key, 64 for a v6
        /// one.
        pub fingerprint: String,
        /// The key version, 4 or 6.
        pub version: i64,
        /// The primary key's algorithm, as openpgp.js names it (`ed25519`,
        /// `eddsaLegacy ed25519Legacy`, `ecdsa nistP256`, `rsaEncryptSign 4096`).
        pub algorithm: String,
        /// The encryption key's algorithm; empty for a key with none valid when
        /// registered.
        pub encryption: String,
        /// The user ids that carried the entry's address when it was registered.
        #[serde(rename = "userIds")]
        pub user_ids: Vec<String>,
        /// When the key was made, ISO 8601.
        pub created: String,
        /// When it expires, ISO 8601; empty for never.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
        /// When it was registered, ISO 8601.
        #[serde(rename = "registeredAt")]
        pub registered_at: String,
        /// Where: `portal` or `api`.
        #[serde(rename = "registeredVia")]
        pub registered_via: String,
        /// The public key, ASCII-armored.
        pub armored: String,
        /// Whether mail encrypted to this key is AEAD-protected (ASVS 5.0.0
        /// 11.3.5): true when this service writes a version 2 SEIPD packet to it
        /// (RFC 9580), which a key that advertises SEIPD version 2 in its
        /// self-signature's Features, and every post-quantum (RFC 9980) key, gets;
        /// false for a key that does not advertise it, which gets a version 1 SEIPD
        /// (CFB with a modification detection code). A newer OpenPGP key can enable
        /// it.
        pub aead: bool,
        /// The device that holds the key, as its attestation said (#3148); null
        /// when no device attested it.
        pub attested: Option<Answer200ViewPersonKeyAttested>,
    }

    /// The person's outstanding registration challenge (#1955): the text to sign
    /// with `gpg --clearsign`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonChallenge {
        pub text: String,
        /// When it lapses, ISO 8601.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }

    /// The person's Web Key Directory publication (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonWkd {
        /// Whether the realm answers the Web Key Directory (`openpgp.wkd`).
        pub enabled: bool,
        /// Whether the person chose to publish their key.
        #[serde(rename = "optedIn")]
        pub opted_in: bool,
        /// Whether it is answered now: a key, the choice, the realm's switch and a
        /// domain the realm serves.
        pub published: bool,
        /// Whether the domain of the person's address is one the realm's directory
        /// serves.
        #[serde(rename = "domainServed")]
        pub domain_served: bool,
        /// The hashed local part of the person's address, z-base-32.
        pub hash: String,
        /// The advanced method's URL for the address; empty without one.
        pub url: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonMailEncryptionSmimeCertificate {
        pub subject: String,
        pub serial: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pem: Option<String>,
    }

    /// How mail to the person is encrypted (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonMailEncryption {
        /// `none`, `openpgp` or `smime`.
        pub choice: String,
        /// Whether the registered OpenPGP key has an encryption key valid now.
        #[serde(rename = "openpgpUsable")]
        pub openpgp_usable: bool,
        /// Whether the person's userSMIMECertificate holds a certificate that can
        /// receive now.
        #[serde(rename = "smimeUsable")]
        pub smime_usable: bool,
        /// That certificate's subject and serial, or null. `pem` is the certificate
        /// the portal's download saves.
        #[serde(rename = "smimeCertificate")]
        pub smime_certificate: Option<Answer200ViewPersonMailEncryptionSmimeCertificate>,
        /// Why no S/MIME certificate on the entry can receive, in English; empty
        /// otherwise.
        #[serde(rename = "smimeProblem")]
        pub smime_problem: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPerson {
        pub username: String,
        /// The address on the person's entry.
        pub mail: String,
        pub key: Option<Answer200ViewPersonKey>,
        pub challenge: Option<Answer200ViewPersonChallenge>,
        /// The person's Web Key Directory publication (#1955).
        pub wkd: Answer200ViewPersonWkd,
        /// How mail to the person is encrypted (#1955).
        #[serde(rename = "mailEncryption")]
        pub mail_encryption: Answer200ViewPersonMailEncryption,
    }

    /// The realm's Web Key Directory: its switch and the domains it serves.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewWkd {
        pub enabled: bool,
        pub domains: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200View {
        /// The person asked about; empty for none.
        pub user: String,
        /// Whether `user` names a person of this realm.
        pub found: bool,
        pub person: Option<Answer200ViewPerson>,
        /// The realm's Web Key Directory: its switch and the domains it serves.
        pub wkd: Answer200ViewWkd,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        /// `challenge`: the text the person signs, and when it lapses; null for
        /// every other act.
        pub challenge: Option<Answer200Challenge>,
        pub view: Answer200View,
    }
}

/// Remove a person's OpenPGP key (#1955)
pub mod remove_open_pgp_key {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/openpgp/remove";
    pub const OPERATION_ID: &str = "removeOpenPgpKey";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, by username.
        pub user: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    /// The person's outstanding registration challenge (#1955): the text to sign
    /// with `gpg --clearsign`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Challenge {
        pub text: String,
        /// When it lapses, ISO 8601.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKeyAttestedKeysItem {
        pub fingerprint: String,
        pub slot: String,
        #[serde(rename = "touchPolicy")]
        pub touch_policy: String,
    }

    /// What a YubiKey's verified attestation said of an OpenPGP key (#3148).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKeyAttested {
        /// The device's serial number, as in the hardware token register.
        pub serial: String,
        /// Its firmware version; empty when not stated.
        pub firmware: String,
        /// Its form factor; empty when not stated.
        #[serde(rename = "formFactor")]
        pub form_factor: String,
        /// Whether every key of it that signs or is encrypted to was attested.
        pub whole: bool,
        /// The attested keys: the fingerprint, the device's slot (`SIG`, `DEC` or
        /// `AUT`) and its touch policy (`never`, `cached` or `always`).
        pub keys: Vec<Answer200ViewPersonKeyAttestedKeysItem>,
        /// The fingerprints of the keys that sign or are encrypted to and were not
        /// attested.
        pub missing: Vec<String>,
        /// When it was verified, ISO 8601.
        #[serde(rename = "verifiedAt")]
        pub verified_at: String,
    }

    /// The person's registered OpenPGP public key (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKey {
        /// The fingerprint, lower-case hex: 40 characters for a v4 key, 64 for a v6
        /// one.
        pub fingerprint: String,
        /// The key version, 4 or 6.
        pub version: i64,
        /// The primary key's algorithm, as openpgp.js names it (`ed25519`,
        /// `eddsaLegacy ed25519Legacy`, `ecdsa nistP256`, `rsaEncryptSign 4096`).
        pub algorithm: String,
        /// The encryption key's algorithm; empty for a key with none valid when
        /// registered.
        pub encryption: String,
        /// The user ids that carried the entry's address when it was registered.
        #[serde(rename = "userIds")]
        pub user_ids: Vec<String>,
        /// When the key was made, ISO 8601.
        pub created: String,
        /// When it expires, ISO 8601; empty for never.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
        /// When it was registered, ISO 8601.
        #[serde(rename = "registeredAt")]
        pub registered_at: String,
        /// Where: `portal` or `api`.
        #[serde(rename = "registeredVia")]
        pub registered_via: String,
        /// The public key, ASCII-armored.
        pub armored: String,
        /// Whether mail encrypted to this key is AEAD-protected (ASVS 5.0.0
        /// 11.3.5): true when this service writes a version 2 SEIPD packet to it
        /// (RFC 9580), which a key that advertises SEIPD version 2 in its
        /// self-signature's Features, and every post-quantum (RFC 9980) key, gets;
        /// false for a key that does not advertise it, which gets a version 1 SEIPD
        /// (CFB with a modification detection code). A newer OpenPGP key can enable
        /// it.
        pub aead: bool,
        /// The device that holds the key, as its attestation said (#3148); null
        /// when no device attested it.
        pub attested: Option<Answer200ViewPersonKeyAttested>,
    }

    /// The person's outstanding registration challenge (#1955): the text to sign
    /// with `gpg --clearsign`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonChallenge {
        pub text: String,
        /// When it lapses, ISO 8601.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }

    /// The person's Web Key Directory publication (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonWkd {
        /// Whether the realm answers the Web Key Directory (`openpgp.wkd`).
        pub enabled: bool,
        /// Whether the person chose to publish their key.
        #[serde(rename = "optedIn")]
        pub opted_in: bool,
        /// Whether it is answered now: a key, the choice, the realm's switch and a
        /// domain the realm serves.
        pub published: bool,
        /// Whether the domain of the person's address is one the realm's directory
        /// serves.
        #[serde(rename = "domainServed")]
        pub domain_served: bool,
        /// The hashed local part of the person's address, z-base-32.
        pub hash: String,
        /// The advanced method's URL for the address; empty without one.
        pub url: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonMailEncryptionSmimeCertificate {
        pub subject: String,
        pub serial: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pem: Option<String>,
    }

    /// How mail to the person is encrypted (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonMailEncryption {
        /// `none`, `openpgp` or `smime`.
        pub choice: String,
        /// Whether the registered OpenPGP key has an encryption key valid now.
        #[serde(rename = "openpgpUsable")]
        pub openpgp_usable: bool,
        /// Whether the person's userSMIMECertificate holds a certificate that can
        /// receive now.
        #[serde(rename = "smimeUsable")]
        pub smime_usable: bool,
        /// That certificate's subject and serial, or null. `pem` is the certificate
        /// the portal's download saves.
        #[serde(rename = "smimeCertificate")]
        pub smime_certificate: Option<Answer200ViewPersonMailEncryptionSmimeCertificate>,
        /// Why no S/MIME certificate on the entry can receive, in English; empty
        /// otherwise.
        #[serde(rename = "smimeProblem")]
        pub smime_problem: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPerson {
        pub username: String,
        /// The address on the person's entry.
        pub mail: String,
        pub key: Option<Answer200ViewPersonKey>,
        pub challenge: Option<Answer200ViewPersonChallenge>,
        /// The person's Web Key Directory publication (#1955).
        pub wkd: Answer200ViewPersonWkd,
        /// How mail to the person is encrypted (#1955).
        #[serde(rename = "mailEncryption")]
        pub mail_encryption: Answer200ViewPersonMailEncryption,
    }

    /// The realm's Web Key Directory: its switch and the domains it serves.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewWkd {
        pub enabled: bool,
        pub domains: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200View {
        /// The person asked about; empty for none.
        pub user: String,
        /// Whether `user` names a person of this realm.
        pub found: bool,
        pub person: Option<Answer200ViewPerson>,
        /// The realm's Web Key Directory: its switch and the domains it serves.
        pub wkd: Answer200ViewWkd,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        /// `challenge`: the text the person signs, and when it lapses; null for
        /// every other act.
        pub challenge: Option<Answer200Challenge>,
        pub view: Answer200View,
    }
}

/// Set a person's S/MIME certificate (#1955)
pub mod set_smime_certificate {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/openpgp/smime";
    pub const OPERATION_ID: &str = "setSmimeCertificate";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, by username.
        pub user: String,
        /// The certificate; empty removes it.
        pub certificate: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    /// The person's outstanding registration challenge (#1955): the text to sign
    /// with `gpg --clearsign`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Challenge {
        pub text: String,
        /// When it lapses, ISO 8601.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKeyAttestedKeysItem {
        pub fingerprint: String,
        pub slot: String,
        #[serde(rename = "touchPolicy")]
        pub touch_policy: String,
    }

    /// What a YubiKey's verified attestation said of an OpenPGP key (#3148).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKeyAttested {
        /// The device's serial number, as in the hardware token register.
        pub serial: String,
        /// Its firmware version; empty when not stated.
        pub firmware: String,
        /// Its form factor; empty when not stated.
        #[serde(rename = "formFactor")]
        pub form_factor: String,
        /// Whether every key of it that signs or is encrypted to was attested.
        pub whole: bool,
        /// The attested keys: the fingerprint, the device's slot (`SIG`, `DEC` or
        /// `AUT`) and its touch policy (`never`, `cached` or `always`).
        pub keys: Vec<Answer200ViewPersonKeyAttestedKeysItem>,
        /// The fingerprints of the keys that sign or are encrypted to and were not
        /// attested.
        pub missing: Vec<String>,
        /// When it was verified, ISO 8601.
        #[serde(rename = "verifiedAt")]
        pub verified_at: String,
    }

    /// The person's registered OpenPGP public key (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKey {
        /// The fingerprint, lower-case hex: 40 characters for a v4 key, 64 for a v6
        /// one.
        pub fingerprint: String,
        /// The key version, 4 or 6.
        pub version: i64,
        /// The primary key's algorithm, as openpgp.js names it (`ed25519`,
        /// `eddsaLegacy ed25519Legacy`, `ecdsa nistP256`, `rsaEncryptSign 4096`).
        pub algorithm: String,
        /// The encryption key's algorithm; empty for a key with none valid when
        /// registered.
        pub encryption: String,
        /// The user ids that carried the entry's address when it was registered.
        #[serde(rename = "userIds")]
        pub user_ids: Vec<String>,
        /// When the key was made, ISO 8601.
        pub created: String,
        /// When it expires, ISO 8601; empty for never.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
        /// When it was registered, ISO 8601.
        #[serde(rename = "registeredAt")]
        pub registered_at: String,
        /// Where: `portal` or `api`.
        #[serde(rename = "registeredVia")]
        pub registered_via: String,
        /// The public key, ASCII-armored.
        pub armored: String,
        /// Whether mail encrypted to this key is AEAD-protected (ASVS 5.0.0
        /// 11.3.5): true when this service writes a version 2 SEIPD packet to it
        /// (RFC 9580), which a key that advertises SEIPD version 2 in its
        /// self-signature's Features, and every post-quantum (RFC 9980) key, gets;
        /// false for a key that does not advertise it, which gets a version 1 SEIPD
        /// (CFB with a modification detection code). A newer OpenPGP key can enable
        /// it.
        pub aead: bool,
        /// The device that holds the key, as its attestation said (#3148); null
        /// when no device attested it.
        pub attested: Option<Answer200ViewPersonKeyAttested>,
    }

    /// The person's outstanding registration challenge (#1955): the text to sign
    /// with `gpg --clearsign`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonChallenge {
        pub text: String,
        /// When it lapses, ISO 8601.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }

    /// The person's Web Key Directory publication (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonWkd {
        /// Whether the realm answers the Web Key Directory (`openpgp.wkd`).
        pub enabled: bool,
        /// Whether the person chose to publish their key.
        #[serde(rename = "optedIn")]
        pub opted_in: bool,
        /// Whether it is answered now: a key, the choice, the realm's switch and a
        /// domain the realm serves.
        pub published: bool,
        /// Whether the domain of the person's address is one the realm's directory
        /// serves.
        #[serde(rename = "domainServed")]
        pub domain_served: bool,
        /// The hashed local part of the person's address, z-base-32.
        pub hash: String,
        /// The advanced method's URL for the address; empty without one.
        pub url: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonMailEncryptionSmimeCertificate {
        pub subject: String,
        pub serial: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pem: Option<String>,
    }

    /// How mail to the person is encrypted (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonMailEncryption {
        /// `none`, `openpgp` or `smime`.
        pub choice: String,
        /// Whether the registered OpenPGP key has an encryption key valid now.
        #[serde(rename = "openpgpUsable")]
        pub openpgp_usable: bool,
        /// Whether the person's userSMIMECertificate holds a certificate that can
        /// receive now.
        #[serde(rename = "smimeUsable")]
        pub smime_usable: bool,
        /// That certificate's subject and serial, or null. `pem` is the certificate
        /// the portal's download saves.
        #[serde(rename = "smimeCertificate")]
        pub smime_certificate: Option<Answer200ViewPersonMailEncryptionSmimeCertificate>,
        /// Why no S/MIME certificate on the entry can receive, in English; empty
        /// otherwise.
        #[serde(rename = "smimeProblem")]
        pub smime_problem: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPerson {
        pub username: String,
        /// The address on the person's entry.
        pub mail: String,
        pub key: Option<Answer200ViewPersonKey>,
        pub challenge: Option<Answer200ViewPersonChallenge>,
        /// The person's Web Key Directory publication (#1955).
        pub wkd: Answer200ViewPersonWkd,
        /// How mail to the person is encrypted (#1955).
        #[serde(rename = "mailEncryption")]
        pub mail_encryption: Answer200ViewPersonMailEncryption,
    }

    /// The realm's Web Key Directory: its switch and the domains it serves.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewWkd {
        pub enabled: bool,
        pub domains: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200View {
        /// The person asked about; empty for none.
        pub user: String,
        /// Whether `user` names a person of this realm.
        pub found: bool,
        pub person: Option<Answer200ViewPerson>,
        /// The realm's Web Key Directory: its switch and the domains it serves.
        pub wkd: Answer200ViewWkd,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        /// `challenge`: the text the person signs, and when it lapses; null for
        /// every other act.
        pub challenge: Option<Answer200Challenge>,
        pub view: Answer200View,
    }
}

/// Stop publishing a person's OpenPGP key (#1955)
pub mod withdraw_open_pgp_key {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/openpgp/withdraw";
    pub const OPERATION_ID: &str = "withdrawOpenPgpKey";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The person, by username.
        pub user: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    /// The person's outstanding registration challenge (#1955): the text to sign
    /// with `gpg --clearsign`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Challenge {
        pub text: String,
        /// When it lapses, ISO 8601.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKeyAttestedKeysItem {
        pub fingerprint: String,
        pub slot: String,
        #[serde(rename = "touchPolicy")]
        pub touch_policy: String,
    }

    /// What a YubiKey's verified attestation said of an OpenPGP key (#3148).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKeyAttested {
        /// The device's serial number, as in the hardware token register.
        pub serial: String,
        /// Its firmware version; empty when not stated.
        pub firmware: String,
        /// Its form factor; empty when not stated.
        #[serde(rename = "formFactor")]
        pub form_factor: String,
        /// Whether every key of it that signs or is encrypted to was attested.
        pub whole: bool,
        /// The attested keys: the fingerprint, the device's slot (`SIG`, `DEC` or
        /// `AUT`) and its touch policy (`never`, `cached` or `always`).
        pub keys: Vec<Answer200ViewPersonKeyAttestedKeysItem>,
        /// The fingerprints of the keys that sign or are encrypted to and were not
        /// attested.
        pub missing: Vec<String>,
        /// When it was verified, ISO 8601.
        #[serde(rename = "verifiedAt")]
        pub verified_at: String,
    }

    /// The person's registered OpenPGP public key (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonKey {
        /// The fingerprint, lower-case hex: 40 characters for a v4 key, 64 for a v6
        /// one.
        pub fingerprint: String,
        /// The key version, 4 or 6.
        pub version: i64,
        /// The primary key's algorithm, as openpgp.js names it (`ed25519`,
        /// `eddsaLegacy ed25519Legacy`, `ecdsa nistP256`, `rsaEncryptSign 4096`).
        pub algorithm: String,
        /// The encryption key's algorithm; empty for a key with none valid when
        /// registered.
        pub encryption: String,
        /// The user ids that carried the entry's address when it was registered.
        #[serde(rename = "userIds")]
        pub user_ids: Vec<String>,
        /// When the key was made, ISO 8601.
        pub created: String,
        /// When it expires, ISO 8601; empty for never.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
        /// When it was registered, ISO 8601.
        #[serde(rename = "registeredAt")]
        pub registered_at: String,
        /// Where: `portal` or `api`.
        #[serde(rename = "registeredVia")]
        pub registered_via: String,
        /// The public key, ASCII-armored.
        pub armored: String,
        /// Whether mail encrypted to this key is AEAD-protected (ASVS 5.0.0
        /// 11.3.5): true when this service writes a version 2 SEIPD packet to it
        /// (RFC 9580), which a key that advertises SEIPD version 2 in its
        /// self-signature's Features, and every post-quantum (RFC 9980) key, gets;
        /// false for a key that does not advertise it, which gets a version 1 SEIPD
        /// (CFB with a modification detection code). A newer OpenPGP key can enable
        /// it.
        pub aead: bool,
        /// The device that holds the key, as its attestation said (#3148); null
        /// when no device attested it.
        pub attested: Option<Answer200ViewPersonKeyAttested>,
    }

    /// The person's outstanding registration challenge (#1955): the text to sign
    /// with `gpg --clearsign`.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonChallenge {
        pub text: String,
        /// When it lapses, ISO 8601.
        #[serde(rename = "expiresAt")]
        pub expires_at: String,
    }

    /// The person's Web Key Directory publication (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonWkd {
        /// Whether the realm answers the Web Key Directory (`openpgp.wkd`).
        pub enabled: bool,
        /// Whether the person chose to publish their key.
        #[serde(rename = "optedIn")]
        pub opted_in: bool,
        /// Whether it is answered now: a key, the choice, the realm's switch and a
        /// domain the realm serves.
        pub published: bool,
        /// Whether the domain of the person's address is one the realm's directory
        /// serves.
        #[serde(rename = "domainServed")]
        pub domain_served: bool,
        /// The hashed local part of the person's address, z-base-32.
        pub hash: String,
        /// The advanced method's URL for the address; empty without one.
        pub url: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonMailEncryptionSmimeCertificate {
        pub subject: String,
        pub serial: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pem: Option<String>,
    }

    /// How mail to the person is encrypted (#1955).
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPersonMailEncryption {
        /// `none`, `openpgp` or `smime`.
        pub choice: String,
        /// Whether the registered OpenPGP key has an encryption key valid now.
        #[serde(rename = "openpgpUsable")]
        pub openpgp_usable: bool,
        /// Whether the person's userSMIMECertificate holds a certificate that can
        /// receive now.
        #[serde(rename = "smimeUsable")]
        pub smime_usable: bool,
        /// That certificate's subject and serial, or null. `pem` is the certificate
        /// the portal's download saves.
        #[serde(rename = "smimeCertificate")]
        pub smime_certificate: Option<Answer200ViewPersonMailEncryptionSmimeCertificate>,
        /// Why no S/MIME certificate on the entry can receive, in English; empty
        /// otherwise.
        #[serde(rename = "smimeProblem")]
        pub smime_problem: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewPerson {
        pub username: String,
        /// The address on the person's entry.
        pub mail: String,
        pub key: Option<Answer200ViewPersonKey>,
        pub challenge: Option<Answer200ViewPersonChallenge>,
        /// The person's Web Key Directory publication (#1955).
        pub wkd: Answer200ViewPersonWkd,
        /// How mail to the person is encrypted (#1955).
        #[serde(rename = "mailEncryption")]
        pub mail_encryption: Answer200ViewPersonMailEncryption,
    }

    /// The realm's Web Key Directory: its switch and the domains it serves.
    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ViewWkd {
        pub enabled: bool,
        pub domains: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200View {
        /// The person asked about; empty for none.
        pub user: String,
        /// Whether `user` names a person of this realm.
        pub found: bool,
        pub person: Option<Answer200ViewPerson>,
        /// The realm's Web Key Directory: its switch and the domains it serves.
        pub wkd: Answer200ViewWkd,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub message: String,
        /// `challenge`: the text the person signs, and when it lapses; null for
        /// every other act.
        pub challenge: Option<Answer200Challenge>,
        pub view: Answer200View,
    }
}

/// Which applications may reach which, decided in advance
pub mod get_permissions {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/permissions";
    pub const OPERATION_ID: &str = "getPermissions";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ResourcesItemPermissionsItemGrantedToItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub asked: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ResourcesItemPermissionsItem {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub name: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub description: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub id: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub raw: Option<Option<String>>,
        #[serde(rename = "grantedTo", default, skip_serializing_if = "Option::is_none")]
        pub granted_to: Option<Vec<Answer200ResourcesItemPermissionsItemGrantedToItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ResourcesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(rename = "baseUri", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub base_uri: Option<Option<String>>,
        #[serde(rename = "rawBaseUri", default, skip_serializing_if = "Option::is_none")]
        pub raw_base_uri: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub permissions: Option<Vec<Answer200ResourcesItemPermissionsItem>>,
        #[serde(rename = "grantsHeld", default, skip_serializing_if = "Option::is_none")]
        pub grants_held: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Counts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resources: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub permissions: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unidentified: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub grants: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dangling: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unused: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ungranted: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub clients: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resources: Option<Vec<Answer200ResourcesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub permissions: Option<sts_model_management_components_3::WithClientClientNamePermissionId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub grants: Option<sts_model_management_components_3::WithApplicationsGrantsLines>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counts: Option<Answer200Counts>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub graph: Option<sts_model_management_components_4::WithRealmIssuerNodes2>,
    }
}

/// Expose one permission on an application
pub mod define_permission {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/permissions/define-permission";
    pub const OPERATION_ID: &str = "definePermission";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The application that exposes it.
        pub resource: String,
        /// The permission name — the word a client will send inside a `scope`.
        pub name: String,
        /// Optional prose, shown wherever the permission is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors136;
}

/// Grant a client application a permission on another one
pub mod grant_permission {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/permissions/grant-permission";
    pub const OPERATION_ID: &str = "grantPermission";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The application that WILL ASK — the one whose `client_id` appears on the
        /// token request. Not the one exposing the API.
        pub client: String,
        /// The whole permission identifier, base URI and name together.
        pub permission: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors136;
}

/// Which applications are joined to each other by delegated permissions
pub mod get_permission_groups {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/permissions/groups";
    pub const OPERATION_ID: &str = "getPermissionGroups";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(rename = "groupsPage", default, skip_serializing_if = "Option::is_none")]
        pub groups_page: Option<i64>,
        #[serde(rename = "groupGrantsPage", default, skip_serializing_if = "Option::is_none")]
        pub group_grants_page: Option<i64>,
        #[serde(rename = "groupPermissionsPage", default, skip_serializing_if = "Option::is_none")]
        pub group_permissions_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Counts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub clusters: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub applications: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub largest: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub alone: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub joined: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GroupsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub members: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counts: Option<sts_model_management_components_3::WithApplicationsGrantsLines2>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Group {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub members: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counts: Option<sts_model_management_components_3::WithApplicationsGrantsLines2>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub application: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counts: Option<Answer200Counts>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<Vec<Answer200GroupsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_4::WithPagePagesPerPage2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub group: Option<Answer200Group>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub grants: Option<sts_model_management_components_3::WithApplicationsGrantsLines>,
        #[serde(rename = "grantsPaging", default, skip_serializing_if = "Option::is_none")]
        pub grants_paging: Option<sts_model_management_components_4::WithPagePagesPerPage2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub permissions: Option<sts_model_management_components_3::WithClientClientNamePermissionId>,
        #[serde(rename = "permissionsPaging", default, skip_serializing_if = "Option::is_none")]
        pub permissions_paging: Option<sts_model_management_components_4::WithPagePagesPerPage2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub graph: Option<sts_model_management_components_4::WithRealmIssuerNodes2>,
    }
}

/// Stop exposing a permission
pub mod remove_permission {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/permissions/remove-permission";
    pub const OPERATION_ID: &str = "removePermission";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The application that exposes it.
        pub resource: String,
        /// The permission name.
        pub name: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors136;
}

/// Take a permission away from a client application
pub mod revoke_permission {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/permissions/revoke-permission";
    pub const OPERATION_ID: &str = "revokePermission";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The application holding it.
        pub client: String,
        /// The whole permission identifier.
        pub permission: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors136;
}

/// Give an application the base URI its permissions hang off
pub mod set_permission_base {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/permissions/set-permission-base";
    pub const OPERATION_ID: &str = "setPermissionBase";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The application that EXPOSES the API, by its identifier exactly as
        /// `ou=applications` holds it.
        pub resource: String,
        /// An absolute URI. Empty clears it.
        #[serde(rename = "baseUri", default, skip_serializing_if = "Option::is_none")]
        pub base_uri: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors136;
}

/// Started post-login activities in this realm (#1111)
pub mod get_post_login_activities {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/post-login-activities";
    pub const OPERATION_ID: &str = "getPostLoginActivities";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groupq: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groupfrom: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200LimitsIntervalDays {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub min: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub max: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dflt: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200LimitsMaxMails {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub min: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub max: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dflt: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200LimitsPerRun {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub min: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub max: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dflt: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200LimitsGroups {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub max: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Limits {
        #[serde(rename = "intervalDays", default, skip_serializing_if = "Option::is_none")]
        pub interval_days: Option<Answer200LimitsIntervalDays>,
        #[serde(rename = "maxMails", default, skip_serializing_if = "Option::is_none")]
        pub max_mails: Option<Answer200LimitsMaxMails>,
        #[serde(rename = "perRun", default, skip_serializing_if = "Option::is_none")]
        pub per_run: Option<Answer200LimitsPerRun>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<Answer200LimitsGroups>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GroupChooserChosenItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub asked: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub cn: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub dn: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub found: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GroupChooserPaneShownItem {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub cn: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dn: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GroupChooserPane {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub matched: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub from: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub shown: Option<Vec<Answer200GroupChooserPaneShownItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GroupChooser {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub search: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub chosen: Option<Vec<Answer200GroupChooserChosenItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pane: Option<Answer200GroupChooserPane>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200StartedItemRun {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cursor: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub passes: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub read: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mailed: Option<f64>,
        #[serde(rename = "notDue", default, skip_serializing_if = "Option::is_none")]
        pub not_due: Option<f64>,
        #[serde(rename = "heldBack", default, skip_serializing_if = "Option::is_none")]
        pub held_back: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refused: Option<f64>,
        #[serde(rename = "lastRunAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_run_at: Option<Option<String>>,
        #[serde(rename = "lastSummary", default, skip_serializing_if = "Option::is_none")]
        pub last_summary: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200StartedItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub run: Option<Answer200StartedItemRun>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub activity: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<Vec<String>>,
        #[serde(rename = "intervalDays", default, skip_serializing_if = "Option::is_none")]
        pub interval_days: Option<f64>,
        #[serde(rename = "maxMails", default, skip_serializing_if = "Option::is_none")]
        pub max_mails: Option<f64>,
        #[serde(rename = "perRun", default, skip_serializing_if = "Option::is_none")]
        pub per_run: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(rename = "startedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub started_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(rename = "startedBy", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub started_by: Option<Option<String>>,
        #[serde(rename = "changedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub changed_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(rename = "changedBy", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub changed_by: Option<Option<String>>,
        #[serde(rename = "endedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub ended_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub job: Option<String>,
        #[serde(rename = "everyMinutes", default, skip_serializing_if = "Option::is_none")]
        pub every_minutes: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub activities: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub limits: Option<Answer200Limits>,
        #[serde(rename = "mailAvailable", default, skip_serializing_if = "Option::is_none")]
        pub mail_available: Option<bool>,
        #[serde(rename = "activityEnabled", default, skip_serializing_if = "Option::is_none")]
        pub activity_enabled: Option<bool>,
        #[serde(rename = "enabledActivities", default, skip_serializing_if = "Option::is_none")]
        pub enabled_activities: Option<Vec<String>>,
        #[serde(rename = "groupChooser", default, skip_serializing_if = "Option::is_none")]
        pub group_chooser: Option<Answer200GroupChooser>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub started: Option<Vec<Answer200StartedItem>>,
    }
}

/// End a started post-login activity
pub mod end_post_login_activity {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/post-login-activities/end";
    pub const OPERATION_ID: &str = "endPostLoginActivity";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The started activity.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors187;
}

/// Pause a started post-login activity
pub mod pause_post_login_activity {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/post-login-activities/pause";
    pub const OPERATION_ID: &str = "pausePostLoginActivity";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The started activity.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors187;
}

/// Resume a paused post-login activity
pub mod resume_post_login_activity {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/post-login-activities/resume";
    pub const OPERATION_ID: &str = "resumePostLoginActivity";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The started activity.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors187;
}

/// Start a post-login activity
pub mod start_post_login_activity {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/post-login-activities/start";
    pub const OPERATION_ID: &str = "startPostLoginActivity";

    /// The post-login activity: `pqc-passkey-migration` (a post-quantum passkey,
    /// the default), `pqc-mail-encryption` (a post-quantum mail-encryption key:
    /// OpenPGP or S/MIME) or `piv-reissue` (a new PIV slot certificate, #2009).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyActivity {
        #[serde(rename = "pqc-passkey-migration")]
        PqcPasskeyMigration,
        #[serde(rename = "pqc-mail-encryption")]
        PqcMailEncryption,
        #[serde(rename = "piv-reissue")]
        PivReissue,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The post-login activity: `pqc-passkey-migration` (a post-quantum
        /// passkey, the default), `pqc-mail-encryption` (a post-quantum
        /// mail-encryption key: OpenPGP or S/MIME) or `piv-reissue` (a new PIV slot
        /// certificate, #2009).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub activity: Option<BodyActivity>,
        /// Groups' cns or DNs, the people being the union of their members; empty
        /// or absent for everybody in the realm.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<Vec<String>>,
        /// Days between two mails to one person (default 7).
        #[serde(rename = "intervalDays", default, skip_serializing_if = "Option::is_none")]
        pub interval_days: Option<i64>,
        /// The most mails one person is sent (default 3).
        #[serde(rename = "maxMails", default, skip_serializing_if = "Option::is_none")]
        pub max_mails: Option<i64>,
        /// People read per run of the job (default 1000).
        #[serde(rename = "perRun", default, skip_serializing_if = "Option::is_none")]
        pub per_run: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors187;
}

/// Approve a self-registration
pub mod post_registration_approve {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/registration/approve";
    pub const OPERATION_ID: &str = "postRegistrationApprove";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub username: String,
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
    }
}

/// Federation links on directory entries
pub mod get_registration_links {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/registration/links";
    pub const OPERATION_ID: &str = "getRegistrationLinks";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200RowsItem {
        pub username: String,
        pub relationship: String,
        pub subject: String,
        pub value: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub rows: Vec<Answer200RowsItem>,
    }
}

/// Revoke one federation link
pub mod post_registration_links_revoke {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/registration/links/revoke";
    pub const OPERATION_ID: &str = "postRegistrationLinksRevoke";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub username: String,
        pub value: String,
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
    }
}

/// Pending and inactive self-registrations
pub mod get_registration_pending {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/registration/pending";
    pub const OPERATION_ID: &str = "getRegistrationPending";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PeopleItem {
        pub username: String,
        pub status: String,
        pub mail: String,
        pub origin: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Counts {
        pub pending: i64,
        #[serde(rename = "pending-verification")]
        pub pending_verification: i64,
        #[serde(rename = "pending-approval")]
        pub pending_approval: i64,
        pub inactive: i64,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        pub ok: bool,
        pub people: Vec<Answer200PeopleItem>,
        pub counts: Answer200Counts,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<serde_json::Value>,
    }
}

/// Reject a self-registration
pub mod post_registration_reject {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/registration/reject";
    pub const OPERATION_ID: &str = "postRegistrationReject";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub username: String,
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
    }
}

/// Where this realm pushes service accounts' rotated passwords (#221)
pub mod get_secret_destinations {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/secret-destinations";
    pub const OPERATION_ID: &str = "getSecretDestinations";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(rename = "destinationsPage", default, skip_serializing_if = "Option::is_none")]
        pub destinations_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DestinationsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub provider: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub payload: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub usable: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub problems: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub location: Option<sts_model_management_components_2::WithProviderPayloadRegion>,
        #[serde(rename = "credentialSet", default, skip_serializing_if = "Option::is_none")]
        pub credential_set: Option<bool>,
        #[serde(rename = "credentialShape", default, skip_serializing_if = "Option::is_none")]
        pub credential_shape: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub destinations: Option<Vec<Answer200DestinationsItem>>,
        #[serde(rename = "destinationsPaging", default, skip_serializing_if = "Option::is_none")]
        pub destinations_paging: Option<sts_model_management_components_4::WithPagePagesPerPage2>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub matched: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub providers: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub payloads: Option<Vec<String>>,
        /// What each provider's credential is.
        #[serde(rename = "credentialShapes", default, skip_serializing_if = "Option::is_none")]
        pub credential_shapes: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "fileAllowed", default, skip_serializing_if = "Option::is_none")]
        pub file_allowed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub family: Option<String>,
    }
}

/// Add a secret push destination
pub mod add_secret_destination {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/secret-destinations/add-destination";
    pub const OPERATION_ID: &str = "addSecretDestination";

    /// aws, gcp, azure, vault, or file (development mode only).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyProvider {
        #[serde(rename = "aws")]
        Aws,
        #[serde(rename = "gcp")]
        Gcp,
        #[serde(rename = "azure")]
        Azure,
        #[serde(rename = "vault")]
        Vault,
        #[serde(rename = "file")]
        File,
    }

    /// password (the bare password) or json ({username, password, realm,
    /// rotatedAt}).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyPayload {
        #[serde(rename = "password")]
        Password,
        #[serde(rename = "json")]
        Json,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The destination's application identifier (add only): the entry it is
        /// filed under in ou=applications.
        pub identifier: String,
        /// What to call it on a page.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// aws, gcp, azure, vault, or file (development mode only).
        pub provider: BodyProvider,
        /// password (the bare password) or json ({username, password, realm,
        /// rotatedAt}).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub payload: Option<BodyPayload>,
        /// aws: the region. Required for aws.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub region: Option<String>,
        /// gcp: the project a short secret name is in.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub project: Option<String>,
        /// azure: the vault URL; vault: its address. https only. Required for azure
        /// and vault.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub endpoint: Option<String>,
        /// vault: the KV version 2 mount; secret when empty.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mount: Option<String>,
        /// vault, password payload: the field written; value when empty.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub field: Option<String>,
        /// file: the absolute directory a secret name is a file in. Required for
        /// file.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub directory: Option<String>,
        /// vault: PEM certificates of the CA its listener chains to.
        #[serde(rename = "caCertificates", default, skip_serializing_if = "Option::is_none")]
        pub ca_certificates: Option<String>,
        /// The WRITE credential, write-only: never returned, drawn or logged. aws:
        /// JSON {accessKeyId, secretAccessKey[, sessionToken]}; gcp: a service
        /// account key's JSON; azure: JSON {tenantId, clientId, clientSecret};
        /// vault: a token. Required for every provider but file. On a change, empty
        /// keeps the one set. vault: one word, with no white space.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub credential: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors177;
}

/// What a secret destination may be added with, and which of it is required
pub mod get_new_secret_destination_form {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/secret-destinations/new";
    pub const OPERATION_ID: &str = "getNewSecretDestinationForm";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_2::NewSecretDestinationForm;
}

/// Remove a secret push destination
pub mod remove_secret_destination {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/secret-destinations/remove-destination";
    pub const OPERATION_ID: &str = "removeSecretDestination";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The destination: its entry's DN, as the register answers it, or its
        /// identifier.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors177;
}

/// Write a canary version to a test secret
pub mod test_secret_destination {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/secret-destinations/test-push";
    pub const OPERATION_ID: &str = "testSecretDestination";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The destination: its entry's DN, as the register answers it, or its
        /// identifier.
        pub id: String,
        /// The test secret.
        #[serde(rename = "secretName")]
        pub secret_name: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors177;
}

/// Change a secret push destination
pub mod update_secret_destination {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/secret-destinations/update-destination";
    pub const OPERATION_ID: &str = "updateSecretDestination";

    /// aws, gcp, azure, vault, or file (development mode only).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyProvider {
        #[serde(rename = "aws")]
        Aws,
        #[serde(rename = "gcp")]
        Gcp,
        #[serde(rename = "azure")]
        Azure,
        #[serde(rename = "vault")]
        Vault,
        #[serde(rename = "file")]
        File,
    }

    /// password (the bare password) or json ({username, password, realm,
    /// rotatedAt}).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyPayload {
        #[serde(rename = "password")]
        Password,
        #[serde(rename = "json")]
        Json,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The destination: its entry's DN, as the register answers it, or its
        /// identifier.
        pub id: String,
        /// What to call it on a page.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// aws, gcp, azure, vault, or file (development mode only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub provider: Option<BodyProvider>,
        /// password (the bare password) or json ({username, password, realm,
        /// rotatedAt}).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub payload: Option<BodyPayload>,
        /// aws: the region.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub region: Option<String>,
        /// gcp: the project a short secret name is in.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub project: Option<String>,
        /// azure: the vault URL; vault: its address. https only.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub endpoint: Option<String>,
        /// vault: the KV version 2 mount; secret when empty.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mount: Option<String>,
        /// vault, password payload: the field written; value when empty.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub field: Option<String>,
        /// file: the absolute directory a secret name is a file in.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub directory: Option<String>,
        /// vault: PEM certificates of the CA its listener chains to.
        #[serde(rename = "caCertificates", default, skip_serializing_if = "Option::is_none")]
        pub ca_certificates: Option<String>,
        /// The WRITE credential, write-only: never returned, drawn or logged. aws:
        /// JSON {accessKeyId, secretAccessKey[, sessionToken]}; gcp: a service
        /// account key's JSON; azure: JSON {tenantId, clientId, clientSecret};
        /// vault: a token. On a change, empty keeps the one set.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub credential: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors177;
}

/// Reads `value` as the JSON body of `operation_id`; `None` when the
/// operation takes no JSON body.
pub fn read_body(operation_id: &str, value: &serde_json::Value)
    -> Option<Result<(), serde_json::Error>> {
    match operation_id {
        "addAttributeSource" => Some(serde_json::from_value::<add_attribute_source::Body>(value.clone()).map(|_| ())),
        "refreshAttributeSourcePerson" => Some(serde_json::from_value::<refresh_attribute_source_person::Body>(value.clone()).map(|_| ())),
        "refreshAttributeSource" => Some(serde_json::from_value::<refresh_attribute_source::Body>(value.clone()).map(|_| ())),
        "removeAttributeSource" => Some(serde_json::from_value::<remove_attribute_source::Body>(value.clone()).map(|_| ())),
        "testAttributeSource" => Some(serde_json::from_value::<test_attribute_source::Body>(value.clone()).map(|_| ())),
        "updateAttributeSource" => Some(serde_json::from_value::<update_attribute_source::Body>(value.clone()).map(|_| ())),
        "forgetUserConsent" => Some(serde_json::from_value::<forget_user_consent::Body>(value.clone()).map(|_| ())),
        "grantGlobalConsent" => Some(serde_json::from_value::<grant_global_consent::Body>(value.clone()).map(|_| ())),
        "revokeApplicationConsent" => Some(serde_json::from_value::<revoke_application_consent::Body>(value.clone()).map(|_| ())),
        "revokeConsent" => Some(serde_json::from_value::<revoke_consent::Body>(value.clone()).map(|_| ())),
        "revokeGlobalConsent" => Some(serde_json::from_value::<revoke_global_consent::Body>(value.clone()).map(|_| ())),
        "reportDeviceCompliance" => Some(serde_json::from_value::<report_device_compliance::Body>(value.clone()).map(|_| ())),
        "addDeviceKey" => Some(serde_json::from_value::<add_device_key::Body>(value.clone()).map(|_| ())),
        "createDevice" => Some(serde_json::from_value::<create_device::Body>(value.clone()).map(|_| ())),
        "removeDevice" => Some(serde_json::from_value::<remove_device::Body>(value.clone()).map(|_| ())),
        "removeDeviceKey" => Some(serde_json::from_value::<remove_device_key::Body>(value.clone()).map(|_| ())),
        "setDeviceCompliance" => Some(serde_json::from_value::<set_device_compliance::Body>(value.clone()).map(|_| ())),
        "setDeviceStatus" => Some(serde_json::from_value::<set_device_status::Body>(value.clone()).map(|_| ())),
        "updateDevice" => Some(serde_json::from_value::<update_device::Body>(value.clone()).map(|_| ())),
        "assignOathToken" => Some(serde_json::from_value::<assign_oath_token::Body>(value.clone()).map(|_| ())),
        "assignYubiOtp" => Some(serde_json::from_value::<assign_yubi_otp::Body>(value.clone()).map(|_| ())),
        "enrolPivCertificate" => Some(serde_json::from_value::<enrol_piv_certificate::Body>(value.clone()).map(|_| ())),
        "importPskcSeedFile" => Some(serde_json::from_value::<import_pskc_seed_file::Body>(value.clone()).map(|_| ())),
        "importYubiOtpCsv" => Some(serde_json::from_value::<import_yubi_otp_csv::Body>(value.clone()).map(|_| ())),
        "issueUserSshCertificate" => Some(serde_json::from_value::<issue_user_ssh_certificate::Body>(value.clone()).map(|_| ())),
        "reportHardwareTokenLost" => Some(serde_json::from_value::<report_hardware_token_lost::Body>(value.clone()).map(|_| ())),
        "mergeHardwareTokens" => Some(serde_json::from_value::<merge_hardware_tokens::Body>(value.clone()).map(|_| ())),
        "nameHardwareTokenMaker" => Some(serde_json::from_value::<name_hardware_token_maker::Body>(value.clone()).map(|_| ())),
        "nameOathTokenMaker" => Some(serde_json::from_value::<name_oath_token_maker::Body>(value.clone()).map(|_| ())),
        "recoverEscrowedPivKey" => Some(serde_json::from_value::<recover_escrowed_piv_key::Body>(value.clone()).map(|_| ())),
        "removeOathToken" => Some(serde_json::from_value::<remove_oath_token::Body>(value.clone()).map(|_| ())),
        "removeYubiOtp" => Some(serde_json::from_value::<remove_yubi_otp::Body>(value.clone()).map(|_| ())),
        "revokeUserSshCertificate" => Some(serde_json::from_value::<revoke_user_ssh_certificate::Body>(value.clone()).map(|_| ())),
        "unblockHardwareToken" => Some(serde_json::from_value::<unblock_hardware_token::Body>(value.clone()).map(|_| ())),
        "addYkvalClient" => Some(serde_json::from_value::<add_ykval_client::Body>(value.clone()).map(|_| ())),
        "removeYkvalClient" => Some(serde_json::from_value::<remove_ykval_client::Body>(value.clone()).map(|_| ())),
        "attestOpenPgpKey" => Some(serde_json::from_value::<attest_open_pgp_key::Body>(value.clone()).map(|_| ())),
        "issueOpenPgpChallenge" => Some(serde_json::from_value::<issue_open_pgp_challenge::Body>(value.clone()).map(|_| ())),
        "setMailEncryption" => Some(serde_json::from_value::<set_mail_encryption::Body>(value.clone()).map(|_| ())),
        "publishOpenPgpKey" => Some(serde_json::from_value::<publish_open_pgp_key::Body>(value.clone()).map(|_| ())),
        "registerOpenPgpKey" => Some(serde_json::from_value::<register_open_pgp_key::Body>(value.clone()).map(|_| ())),
        "removeOpenPgpKey" => Some(serde_json::from_value::<remove_open_pgp_key::Body>(value.clone()).map(|_| ())),
        "setSmimeCertificate" => Some(serde_json::from_value::<set_smime_certificate::Body>(value.clone()).map(|_| ())),
        "withdrawOpenPgpKey" => Some(serde_json::from_value::<withdraw_open_pgp_key::Body>(value.clone()).map(|_| ())),
        "definePermission" => Some(serde_json::from_value::<define_permission::Body>(value.clone()).map(|_| ())),
        "grantPermission" => Some(serde_json::from_value::<grant_permission::Body>(value.clone()).map(|_| ())),
        "removePermission" => Some(serde_json::from_value::<remove_permission::Body>(value.clone()).map(|_| ())),
        "revokePermission" => Some(serde_json::from_value::<revoke_permission::Body>(value.clone()).map(|_| ())),
        "setPermissionBase" => Some(serde_json::from_value::<set_permission_base::Body>(value.clone()).map(|_| ())),
        "endPostLoginActivity" => Some(serde_json::from_value::<end_post_login_activity::Body>(value.clone()).map(|_| ())),
        "pausePostLoginActivity" => Some(serde_json::from_value::<pause_post_login_activity::Body>(value.clone()).map(|_| ())),
        "resumePostLoginActivity" => Some(serde_json::from_value::<resume_post_login_activity::Body>(value.clone()).map(|_| ())),
        "startPostLoginActivity" => Some(serde_json::from_value::<start_post_login_activity::Body>(value.clone()).map(|_| ())),
        "postRegistrationApprove" => Some(serde_json::from_value::<post_registration_approve::Body>(value.clone()).map(|_| ())),
        "postRegistrationLinksRevoke" => Some(serde_json::from_value::<post_registration_links_revoke::Body>(value.clone()).map(|_| ())),
        "postRegistrationReject" => Some(serde_json::from_value::<post_registration_reject::Body>(value.clone()).map(|_| ())),
        "addSecretDestination" => Some(serde_json::from_value::<add_secret_destination::Body>(value.clone()).map(|_| ())),
        "removeSecretDestination" => Some(serde_json::from_value::<remove_secret_destination::Body>(value.clone()).map(|_| ())),
        "testSecretDestination" => Some(serde_json::from_value::<test_secret_destination::Body>(value.clone()).map(|_| ())),
        "updateSecretDestination" => Some(serde_json::from_value::<update_secret_destination::Body>(value.clone()).map(|_| ())),
        _ => None,
    }
}

/// Reads `value` as the JSON answer of `operation_id` for `status`;
/// `None` when the model gives that status no JSON answer.
pub fn read_answer(operation_id: &str, status: u16, value: &serde_json::Value)
    -> Option<Result<(), serde_json::Error>> {
    match (operation_id, status) {
        ("getAccountReview", 200) => Some(serde_json::from_value::<get_account_review::Answer200>(value.clone()).map(|_| ())),
        ("getAttributeSources", 200) => Some(serde_json::from_value::<get_attribute_sources::Answer200>(value.clone()).map(|_| ())),
        ("addAttributeSource", 200) => Some(serde_json::from_value::<add_attribute_source::Answer200>(value.clone()).map(|_| ())),
        ("getNewAttributeSourceForm", 200) => Some(serde_json::from_value::<get_new_attribute_source_form::Answer200>(value.clone()).map(|_| ())),
        ("refreshAttributeSourcePerson", 200) => Some(serde_json::from_value::<refresh_attribute_source_person::Answer200>(value.clone()).map(|_| ())),
        ("refreshAttributeSource", 200) => Some(serde_json::from_value::<refresh_attribute_source::Answer200>(value.clone()).map(|_| ())),
        ("removeAttributeSource", 200) => Some(serde_json::from_value::<remove_attribute_source::Answer200>(value.clone()).map(|_| ())),
        ("testAttributeSource", 200) => Some(serde_json::from_value::<test_attribute_source::Answer200>(value.clone()).map(|_| ())),
        ("updateAttributeSource", 200) => Some(serde_json::from_value::<update_attribute_source::Answer200>(value.clone()).map(|_| ())),
        ("getConsent", 200) => Some(serde_json::from_value::<get_consent::Answer200>(value.clone()).map(|_| ())),
        ("forgetUserConsent", 200) => Some(serde_json::from_value::<forget_user_consent::Answer200>(value.clone()).map(|_| ())),
        ("grantGlobalConsent", 200) => Some(serde_json::from_value::<grant_global_consent::Answer200>(value.clone()).map(|_| ())),
        ("revokeApplicationConsent", 200) => Some(serde_json::from_value::<revoke_application_consent::Answer200>(value.clone()).map(|_| ())),
        ("revokeConsent", 200) => Some(serde_json::from_value::<revoke_consent::Answer200>(value.clone()).map(|_| ())),
        ("revokeGlobalConsent", 200) => Some(serde_json::from_value::<revoke_global_consent::Answer200>(value.clone()).map(|_| ())),
        ("getDelegation", 200) => Some(serde_json::from_value::<get_delegation::Answer200>(value.clone()).map(|_| ())),
        ("getDelegationApplication", 200) => Some(serde_json::from_value::<get_delegation_application::Answer200>(value.clone()).map(|_| ())),
        ("getDelegationPolicy", 200) => Some(serde_json::from_value::<get_delegation_policy::Answer200>(value.clone()).map(|_| ())),
        ("getDelegationUser", 200) => Some(serde_json::from_value::<get_delegation_user::Answer200>(value.clone()).map(|_| ())),
        ("reportDeviceCompliance", 200) => Some(serde_json::from_value::<report_device_compliance::Answer200>(value.clone()).map(|_| ())),
        ("getDeviceRegistration", 200) => Some(serde_json::from_value::<get_device_registration::Answer200>(value.clone()).map(|_| ())),
        ("getDevices", 200) => Some(serde_json::from_value::<get_devices::Answer200>(value.clone()).map(|_| ())),
        ("addDeviceKey", 200) => Some(serde_json::from_value::<add_device_key::Answer200>(value.clone()).map(|_| ())),
        ("createDevice", 200) => Some(serde_json::from_value::<create_device::Answer200>(value.clone()).map(|_| ())),
        ("getDevicesMonitor", 200) => Some(serde_json::from_value::<get_devices_monitor::Answer200>(value.clone()).map(|_| ())),
        ("getNewDeviceForm", 200) => Some(serde_json::from_value::<get_new_device_form::Answer200>(value.clone()).map(|_| ())),
        ("removeDevice", 200) => Some(serde_json::from_value::<remove_device::Answer200>(value.clone()).map(|_| ())),
        ("removeDeviceKey", 200) => Some(serde_json::from_value::<remove_device_key::Answer200>(value.clone()).map(|_| ())),
        ("setDeviceCompliance", 200) => Some(serde_json::from_value::<set_device_compliance::Answer200>(value.clone()).map(|_| ())),
        ("setDeviceStatus", 200) => Some(serde_json::from_value::<set_device_status::Answer200>(value.clone()).map(|_| ())),
        ("updateDevice", 200) => Some(serde_json::from_value::<update_device::Answer200>(value.clone()).map(|_| ())),
        ("getHardwareTokens", 200) => Some(serde_json::from_value::<get_hardware_tokens::Answer200>(value.clone()).map(|_| ())),
        ("assignOathToken", 200) => Some(serde_json::from_value::<assign_oath_token::Answer200>(value.clone()).map(|_| ())),
        ("assignYubiOtp", 200) => Some(serde_json::from_value::<assign_yubi_otp::Answer200>(value.clone()).map(|_| ())),
        ("enrolPivCertificate", 200) => Some(serde_json::from_value::<enrol_piv_certificate::Answer200>(value.clone()).map(|_| ())),
        ("getEscrowedPivKeys", 200) => Some(serde_json::from_value::<get_escrowed_piv_keys::Answer200>(value.clone()).map(|_| ())),
        ("importPskcSeedFile", 200) => Some(serde_json::from_value::<import_pskc_seed_file::Answer200>(value.clone()).map(|_| ())),
        ("importYubiOtpCsv", 200) => Some(serde_json::from_value::<import_yubi_otp_csv::Answer200>(value.clone()).map(|_| ())),
        ("issueUserSshCertificate", 200) => Some(serde_json::from_value::<issue_user_ssh_certificate::Answer200>(value.clone()).map(|_| ())),
        ("reportHardwareTokenLost", 200) => Some(serde_json::from_value::<report_hardware_token_lost::Answer200>(value.clone()).map(|_| ())),
        ("mergeHardwareTokens", 200) => Some(serde_json::from_value::<merge_hardware_tokens::Answer200>(value.clone()).map(|_| ())),
        ("nameHardwareTokenMaker", 200) => Some(serde_json::from_value::<name_hardware_token_maker::Answer200>(value.clone()).map(|_| ())),
        ("nameOathTokenMaker", 200) => Some(serde_json::from_value::<name_oath_token_maker::Answer200>(value.clone()).map(|_| ())),
        ("getOathTokens", 200) => Some(serde_json::from_value::<get_oath_tokens::Answer200>(value.clone()).map(|_| ())),
        ("recoverEscrowedPivKey", 200) => Some(serde_json::from_value::<recover_escrowed_piv_key::Answer200>(value.clone()).map(|_| ())),
        ("removeOathToken", 200) => Some(serde_json::from_value::<remove_oath_token::Answer200>(value.clone()).map(|_| ())),
        ("removeYubiOtp", 200) => Some(serde_json::from_value::<remove_yubi_otp::Answer200>(value.clone()).map(|_| ())),
        ("revokeUserSshCertificate", 200) => Some(serde_json::from_value::<revoke_user_ssh_certificate::Answer200>(value.clone()).map(|_| ())),
        ("getUserSshCertificates", 200) => Some(serde_json::from_value::<get_user_ssh_certificates::Answer200>(value.clone()).map(|_| ())),
        ("unblockHardwareToken", 200) => Some(serde_json::from_value::<unblock_hardware_token::Answer200>(value.clone()).map(|_| ())),
        ("addYkvalClient", 200) => Some(serde_json::from_value::<add_ykval_client::Answer200>(value.clone()).map(|_| ())),
        ("removeYkvalClient", 200) => Some(serde_json::from_value::<remove_ykval_client::Answer200>(value.clone()).map(|_| ())),
        ("getYubiOtpTokens", 200) => Some(serde_json::from_value::<get_yubi_otp_tokens::Answer200>(value.clone()).map(|_| ())),
        ("getOpenPgpKeys", 200) => Some(serde_json::from_value::<get_open_pgp_keys::Answer200>(value.clone()).map(|_| ())),
        ("attestOpenPgpKey", 200) => Some(serde_json::from_value::<attest_open_pgp_key::Answer200>(value.clone()).map(|_| ())),
        ("issueOpenPgpChallenge", 200) => Some(serde_json::from_value::<issue_open_pgp_challenge::Answer200>(value.clone()).map(|_| ())),
        ("setMailEncryption", 200) => Some(serde_json::from_value::<set_mail_encryption::Answer200>(value.clone()).map(|_| ())),
        ("publishOpenPgpKey", 200) => Some(serde_json::from_value::<publish_open_pgp_key::Answer200>(value.clone()).map(|_| ())),
        ("registerOpenPgpKey", 200) => Some(serde_json::from_value::<register_open_pgp_key::Answer200>(value.clone()).map(|_| ())),
        ("removeOpenPgpKey", 200) => Some(serde_json::from_value::<remove_open_pgp_key::Answer200>(value.clone()).map(|_| ())),
        ("setSmimeCertificate", 200) => Some(serde_json::from_value::<set_smime_certificate::Answer200>(value.clone()).map(|_| ())),
        ("withdrawOpenPgpKey", 200) => Some(serde_json::from_value::<withdraw_open_pgp_key::Answer200>(value.clone()).map(|_| ())),
        ("getPermissions", 200) => Some(serde_json::from_value::<get_permissions::Answer200>(value.clone()).map(|_| ())),
        ("definePermission", 200) => Some(serde_json::from_value::<define_permission::Answer200>(value.clone()).map(|_| ())),
        ("grantPermission", 200) => Some(serde_json::from_value::<grant_permission::Answer200>(value.clone()).map(|_| ())),
        ("getPermissionGroups", 200) => Some(serde_json::from_value::<get_permission_groups::Answer200>(value.clone()).map(|_| ())),
        ("removePermission", 200) => Some(serde_json::from_value::<remove_permission::Answer200>(value.clone()).map(|_| ())),
        ("revokePermission", 200) => Some(serde_json::from_value::<revoke_permission::Answer200>(value.clone()).map(|_| ())),
        ("setPermissionBase", 200) => Some(serde_json::from_value::<set_permission_base::Answer200>(value.clone()).map(|_| ())),
        ("getPostLoginActivities", 200) => Some(serde_json::from_value::<get_post_login_activities::Answer200>(value.clone()).map(|_| ())),
        ("endPostLoginActivity", 200) => Some(serde_json::from_value::<end_post_login_activity::Answer200>(value.clone()).map(|_| ())),
        ("pausePostLoginActivity", 200) => Some(serde_json::from_value::<pause_post_login_activity::Answer200>(value.clone()).map(|_| ())),
        ("resumePostLoginActivity", 200) => Some(serde_json::from_value::<resume_post_login_activity::Answer200>(value.clone()).map(|_| ())),
        ("startPostLoginActivity", 200) => Some(serde_json::from_value::<start_post_login_activity::Answer200>(value.clone()).map(|_| ())),
        ("postRegistrationApprove", 200) => Some(serde_json::from_value::<post_registration_approve::Answer200>(value.clone()).map(|_| ())),
        ("getRegistrationLinks", 200) => Some(serde_json::from_value::<get_registration_links::Answer200>(value.clone()).map(|_| ())),
        ("postRegistrationLinksRevoke", 200) => Some(serde_json::from_value::<post_registration_links_revoke::Answer200>(value.clone()).map(|_| ())),
        ("getRegistrationPending", 200) => Some(serde_json::from_value::<get_registration_pending::Answer200>(value.clone()).map(|_| ())),
        ("postRegistrationReject", 200) => Some(serde_json::from_value::<post_registration_reject::Answer200>(value.clone()).map(|_| ())),
        ("getSecretDestinations", 200) => Some(serde_json::from_value::<get_secret_destinations::Answer200>(value.clone()).map(|_| ())),
        ("addSecretDestination", 200) => Some(serde_json::from_value::<add_secret_destination::Answer200>(value.clone()).map(|_| ())),
        ("getNewSecretDestinationForm", 200) => Some(serde_json::from_value::<get_new_secret_destination_form::Answer200>(value.clone()).map(|_| ())),
        ("removeSecretDestination", 200) => Some(serde_json::from_value::<remove_secret_destination::Answer200>(value.clone()).map(|_| ())),
        ("testSecretDestination", 200) => Some(serde_json::from_value::<test_secret_destination::Answer200>(value.clone()).map(|_| ())),
        ("updateSecretDestination", 200) => Some(serde_json::from_value::<update_secret_destination::Answer200>(value.clone()).map(|_| ())),
        _ => None,
    }
}
