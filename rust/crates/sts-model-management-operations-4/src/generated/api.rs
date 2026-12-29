// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// GENERATED from models/api/ (#1390, #444) by models/lib/rust_lib.mjs.
// Do not edit: change the model and run
// tests/tools/regenerate-model-docs.sh. tests/model_domain.js fails when
// this differs.

/// Where this realm's audit events are delivered (#641)
pub mod get_audit_export {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/audit-export";
    pub const OPERATION_ID: &str = "getAuditExport";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Job {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Stats {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub delivered: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub awaiting: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub retrying: Option<f64>,
        #[serde(rename = "permanentlyFailed", default, skip_serializing_if = "Option::is_none")]
        pub permanently_failed: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dropped: Option<f64>,
        #[serde(rename = "latencyMs", default, skip_serializing_if = "Option::is_none")]
        pub latency_ms: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub availability: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub generated: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(rename = "thisProcess", default, skip_serializing_if = "Option::is_none")]
        pub this_process: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(rename = "withoutDestination", default, skip_serializing_if = "Option::is_none")]
        pub without_destination: Option<bool>,
        #[serde(rename = "localDatabase", default, skip_serializing_if = "Option::is_none")]
        pub local_database: Option<bool>,
        #[serde(rename = "localDatabaseKept", default, skip_serializing_if = "Option::is_none")]
        pub local_database_kept: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub job: Option<Answer200Job>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub destinations: Option<Vec<sts_model_management_components_4::WithIdNameType3>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub stats: Option<Answer200Stats>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub settings: Option<sts_model_management_components_3::SettingsPageDrawsDescribedSame>,
    }
}

/// Add an audit export destination
pub mod add_audit_export_destination {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/audit-export/add";
    pub const OPERATION_ID: &str = "addAuditExportDestination";

    /// syslog, file, webhook, splunk, or logrhythm. LogRhythm is the syslog
    /// adapter.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyType {
        #[serde(rename = "syslog")]
        Syslog,
        #[serde(rename = "file")]
        File,
        #[serde(rename = "webhook")]
        Webhook,
        #[serde(rename = "splunk")]
        Splunk,
        #[serde(rename = "logrhythm")]
        Logrhythm,
    }

    /// syslog and logrhythm. TCP when omitted. UDP is fire-and-forget.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyTransport {
        #[serde(rename = "tcp")]
        Tcp,
        #[serde(rename = "udp")]
        Udp,
        #[serde(rename = "tls")]
        Tls,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The destination id. A letter or a digit, then lower-case letters, digits
        /// and hyphens. It does not change.
        pub id: String,
        /// What to call it on the page.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// syslog, file, webhook, splunk, or logrhythm. LogRhythm is the syslog
        /// adapter.
        #[serde(rename = "type")]
        pub type_: BodyType,
        /// Whether the job delivers to it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        /// More detail names to remove, separated by commas.
        #[serde(rename = "excludeAttributes", default, skip_serializing_if = "Option::is_none")]
        pub exclude_attributes: Option<String>,
        /// syslog and logrhythm: the host.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub host: Option<String>,
        /// syslog and logrhythm: the port. 0 or omitted is 6514 for TLS and 514
        /// otherwise.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<i64>,
        /// syslog and logrhythm. TCP when omitted. UDP is fire-and-forget.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub transport: Option<BodyTransport>,
        /// syslog and logrhythm. 16 is local0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub facility: Option<i64>,
        /// syslog and logrhythm: the APP-NAME. iya-sts when empty.
        #[serde(rename = "appName", default, skip_serializing_if = "Option::is_none")]
        pub app_name: Option<String>,
        /// file: an absolute path.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        /// file: three octal digits, such as 640.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<String>,
        /// file: rotate at this size. 0 is off.
        #[serde(rename = "rotateBytes", default, skip_serializing_if = "Option::is_none")]
        pub rotate_bytes: Option<i64>,
        /// webhook or Splunk HEC: an https URL.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub url: Option<String>,
        /// webhook: one line with {timestamp} and the other placeholders. Empty
        /// sends the canonical event as JSON.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub template: Option<String>,
        /// webhook: the content type. Empty is JSON, or text when a template is
        /// set.
        #[serde(rename = "contentType", default, skip_serializing_if = "Option::is_none")]
        pub content_type: Option<String>,
        /// webhook: plain headers, one "Name: value" a line. Sent back on a change.
        /// Empty replaces them. A name that looks like a credential is sealed
        /// instead.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub headers: Option<String>,
        /// webhook: sealed headers, one "Name: value" a line. Never returned. Empty
        /// keeps every one. A blank value keeps that one name.
        #[serde(rename = "secretHeaders", default, skip_serializing_if = "Option::is_none")]
        pub secret_headers: Option<String>,
        /// Splunk HEC: the collector token. Never returned. Empty on a change keeps
        /// it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub token: Option<String>,
        /// Splunk HEC: the index. Empty uses the token's.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub index: Option<String>,
        /// Splunk HEC: the sourcetype. iya:audit when empty.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sourcetype: Option<String>,
        /// Splunk HEC: the source. iya-sts when empty.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<String>,
        /// Splunk HEC: wait for the indexer ack before the cursor moves. One event
        /// is in flight.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ack: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors188;
}

/// Disable an audit export destination
pub mod disable_audit_export_destination {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/audit-export/disable";
    pub const OPERATION_ID: &str = "disableAuditExportDestination";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The destination id. A letter or a digit, then lower-case letters, digits
        /// and hyphens. It does not change.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors188;
}

/// Enable an audit export destination
pub mod enable_audit_export_destination {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/audit-export/enable";
    pub const OPERATION_ID: &str = "enableAuditExportDestination";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The destination id. A letter or a digit, then lower-case letters, digits
        /// and hyphens. It does not change.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors188;
}

/// Remove an audit export destination
pub mod remove_audit_export_destination {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/audit-export/remove";
    pub const OPERATION_ID: &str = "removeAuditExportDestination";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The destination id. A letter or a digit, then lower-case letters, digits
        /// and hyphens. It does not change.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors188;
}

/// Send a synthetic audit export event
pub mod test_audit_export_destination {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/audit-export/test";
    pub const OPERATION_ID: &str = "testAuditExportDestination";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The destination id. A letter or a digit, then lower-case letters, digits
        /// and hyphens. It does not change.
        pub id: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors188;
}

/// Change an audit export destination
pub mod update_audit_export_destination {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/audit-export/update";
    pub const OPERATION_ID: &str = "updateAuditExportDestination";

    /// syslog, file, webhook, splunk, or logrhythm. LogRhythm is the syslog
    /// adapter.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyType {
        #[serde(rename = "syslog")]
        Syslog,
        #[serde(rename = "file")]
        File,
        #[serde(rename = "webhook")]
        Webhook,
        #[serde(rename = "splunk")]
        Splunk,
        #[serde(rename = "logrhythm")]
        Logrhythm,
    }

    /// syslog and logrhythm. TCP when omitted. UDP is fire-and-forget.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyTransport {
        #[serde(rename = "tcp")]
        Tcp,
        #[serde(rename = "udp")]
        Udp,
        #[serde(rename = "tls")]
        Tls,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The destination id. A letter or a digit, then lower-case letters, digits
        /// and hyphens. It does not change.
        pub id: String,
        /// What to call it on the page.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// syslog, file, webhook, splunk, or logrhythm. LogRhythm is the syslog
        /// adapter.
        #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
        pub type_: Option<BodyType>,
        /// Whether the job delivers to it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        /// More detail names to remove, separated by commas.
        #[serde(rename = "excludeAttributes", default, skip_serializing_if = "Option::is_none")]
        pub exclude_attributes: Option<String>,
        /// syslog and logrhythm: the host.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub host: Option<String>,
        /// syslog and logrhythm: the port. 0 or omitted is 6514 for TLS and 514
        /// otherwise.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub port: Option<i64>,
        /// syslog and logrhythm. TCP when omitted. UDP is fire-and-forget.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub transport: Option<BodyTransport>,
        /// syslog and logrhythm. 16 is local0.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub facility: Option<i64>,
        /// syslog and logrhythm: the APP-NAME. iya-sts when empty.
        #[serde(rename = "appName", default, skip_serializing_if = "Option::is_none")]
        pub app_name: Option<String>,
        /// file: an absolute path.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        /// file: three octal digits, such as 640.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mode: Option<String>,
        /// file: rotate at this size. 0 is off.
        #[serde(rename = "rotateBytes", default, skip_serializing_if = "Option::is_none")]
        pub rotate_bytes: Option<i64>,
        /// webhook or Splunk HEC: an https URL.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub url: Option<String>,
        /// webhook: one line with {timestamp} and the other placeholders. Empty
        /// sends the canonical event as JSON.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub template: Option<String>,
        /// webhook: the content type. Empty is JSON, or text when a template is
        /// set.
        #[serde(rename = "contentType", default, skip_serializing_if = "Option::is_none")]
        pub content_type: Option<String>,
        /// webhook: plain headers, one "Name: value" a line. Sent back on a change.
        /// Empty replaces them. A name that looks like a credential is sealed
        /// instead.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub headers: Option<String>,
        /// webhook: sealed headers, one "Name: value" a line. Never returned. Empty
        /// keeps every one. A blank value keeps that one name.
        #[serde(rename = "secretHeaders", default, skip_serializing_if = "Option::is_none")]
        pub secret_headers: Option<String>,
        /// Splunk HEC: the collector token. Never returned. Empty on a change keeps
        /// it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub token: Option<String>,
        /// Splunk HEC: the index. Empty uses the token's.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub index: Option<String>,
        /// Splunk HEC: the sourcetype. iya:audit when empty.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sourcetype: Option<String>,
        /// Splunk HEC: the source. iya-sts when empty.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source: Option<String>,
        /// Splunk HEC: wait for the indexer ack before the cursor moves. One event
        /// is in flight.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ack: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors188;
}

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

/// The Claims Providers this realm aggregates claims from, and every person's
/// link (OIDC Core 5.6.2)
pub mod get_claim_providers {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/claim-providers";
    pub const OPERATION_ID: &str = "getClaimProviders";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(rename = "providersPage", default, skip_serializing_if = "Option::is_none")]
        pub providers_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub linkq: Option<String>,
        #[serde(rename = "linksPage", default, skip_serializing_if = "Option::is_none")]
        pub links_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ProvidersItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
        #[serde(rename = "authorizationEndpoint", default, skip_serializing_if = "Option::is_none")]
        pub authorization_endpoint: Option<String>,
        #[serde(rename = "tokenEndpoint", default, skip_serializing_if = "Option::is_none")]
        pub token_endpoint: Option<String>,
        #[serde(rename = "claimsEndpoint", default, skip_serializing_if = "Option::is_none")]
        pub claims_endpoint: Option<String>,
        #[serde(rename = "jwksUri", default, skip_serializing_if = "Option::is_none")]
        pub jwks_uri: Option<String>,
        #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none")]
        pub client_id: Option<String>,
        #[serde(rename = "authMethod", default, skip_serializing_if = "Option::is_none")]
        pub auth_method: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claims: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub delivery: Option<String>,
        #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none")]
        pub created_at: Option<f64>,
        #[serde(rename = "updatedAt", default, skip_serializing_if = "Option::is_none")]
        pub updated_at: Option<f64>,
        #[serde(rename = "hasSecret", default, skip_serializing_if = "Option::is_none")]
        pub has_secret: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200LinksItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub provider: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sub: Option<String>,
        #[serde(rename = "linkedAt", default, skip_serializing_if = "Option::is_none")]
        pub linked_at: Option<f64>,
        #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
        pub expires_at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub refreshable: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub stale: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Counts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub providers: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub links: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Matched {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub links: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Filter {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub links: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Paging {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub providers: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub links: Option<sts_model_management_components_4::WithPagePagesPerPage>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
        #[serde(rename = "redirectUri", default, skip_serializing_if = "Option::is_none")]
        pub redirect_uri: Option<String>,
        #[serde(rename = "callbackPath", default, skip_serializing_if = "Option::is_none")]
        pub callback_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub providers: Option<Vec<Answer200ProvidersItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub links: Option<Vec<Answer200LinksItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counts: Option<Answer200Counts>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub matched: Option<Answer200Matched>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub filter: Option<Answer200Filter>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<Answer200Paging>,
    }
}

/// Register a Claims Provider
pub mod add_claim_provider {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/claim-providers/add-provider";
    pub const OPERATION_ID: &str = "addClaimProvider";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyAuthMethod {
        #[serde(rename = "client_secret_basic")]
        ClientSecretBasic,
        #[serde(rename = "client_secret_post")]
        ClientSecretPost,
        #[serde(rename = "none")]
        None,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyDelivery {
        #[serde(rename = "aggregated")]
        Aggregated,
        #[serde(rename = "distributed")]
        Distributed,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The provider's id in this realm, its `_claim_sources` key.
        pub id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// Its OpenID Provider issuer.
        pub issuer: String,
        /// Fill the endpoints left empty from the issuer's discovery document.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub discover: Option<bool>,
        #[serde(rename = "authorizationEndpoint", default, skip_serializing_if = "Option::is_none")]
        pub authorization_endpoint: Option<String>,
        #[serde(rename = "tokenEndpoint", default, skip_serializing_if = "Option::is_none")]
        pub token_endpoint: Option<String>,
        /// Its UserInfo endpoint.
        #[serde(rename = "claimsEndpoint", default, skip_serializing_if = "Option::is_none")]
        pub claims_endpoint: Option<String>,
        #[serde(rename = "jwksUri", default, skip_serializing_if = "Option::is_none")]
        pub jwks_uri: Option<String>,
        /// This realm's client_id at the provider.
        #[serde(rename = "clientId")]
        pub client_id: String,
        /// Sealed where keys persist; never returned.
        #[serde(rename = "clientSecret", default, skip_serializing_if = "Option::is_none")]
        pub client_secret: Option<String>,
        #[serde(rename = "authMethod", default, skip_serializing_if = "Option::is_none")]
        pub auth_method: Option<BodyAuthMethod>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        /// The claim names it supplies.
        pub claims: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub delivery: Option<BodyDelivery>,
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

/// Remove a Claims Provider
pub mod remove_claim_provider {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/claim-providers/remove-provider";
    pub const OPERATION_ID: &str = "removeClaimProvider";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The provider's id in this realm, its `_claim_sources` key.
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

/// Revoke a person's link to a Claims Provider
pub mod revoke_claim_source_link {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/claim-providers/revoke-link";
    pub const OPERATION_ID: &str = "revokeClaimSourceLink";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub username: String,
        /// The provider's id in this realm, its `_claim_sources` key.
        pub provider: String,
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

/// Change a Claims Provider
pub mod update_claim_provider {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/claim-providers/update-provider";
    pub const OPERATION_ID: &str = "updateClaimProvider";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyAuthMethod {
        #[serde(rename = "client_secret_basic")]
        ClientSecretBasic,
        #[serde(rename = "client_secret_post")]
        ClientSecretPost,
        #[serde(rename = "none")]
        None,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyDelivery {
        #[serde(rename = "aggregated")]
        Aggregated,
        #[serde(rename = "distributed")]
        Distributed,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The provider's id in this realm, its `_claim_sources` key.
        pub id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        /// Its OpenID Provider issuer.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
        /// Fill the endpoints left empty from the issuer's discovery document.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub discover: Option<bool>,
        #[serde(rename = "authorizationEndpoint", default, skip_serializing_if = "Option::is_none")]
        pub authorization_endpoint: Option<String>,
        #[serde(rename = "tokenEndpoint", default, skip_serializing_if = "Option::is_none")]
        pub token_endpoint: Option<String>,
        /// Its UserInfo endpoint.
        #[serde(rename = "claimsEndpoint", default, skip_serializing_if = "Option::is_none")]
        pub claims_endpoint: Option<String>,
        #[serde(rename = "jwksUri", default, skip_serializing_if = "Option::is_none")]
        pub jwks_uri: Option<String>,
        /// This realm's client_id at the provider.
        #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none")]
        pub client_id: Option<String>,
        /// Sealed where keys persist; never returned.
        #[serde(rename = "clientSecret", default, skip_serializing_if = "Option::is_none")]
        pub client_secret: Option<String>,
        #[serde(rename = "authMethod", default, skip_serializing_if = "Option::is_none")]
        pub auth_method: Option<BodyAuthMethod>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        /// The claim names it supplies.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claims: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub delivery: Option<BodyDelivery>,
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

/// OpenID Provider Commands: the clients, the account register, the tenant runs
/// and the deliveries
pub mod get_provider_commands {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/commands";
    pub const OPERATION_ID: &str = "getProviderCommands";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(rename = "clientsPage", default, skip_serializing_if = "Option::is_none")]
        pub clients_page: Option<i64>,
        #[serde(rename = "accountsPage", default, skip_serializing_if = "Option::is_none")]
        pub accounts_page: Option<i64>,
        #[serde(rename = "runsPage", default, skip_serializing_if = "Option::is_none")]
        pub runs_page: Option<i64>,
        #[serde(rename = "deliveriesPage", default, skip_serializing_if = "Option::is_none")]
        pub deliveries_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClientsItemLearnedRolesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub display: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub description: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClientsItemLearned {
        #[serde(rename = "commandsSupported", default, skip_serializing_if = "Option::is_none")]
        pub commands_supported: Option<Vec<String>>,
        #[serde(rename = "audSubRequired", default, skip_serializing_if = "Option::is_none")]
        pub aud_sub_required: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub roles: Option<Vec<Answer200ClientsItemLearnedRolesItem>>,
        #[serde(rename = "learnedAt", default, skip_serializing_if = "Option::is_none")]
        pub learned_at: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ClientsItem {
        #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none")]
        pub client_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub endpoint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub learned: Option<Answer200ClientsItemLearned>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AccountsItem {
        #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none")]
        pub client_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sub: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(rename = "lastCommand", default, skip_serializing_if = "Option::is_none")]
        pub last_command: Option<String>,
        #[serde(rename = "updatedAt", default, skip_serializing_if = "Option::is_none")]
        pub updated_at: Option<String>,
        #[serde(rename = "audSub", default, skip_serializing_if = "Option::is_none")]
        pub aud_sub: Option<String>,
        #[serde(rename = "lastAccess", default, skip_serializing_if = "Option::is_none")]
        pub last_access: Option<sts_model_base::unions::NumberOrString>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DeliveriesItem {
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub status: Option<sts_model_base::unions::NumberOrString>,
        #[serde(rename = "errorCode", default, skip_serializing_if = "Option::is_none")]
        pub error_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
        #[serde(rename = "queuedAt", default, skip_serializing_if = "Option::is_none")]
        pub queued_at: Option<String>,
        #[serde(rename = "nextAttemptAt", default, skip_serializing_if = "Option::is_none")]
        pub next_attempt_at: Option<String>,
        #[serde(rename = "lastAttemptAt", default, skip_serializing_if = "Option::is_none")]
        pub last_attempt_at: Option<String>,
        #[serde(rename = "finishedAt", default, skip_serializing_if = "Option::is_none")]
        pub finished_at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub command: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sub: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub trigger: Option<String>,
        #[serde(rename = "accountState", default, skip_serializing_if = "Option::is_none")]
        pub account_state: Option<String>,
        #[serde(rename = "awaitingCallback", default, skip_serializing_if = "Option::is_none")]
        pub awaiting_callback: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Counts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pending: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sent: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dead: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ListCounts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub clients: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub accounts: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub runs: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub deliveries: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Paging {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub clients: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub accounts: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub runs: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub deliveries: Option<sts_model_management_components_4::WithPagePagesPerPage>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
        pub protocol_endpoints: Option<sts_model_management_components_4::WithParamsDescriptionParams>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub automatic: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub issuer: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub clients: Option<Vec<Answer200ClientsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub accounts: Option<Vec<Answer200AccountsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub deliveries: Option<Vec<Answer200DeliveriesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counts: Option<Answer200Counts>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub runs: Option<Vec<sts_model_management_components_4::WithIdClientIdCommand>>,
        #[serde(rename = "accountCommands", default, skip_serializing_if = "Option::is_none")]
        pub account_commands: Option<Vec<String>>,
        #[serde(rename = "tenantCommands", default, skip_serializing_if = "Option::is_none")]
        pub tenant_commands: Option<Vec<String>>,
        #[serde(rename = "clientIds", default, skip_serializing_if = "Option::is_none")]
        pub client_ids: Option<Vec<String>>,
        #[serde(rename = "listCounts", default, skip_serializing_if = "Option::is_none")]
        pub list_counts: Option<Answer200ListCounts>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<Answer200Paging>,
    }
}

/// Retry a dead command delivery
pub mod retry_command_delivery {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/commands/retry-delivery";
    pub const OPERATION_ID: &str = "retryCommandDelivery";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub delivery: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors192;
}

/// Send an account command about one person
pub mod send_account_command {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/commands/send-account";
    pub const OPERATION_ID: &str = "sendAccountCommand";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyCommand {
        #[serde(rename = "activate")]
        Activate,
        #[serde(rename = "maintain")]
        Maintain,
        #[serde(rename = "suspend")]
        Suspend,
        #[serde(rename = "reactivate")]
        Reactivate,
        #[serde(rename = "archive")]
        Archive,
        #[serde(rename = "restore")]
        Restore,
        #[serde(rename = "delete")]
        Delete,
        #[serde(rename = "audit")]
        Audit,
        #[serde(rename = "invalidate")]
        Invalidate,
        #[serde(rename = "migrate")]
        Migrate,
        #[serde(rename = "activate_async")]
        ActivateAsync,
        #[serde(rename = "maintain_async")]
        MaintainAsync,
        #[serde(rename = "suspend_async")]
        SuspendAsync,
        #[serde(rename = "reactivate_async")]
        ReactivateAsync,
        #[serde(rename = "archive_async")]
        ArchiveAsync,
        #[serde(rename = "restore_async")]
        RestoreAsync,
        #[serde(rename = "delete_async")]
        DeleteAsync,
        #[serde(rename = "audit_async")]
        AuditAsync,
        #[serde(rename = "invalidate_async")]
        InvalidateAsync,
        #[serde(rename = "migrate_async")]
        MigrateAsync,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        #[serde(rename = "clientId")]
        pub client_id: String,
        pub username: String,
        pub command: BodyCommand,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors192;
}

/// Send a tenant command
pub mod send_tenant_command {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/commands/send-tenant";
    pub const OPERATION_ID: &str = "sendTenantCommand";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyCommand {
        #[serde(rename = "metadata")]
        Metadata,
        #[serde(rename = "audit_tenant")]
        AuditTenant,
        #[serde(rename = "suspend_tenant")]
        SuspendTenant,
        #[serde(rename = "archive_tenant")]
        ArchiveTenant,
        #[serde(rename = "delete_tenant")]
        DeleteTenant,
        #[serde(rename = "invalidate_tenant")]
        InvalidateTenant,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        #[serde(rename = "clientId")]
        pub client_id: String,
        pub command: BodyCommand,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors192;
}

/// Every outbound delivery on the shared queue, by kind
pub mod get_outbound_deliveries {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/deliveries";
    pub const OPERATION_ID: &str = "getOutboundDeliveries";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kind: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(rename = "backchannelLogoutPage", default, skip_serializing_if = "Option::is_none")]
        pub backchannel_logout_page: Option<i64>,
        #[serde(rename = "cibaPage", default, skip_serializing_if = "Option::is_none")]
        pub ciba_page: Option<i64>,
        #[serde(rename = "cellOpsPage", default, skip_serializing_if = "Option::is_none")]
        pub cell_ops_page: Option<i64>,
        #[serde(rename = "providerCommandsPage", default, skip_serializing_if = "Option::is_none")]
        pub provider_commands_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200KindsItemCounts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub pending: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sent: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dead: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200KindsItemRowsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub client_id: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub uri: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub generation: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attempts: Option<f64>,
        #[serde(rename = "inFlight", default, skip_serializing_if = "Option::is_none")]
        pub in_flight: Option<sts_model_base::unions::BoolOrNumber>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub holder: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub status: Option<Option<sts_model_base::unions::BoolOrNumberOrString>>,
        #[serde(rename = "errorCode", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub error_code: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub why: Option<Option<String>>,
        #[serde(rename = "queuedAt", default, skip_serializing_if = "Option::is_none")]
        pub queued_at: Option<sts_model_base::unions::NumberOrString>,
        #[serde(rename = "nextAttemptAt", default, skip_serializing_if = "Option::is_none")]
        pub next_attempt_at: Option<sts_model_base::unions::NumberOrString>,
        #[serde(rename = "lastAttemptAt", default, skip_serializing_if = "Option::is_none")]
        pub last_attempt_at: Option<sts_model_base::unions::NumberOrString>,
        #[serde(rename = "finishedAt", default, skip_serializing_if = "Option::is_none")]
        pub finished_at: Option<sts_model_base::unions::NumberOrString>,
        #[serde(rename = "authReqId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub auth_req_id: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub mode: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub username: Option<Option<String>>,
        #[serde(rename = "sessionId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub session_id: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub iss: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub sub: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub sid: Option<Option<String>>,
        #[serde(rename = "sessionRequired", default, skip_serializing_if = "Option::is_none")]
        pub session_required: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub via: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub trigger: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub encrypted: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub command: Option<Option<String>>,
        #[serde(rename = "accountState", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub account_state: Option<Option<String>>,
        #[serde(rename = "awaitingCallback", default, skip_serializing_if = "Option::is_none")]
        pub awaiting_callback: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub cell: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub op: Option<Option<String>>,
        #[serde(rename = "updatedAt", default, skip_serializing_if = "Option::is_none")]
        pub updated_at: Option<f64>,
        #[serde(rename = "fenceAt", default, skip_serializing_if = "Option::is_none")]
        pub fence_at: Option<f64>,
        #[serde(rename = "tokenDigest", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub token_digest: Option<Option<String>>,
        #[serde(rename = "bodyDigest", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub body_digest: Option<Option<String>>,
        /// What an inter-cell operation carries, which is that operation's own
        /// request.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub body: Option<serde_json::Value>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200KindsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counts: Option<Answer200KindsItemCounts>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<Vec<Answer200KindsItemRowsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub matched: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<sts_model_management_components_2::PageHowManyQueryParameter>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kinds: Option<Vec<Answer200KindsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub states: Option<Vec<String>>,
    }
}

/// Retry a dead letter of any kind
pub mod retry_outbound_delivery {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/deliveries/retry";
    pub const OPERATION_ID: &str = "retryOutboundDelivery";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum BodyKind {
        #[serde(rename = "backchannel-logout")]
        BackchannelLogout,
        #[serde(rename = "ciba")]
        Ciba,
        #[serde(rename = "provider-commands")]
        ProviderCommands,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        pub kind: BodyKind,
        pub delivery: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors193;
}

/// The OAuth grants this realm holds (Grant Management for OAuth 2.0)
pub mod get_grants {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/grants";
    pub const OPERATION_ID: &str = "getGrants";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub grantq: Option<String>,
        #[serde(rename = "grantsPage", default, skip_serializing_if = "Option::is_none")]
        pub grants_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200GrantsItemClientId {
        V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
        Bool(bool),
        Number(f64),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200GrantsItemSubject {
        V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
        Bool(bool),
        Number(f64),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GrantsItemScopesItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub resource: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200GrantsItemUpdatedBy {
        V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
        Bool(bool),
        Number(f64),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200GrantsItem {
        #[serde(rename = "grantId", default, skip_serializing_if = "Option::is_none")]
        pub grant_id: Option<String>,
        #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub client_id: Option<Option<Answer200GrantsItemClientId>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub subject: Option<Option<Answer200GrantsItemSubject>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub generation: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tokens: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scopes: Option<Vec<Answer200GrantsItemScopesItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub claims: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authorization_details: Option<Vec<serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub created_at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub last_updated: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expires_at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub updated_by: Option<Option<Answer200GrantsItemUpdatedBy>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Filter {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub q: Option<Option<String>>,
        #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub client_id: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Paging {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub grants: Option<sts_model_management_components_4::WithPagePagesPerPage>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub grants: Option<Vec<Answer200GrantsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub matched: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub filter: Option<Answer200Filter>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<Answer200Paging>,
    }
}

/// Revoke a grant
pub mod revoke_grant {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/grants/revoke-grant";
    pub const OPERATION_ID: &str = "revokeGrant";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The grant_id, as GET /admin-api/grants lists it.
        #[serde(rename = "grantId")]
        pub grant_id: String,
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

/// Every call, every artifact, and both kinds of session
pub mod get_metrics {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/metrics";
    pub const OPERATION_ID: &str = "getMetrics";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_2::Metrics;
}

/// Who holds a second factor, and how RFC 6238 is configured here
pub mod get_multi_factor {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/mfa";
    pub const OPERATION_ID: &str = "getMultiFactor";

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

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub q: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub factor: Option<QueryFactor>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Counts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub people: Option<f64>,
        #[serde(rename = "withSecond", default, skip_serializing_if = "Option::is_none")]
        pub with_second: Option<f64>,
        #[serde(rename = "withTotp", default, skip_serializing_if = "Option::is_none")]
        pub with_totp: Option<f64>,
        #[serde(rename = "withKeys", default, skip_serializing_if = "Option::is_none")]
        pub with_keys: Option<f64>,
        #[serde(rename = "primaryKeys", default, skip_serializing_if = "Option::is_none")]
        pub primary_keys: Option<f64>,
        #[serde(rename = "passwordOnly", default, skip_serializing_if = "Option::is_none")]
        pub password_only: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unreadable: Option<f64>,
        #[serde(rename = "noCredential", default, skip_serializing_if = "Option::is_none")]
        pub no_credential: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200DirectoryCounts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub people: Option<f64>,
        #[serde(rename = "withSecond", default, skip_serializing_if = "Option::is_none")]
        pub with_second: Option<f64>,
        #[serde(rename = "withTotp", default, skip_serializing_if = "Option::is_none")]
        pub with_totp: Option<f64>,
        #[serde(rename = "withKeys", default, skip_serializing_if = "Option::is_none")]
        pub with_keys: Option<f64>,
        #[serde(rename = "primaryKeys", default, skip_serializing_if = "Option::is_none")]
        pub primary_keys: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unreadable: Option<f64>,
        #[serde(rename = "withPassword", default, skip_serializing_if = "Option::is_none")]
        pub with_password: Option<f64>,
        #[serde(rename = "passwordOnly", default, skip_serializing_if = "Option::is_none")]
        pub password_only: Option<f64>,
        #[serde(rename = "noWayIn", default, skip_serializing_if = "Option::is_none")]
        pub no_way_in: Option<f64>,
        #[serde(rename = "signedInHere", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub signed_in_here: Option<Option<f64>>,
        #[serde(rename = "neverSignedInHere", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub never_signed_in_here: Option<Option<f64>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Filter {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub q: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub protocol: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub factor: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub kind: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PeopleItemTotpDetail {
        #[serde(rename = "enrolledAt", default, skip_serializing_if = "Option::is_none")]
        pub enrolled_at: Option<f64>,
        #[serde(rename = "lastUsedAt", default, skip_serializing_if = "Option::is_none")]
        pub last_used_at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub algorithm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub digits: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub period: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sealed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub unusable: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PeopleItemBackupCodes {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub present: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub usable: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub remaining: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub used: Option<f64>,
        #[serde(rename = "generatedAt", default, skip_serializing_if = "Option::is_none")]
        pub generated_at: Option<f64>,
        #[serde(rename = "lastUsedAt", default, skip_serializing_if = "Option::is_none")]
        pub last_used_at: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sealed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub hashed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub legacy: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub why: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PeopleItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        #[serde(rename = "inDirectory", default, skip_serializing_if = "Option::is_none")]
        pub in_directory: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub known: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub password: Option<bool>,
        #[serde(rename = "primaryKeys", default, skip_serializing_if = "Option::is_none")]
        pub primary_keys: Option<f64>,
        #[serde(rename = "mfaKeys", default, skip_serializing_if = "Option::is_none")]
        pub mfa_keys: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub totp: Option<bool>,
        #[serde(rename = "totpUsable", default, skip_serializing_if = "Option::is_none")]
        pub totp_usable: Option<bool>,
        #[serde(rename = "totpDetail", default, skip_serializing_if = "Option::is_none")]
        pub totp_detail: Option<Answer200PeopleItemTotpDetail>,
        #[serde(rename = "backupCodes", default, skip_serializing_if = "Option::is_none")]
        pub backup_codes: Option<Answer200PeopleItemBackupCodes>,
        #[serde(rename = "recoveryAdvised", default, skip_serializing_if = "Option::is_none")]
        pub recovery_advised: Option<bool>,
        #[serde(rename = "mfaRequired", default, skip_serializing_if = "Option::is_none")]
        pub mfa_required: Option<bool>,
        #[serde(rename = "secondFactor", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub second_factor: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub usable: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub offered: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub totp: Option<sts_model_management_components_4::WithOfferedDigitsSecretBits>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub webauthn: Option<sts_model_management_components_4::WithOfferedRpNameRpId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counts: Option<Answer200Counts>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub store: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scanned: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub capped: Option<bool>,
        #[serde(rename = "scanLimit", default, skip_serializing_if = "Option::is_none")]
        pub scan_limit: Option<f64>,
        #[serde(rename = "directoryPeople", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub directory_people: Option<Option<f64>>,
        #[serde(rename = "directoryCounts", default, skip_serializing_if = "Option::is_none")]
        pub directory_counts: Option<Answer200DirectoryCounts>,
        #[serde(rename = "directoryCountedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub directory_counted_at: Option<Option<String>>,
        #[serde(rename = "directoryCountsKeptFor", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub directory_counts_kept_for: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub filter: Option<Answer200Filter>,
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
        pub matched: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub shown: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub people: Option<Vec<Answer200PeopleItem>>,
    }
}

/// Turn off somebody's emailed second factor
pub mod clear_email_factor {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/mfa/clear-email-factor";
    pub const OPERATION_ID: &str = "clearEmailFactor";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// How the person's identity was verified, in at least 8 characters.
        /// Product mode requires it, and it is recorded in the audit log.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evidence: Option<String>,
        /// The name they sign in as.
        pub username: String,
        /// Accepted for `username`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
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
pub mod clear_hotp_token {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/mfa/clear-hotp";
    pub const OPERATION_ID: &str = "clearHotpToken";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// How the person's identity was verified, in at least 8 characters.
        /// Product mode requires it, and it is recorded in the audit log.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evidence: Option<String>,
        /// The name they sign in as.
        pub username: String,
        /// Accepted for `username`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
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
pub mod clear_security_key {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/mfa/clear-key";
    pub const OPERATION_ID: &str = "clearSecurityKey";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// How the person's identity was verified, in at least 8 characters.
        /// Product mode requires it, and it is recorded in the audit log. The text
        /// is trimmed first, so 8 characters of white space do not count; a longer
        /// text is cut to 500 characters in the audit row.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evidence: Option<String>,
        pub username: String,
        /// Accepted for `username`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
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
pub mod clear_authenticator_app {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/mfa/clear-totp";
    pub const OPERATION_ID: &str = "clearAuthenticatorApp";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// How the person's identity was verified, in at least 8 characters.
        /// Product mode requires it, and it is recorded in the audit log.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evidence: Option<String>,
        /// The name they sign in as.
        pub username: String,
        /// Accepted for `username`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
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
pub mod clear_yubi_otp {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/mfa/clear-yubi";
    pub const OPERATION_ID: &str = "clearYubiOtp";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// How the person's identity was verified, in at least 8 characters.
        /// Product mode requires it, and it is recorded in the audit log.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evidence: Option<String>,
        /// The name they sign in as.
        pub username: String,
        /// Accepted for `username`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub user: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors20;
}

/// The authorization server's own settings
pub mod get_oauth2_settings {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/oauth2";
    pub const OPERATION_ID: &str = "getOauth2Settings";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithPageTitleWhat;
}

/// What the authorization server has done in this realm, by mechanism, with the
/// pushed authorization requests still held
pub mod get_oauth2_monitor {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/oauth2/monitor";
    pub const OPERATION_ID: &str = "getOauth2Monitor";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryState {
        #[serde(rename = "live")]
        Live,
        #[serde(rename = "spent")]
        Spent,
        #[serde(rename = "all")]
        All,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub offset: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub limit: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<QueryState>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(rename = "clientsPage", default, skip_serializing_if = "Option::is_none")]
        pub clients_page: Option<i64>,
        #[serde(rename = "stepUpClientsPage", default, skip_serializing_if = "Option::is_none")]
        pub step_up_clients_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SectionsItemEventsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub event: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counter: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub count: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SectionsItemErrorsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub count: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SectionsItemClientsItemErrorsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub count: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SectionsItemClientsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client_id: Option<String>,
        /// Each counter, for this client.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counters: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<Answer200SectionsItemClientsItemErrorsItem>>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_at: Option<Option<String>>,
        #[serde(rename = "lastEvent", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_event: Option<Option<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SectionsItemPushedRequestsFilter {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client_id: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SectionsItemPushedRequestsPaging {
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
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200SectionsItemPushedRequestsItemsItemClientId {
        V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
        Bool(bool),
        Number(f64),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200SectionsItemPushedRequestsItemsItemAuthorizationServer {
        V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
        Bool(bool),
        Number(f64),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200SectionsItemPushedRequestsItemsItemSource {
        V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
        Bool(bool),
        Number(f64),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200SectionsItemPushedRequestsItemsItemRequestObjectAlg {
        V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
        Bool(bool),
        Number(f64),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(untagged)]
    pub enum Answer200SectionsItemPushedRequestsItemsItemRequestObjectEncrypted {
        V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
        Bool(bool),
        Number(f64),
        String(String),
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SectionsItemPushedRequestsItemsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub request_uri_digest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub request_uri_shown: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub client_id: Option<Option<Answer200SectionsItemPushedRequestsItemsItemClientId>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub authorization_server: Option<Option<Answer200SectionsItemPushedRequestsItemsItemAuthorizationServer>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub state: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub created_at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expires_at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub expires_in: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub spent_at: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reads: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client_authenticated: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub authentication_method: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub source: Option<Option<Answer200SectionsItemPushedRequestsItemsItemSource>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub request_object_alg: Option<Option<Answer200SectionsItemPushedRequestsItemsItemRequestObjectAlg>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub request_object_encrypted: Option<Option<Answer200SectionsItemPushedRequestsItemsItemRequestObjectEncrypted>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dpop_jkt: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attested_jkt: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub redirect_uri: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub redirect_uri_unregistered: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub response_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        /// The authorization request a client pushed (RFC 9126), which may carry
        /// any parameter and a request object's claims of any JSON type.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub parameters: Option<serde_json::Value>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SectionsItemPushedRequests {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub filter: Option<Answer200SectionsItemPushedRequestsFilter>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub offset: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub limit: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub capacity: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lifetime_s: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<Answer200SectionsItemPushedRequestsPaging>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub items: Option<Vec<Answer200SectionsItemPushedRequestsItemsItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SectionsItemOwnResourceRequirement {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub acr_values: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub max_age: Option<Option<f64>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200SectionsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub events: Option<Vec<Answer200SectionsItemEventsItem>>,
        /// Each counter this section shows.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub totals: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_at: Option<Option<String>>,
        #[serde(rename = "lastEvent", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_event: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub errors: Option<Vec<Answer200SectionsItemErrorsItem>>,
        #[serde(rename = "clientsPaging", default, skip_serializing_if = "Option::is_none")]
        pub clients_paging: Option<sts_model_management_components_4::WithPagePagesPerPage>,
        #[serde(rename = "clientsParam", default, skip_serializing_if = "Option::is_none")]
        pub clients_param: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub clients: Option<Vec<Answer200SectionsItemClientsItem>>,
        #[serde(rename = "pushedRequests", default, skip_serializing_if = "Option::is_none")]
        pub pushed_requests: Option<Answer200SectionsItemPushedRequests>,
        #[serde(rename = "ownResourceRequirement", default, skip_serializing_if = "Option::is_none")]
        pub own_resource_requirement: Option<Answer200SectionsItemOwnResourceRequirement>,
        #[serde(rename = "acrValuesSupported", default, skip_serializing_if = "Option::is_none")]
        pub acr_values_supported: Option<Vec<String>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub since: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sections: Option<Vec<Answer200SectionsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub actions: Option<Vec<String>>,
    }
}

/// Withdraw a pushed authorization request (RFC 9126)
pub mod delete_pushed_request {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/oauth2/monitor/delete-pushed-request";
    pub const OPERATION_ID: &str = "deletePushedRequest";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Body {
        /// The request's handle: the base64url SHA-256 of its whole request_uri, as
        /// listed by GET /admin-api/oauth2/monitor.
        pub request_uri_digest: String,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors175;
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

/// Who holds which passkey algorithm, across the realm (#942)
pub mod get_passkey_report {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/passkey-report";
    pub const OPERATION_ID: &str = "getPasskeyReport";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryList {
        #[serde(rename = "post-quantum-only")]
        PostQuantumOnly,
        #[serde(rename = "classical-only")]
        ClassicalOnly,
        #[serde(rename = "both")]
        Both,
        #[serde(rename = "none")]
        None,
        #[serde(rename = "holding")]
        Holding,
        #[serde(rename = "algorithm")]
        Algorithm,
        #[serde(rename = "model")]
        Model,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryLane {
        #[serde(rename = "primary")]
        Primary,
        #[serde(rename = "pqc")]
        Pqc,
        #[serde(rename = "classical")]
        Classical,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub group: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub list: Option<QueryList>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub algorithm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lane: Option<QueryLane>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub aaguid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub per: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub from: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Filter {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub group: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Limits {
        #[serde(rename = "listScan", default, skip_serializing_if = "Option::is_none")]
        pub list_scan: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub population: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub export: Option<i64>,
        #[serde(rename = "perMax", default, skip_serializing_if = "Option::is_none")]
        pub per_max: Option<i64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Recount {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub job: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub every: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Counted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub from: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(rename = "startedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub started_at: Option<Option<sts_model_base::unions::NumberOrString>>,
        #[serde(rename = "durationMs", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub duration_ms: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub holders: Option<Option<f64>>,
        #[serde(rename = "changesSince", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub changes_since: Option<Option<f64>>,
        #[serde(rename = "lastChangeAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub last_change_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200PopulationGroupsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub asked: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub dn: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub found: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub members: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Population {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub groups: Option<Vec<Answer200PopulationGroupsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub members: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub read: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub complete: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Application {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub identifier: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub named: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub missing: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub applies: Option<Option<String>>,
        #[serde(rename = "groupPolicies", default, skip_serializing_if = "Option::is_none")]
        pub group_policies: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200People {
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub total: Option<Option<f64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub holding: Option<f64>,
        #[serde(rename = "postQuantumOnly", default, skip_serializing_if = "Option::is_none")]
        pub post_quantum_only: Option<f64>,
        #[serde(rename = "classicalOnly", default, skip_serializing_if = "Option::is_none")]
        pub classical_only: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub both: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub none: Option<Option<f64>>,
        #[serde(rename = "withPostQuantum", default, skip_serializing_if = "Option::is_none")]
        pub with_post_quantum: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200KeysByAlgorithmItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub algorithm: Option<String>,
        #[serde(rename = "coseAlg", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub cose_alg: Option<Option<i64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lane: Option<String>,
        #[serde(rename = "postQuantum", default, skip_serializing_if = "Option::is_none")]
        pub post_quantum: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub count: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Keys {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<f64>,
        #[serde(rename = "postQuantum", default, skip_serializing_if = "Option::is_none")]
        pub post_quantum: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub classical: Option<f64>,
        #[serde(rename = "byLane", default, skip_serializing_if = "Option::is_none")]
        pub by_lane: Option<serde_json::Map<String, serde_json::Value>>,
        #[serde(rename = "byAlgorithm", default, skip_serializing_if = "Option::is_none")]
        pub by_algorithm: Option<Vec<Answer200KeysByAlgorithmItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ModelsItemAlgorithmsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub algorithm: Option<String>,
        #[serde(rename = "coseAlg", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub cose_alg: Option<Option<i64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lane: Option<String>,
        #[serde(rename = "postQuantum", default, skip_serializing_if = "Option::is_none")]
        pub post_quantum: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub count: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ModelsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub aaguid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub total: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub algorithms: Option<Vec<Answer200ModelsItemAlgorithmsItem>>,
        #[serde(rename = "postQuantum", default, skip_serializing_if = "Option::is_none")]
        pub post_quantum: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200AttestationRowsItem {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub algorithm: Option<String>,
        #[serde(rename = "coseAlg", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub cose_alg: Option<Option<i64>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lane: Option<String>,
        #[serde(rename = "postQuantum", default, skip_serializing_if = "Option::is_none")]
        pub post_quantum: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub count: Option<f64>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Attestation {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub recorded: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<Vec<Answer200AttestationRowsItem>>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200ListPaging {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub page: Option<i64>,
        #[serde(rename = "perPage", default, skip_serializing_if = "Option::is_none")]
        pub per_page: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub param: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub noun: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub total: Option<Option<i64>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub pages: Option<Option<i64>>,
        #[serde(rename = "firstRow", default, skip_serializing_if = "Option::is_none")]
        pub first_row: Option<i64>,
        #[serde(rename = "lastRow", default, skip_serializing_if = "Option::is_none")]
        pub last_row: Option<i64>,
        #[serde(rename = "nextFrom", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub next_from: Option<Option<String>>,
        #[serde(rename = "hasNext", default, skip_serializing_if = "Option::is_none")]
        pub has_next: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scanned: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub complete: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200List {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub list: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub algorithm: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
        pub lane: Option<Option<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub aaguid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<sts_model_management_components_4::WithOkMessageErrors185>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub paging: Option<Answer200ListPaging>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ok: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(rename = "generatedAt", default, skip_serializing_if = "Option::is_none")]
        pub generated_at: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub filter: Option<Answer200Filter>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profiles: Option<Vec<sts_model_management_components_4::WithNamePostQuantumRequiredPrecedence>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lists: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub kinds: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub limits: Option<Answer200Limits>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub recount: Option<Answer200Recount>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub installed: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub counted: Option<Answer200Counted>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub population: Option<Answer200Population>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<sts_model_management_components_4::WithNamePostQuantumRequiredPrecedence>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<Answer200Application>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub people: Option<Answer200People>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub keys: Option<Answer200Keys>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub models: Option<Vec<Answer200ModelsItem>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub attestation: Option<Answer200Attestation>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub list: Option<Answer200List>,
    }
}

/// Download one passkey RFC 4998 evidence record (#947)
pub mod export_passkey_attestation_evidence {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/passkey-report/evidence";
    pub const OPERATION_ID: &str = "exportPasskeyAttestationEvidence";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        pub username: String,
        #[serde(rename = "credentialId")]
        pub credential_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        #[serde(rename = "credentialId", default, skip_serializing_if = "Option::is_none")]
        pub credential_id: Option<String>,
        /// The attestation statement an authenticator sent, archived as it was: its
        /// members are WebAuthn's per attestation format.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub evidence: Option<serde_json::Value>,
    }
}

/// Every person behind one passkey count, as CSV or JSON
pub mod export_passkey_report {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/passkey-report/export";
    pub const OPERATION_ID: &str = "exportPasskeyReport";

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryList {
        #[serde(rename = "post-quantum-only")]
        PostQuantumOnly,
        #[serde(rename = "classical-only")]
        ClassicalOnly,
        #[serde(rename = "both")]
        Both,
        #[serde(rename = "none")]
        None,
        #[serde(rename = "holding")]
        Holding,
        #[serde(rename = "algorithm")]
        Algorithm,
        #[serde(rename = "model")]
        Model,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryLane {
        #[serde(rename = "primary")]
        Primary,
        #[serde(rename = "pqc")]
        Pqc,
        #[serde(rename = "classical")]
        Classical,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
    pub enum QueryFormat {
        #[serde(rename = "csv")]
        Csv,
        #[serde(rename = "json")]
        Json,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub group: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub list: Option<QueryList>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub algorithm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub lane: Option<QueryLane>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub aaguid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub format: Option<QueryFormat>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200Filter {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub scope: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub group: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub profile: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub application: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Answer200 {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub realm: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub list: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub filter: Option<Answer200Filter>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub truncated: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rows: Option<sts_model_management_components_4::WithOkMessageErrors185>,
    }
}

/// Count the realm's passkeys again, now
pub mod recount_passkey_report {
    pub const METHOD: &str = "POST";
    pub const PATH: &str = "/admin-api/passkey-report/recount";
    pub const OPERATION_ID: &str = "recountPasskeyReport";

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

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors186;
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
        /// Do not wait (#1651): queue the act as a run of the scheduler's job
        /// `pki.hierarchy-now` and answer 201 with its `runId`; GET
        /// /admin-api/pki/run answers how it stands and, once it is over, what it
        /// answered. A realm runs one such act at a time, in the order they were
        /// asked. For a slow signature algorithm, where the act takes longer than a
        /// client or a proxy waits. Where that job is switched off the act runs in
        /// the request and answers 200, so take either. Default false.
        #[serde(rename = "async", default, skip_serializing_if = "Option::is_none")]
        pub async_: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors115;

    pub type Answer201 = sts_model_management_components_2::PkiRunQueued;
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
        /// Do not wait (#1651): queue the act as a run of the scheduler's job
        /// `pki.hierarchy-now` and answer 201 with its `runId`; GET
        /// /admin-api/pki/run answers how it stands and, once it is over, what it
        /// answered. A realm runs one such act at a time, in the order they were
        /// asked. For a slow signature algorithm, where the act takes longer than a
        /// client or a proxy waits. Where that job is switched off the act runs in
        /// the request and answers 200, so take either. Default false.
        #[serde(rename = "async", default, skip_serializing_if = "Option::is_none")]
        pub async_: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors119;

    pub type Answer201 = sts_model_management_components_2::PkiRunQueued;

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
        /// Do not wait (#1651): queue the act as a run of the scheduler's job
        /// `pki.hierarchy-now` and answer 201 with its `runId`; GET
        /// /admin-api/pki/run answers how it stands and, once it is over, what it
        /// answered. A realm runs one such act at a time, in the order they were
        /// asked. For a slow signature algorithm, where the act takes longer than a
        /// client or a proxy waits. Where that job is switched off the act runs in
        /// the request and answers 200, so take either. Default false.
        #[serde(rename = "async", default, skip_serializing_if = "Option::is_none")]
        pub async_: Option<bool>,
    }

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_4::WithOkMessageErrors119;

    pub type Answer201 = sts_model_management_components_2::PkiRunQueued;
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

/// One hierarchy act that runs after its answer
pub mod get_pki_run {
    pub const METHOD: &str = "GET";
    pub const PATH: &str = "/admin-api/pki/run";
    pub const OPERATION_ID: &str = "getPkiRun";

    #[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Query {
        pub run: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cell: Option<String>,
    }

    pub type Answer200 = sts_model_management_components_2::PkiRun;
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
        "addAuditExportDestination" => Some(serde_json::from_value::<add_audit_export_destination::Body>(value.clone()).map(|_| ())),
        "disableAuditExportDestination" => Some(serde_json::from_value::<disable_audit_export_destination::Body>(value.clone()).map(|_| ())),
        "enableAuditExportDestination" => Some(serde_json::from_value::<enable_audit_export_destination::Body>(value.clone()).map(|_| ())),
        "removeAuditExportDestination" => Some(serde_json::from_value::<remove_audit_export_destination::Body>(value.clone()).map(|_| ())),
        "testAuditExportDestination" => Some(serde_json::from_value::<test_audit_export_destination::Body>(value.clone()).map(|_| ())),
        "updateAuditExportDestination" => Some(serde_json::from_value::<update_audit_export_destination::Body>(value.clone()).map(|_| ())),
        "addClaimProvider" => Some(serde_json::from_value::<add_claim_provider::Body>(value.clone()).map(|_| ())),
        "removeClaimProvider" => Some(serde_json::from_value::<remove_claim_provider::Body>(value.clone()).map(|_| ())),
        "revokeClaimSourceLink" => Some(serde_json::from_value::<revoke_claim_source_link::Body>(value.clone()).map(|_| ())),
        "updateClaimProvider" => Some(serde_json::from_value::<update_claim_provider::Body>(value.clone()).map(|_| ())),
        "retryCommandDelivery" => Some(serde_json::from_value::<retry_command_delivery::Body>(value.clone()).map(|_| ())),
        "sendAccountCommand" => Some(serde_json::from_value::<send_account_command::Body>(value.clone()).map(|_| ())),
        "sendTenantCommand" => Some(serde_json::from_value::<send_tenant_command::Body>(value.clone()).map(|_| ())),
        "retryOutboundDelivery" => Some(serde_json::from_value::<retry_outbound_delivery::Body>(value.clone()).map(|_| ())),
        "revokeGrant" => Some(serde_json::from_value::<revoke_grant::Body>(value.clone()).map(|_| ())),
        "clearEmailFactor" => Some(serde_json::from_value::<clear_email_factor::Body>(value.clone()).map(|_| ())),
        "clearHotpToken" => Some(serde_json::from_value::<clear_hotp_token::Body>(value.clone()).map(|_| ())),
        "clearSecurityKey" => Some(serde_json::from_value::<clear_security_key::Body>(value.clone()).map(|_| ())),
        "clearAuthenticatorApp" => Some(serde_json::from_value::<clear_authenticator_app::Body>(value.clone()).map(|_| ())),
        "clearYubiOtp" => Some(serde_json::from_value::<clear_yubi_otp::Body>(value.clone()).map(|_| ())),
        "deletePushedRequest" => Some(serde_json::from_value::<delete_pushed_request::Body>(value.clone()).map(|_| ())),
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
        "recountPasskeyReport" => Some(serde_json::from_value::<recount_passkey_report::Body>(value.clone()).map(|_| ())),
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
        ("getAuditExport", 200) => Some(serde_json::from_value::<get_audit_export::Answer200>(value.clone()).map(|_| ())),
        ("addAuditExportDestination", 200) => Some(serde_json::from_value::<add_audit_export_destination::Answer200>(value.clone()).map(|_| ())),
        ("disableAuditExportDestination", 200) => Some(serde_json::from_value::<disable_audit_export_destination::Answer200>(value.clone()).map(|_| ())),
        ("enableAuditExportDestination", 200) => Some(serde_json::from_value::<enable_audit_export_destination::Answer200>(value.clone()).map(|_| ())),
        ("removeAuditExportDestination", 200) => Some(serde_json::from_value::<remove_audit_export_destination::Answer200>(value.clone()).map(|_| ())),
        ("testAuditExportDestination", 200) => Some(serde_json::from_value::<test_audit_export_destination::Answer200>(value.clone()).map(|_| ())),
        ("updateAuditExportDestination", 200) => Some(serde_json::from_value::<update_audit_export_destination::Answer200>(value.clone()).map(|_| ())),
        ("getCertificates", 200) => Some(serde_json::from_value::<get_certificates::Answer200>(value.clone()).map(|_| ())),
        ("getClaimProviders", 200) => Some(serde_json::from_value::<get_claim_providers::Answer200>(value.clone()).map(|_| ())),
        ("addClaimProvider", 200) => Some(serde_json::from_value::<add_claim_provider::Answer200>(value.clone()).map(|_| ())),
        ("removeClaimProvider", 200) => Some(serde_json::from_value::<remove_claim_provider::Answer200>(value.clone()).map(|_| ())),
        ("revokeClaimSourceLink", 200) => Some(serde_json::from_value::<revoke_claim_source_link::Answer200>(value.clone()).map(|_| ())),
        ("updateClaimProvider", 200) => Some(serde_json::from_value::<update_claim_provider::Answer200>(value.clone()).map(|_| ())),
        ("getProviderCommands", 200) => Some(serde_json::from_value::<get_provider_commands::Answer200>(value.clone()).map(|_| ())),
        ("retryCommandDelivery", 200) => Some(serde_json::from_value::<retry_command_delivery::Answer200>(value.clone()).map(|_| ())),
        ("sendAccountCommand", 200) => Some(serde_json::from_value::<send_account_command::Answer200>(value.clone()).map(|_| ())),
        ("sendTenantCommand", 200) => Some(serde_json::from_value::<send_tenant_command::Answer200>(value.clone()).map(|_| ())),
        ("getOutboundDeliveries", 200) => Some(serde_json::from_value::<get_outbound_deliveries::Answer200>(value.clone()).map(|_| ())),
        ("retryOutboundDelivery", 200) => Some(serde_json::from_value::<retry_outbound_delivery::Answer200>(value.clone()).map(|_| ())),
        ("getGrants", 200) => Some(serde_json::from_value::<get_grants::Answer200>(value.clone()).map(|_| ())),
        ("revokeGrant", 200) => Some(serde_json::from_value::<revoke_grant::Answer200>(value.clone()).map(|_| ())),
        ("getMdocIaca", 200) => Some(serde_json::from_value::<get_mdoc_iaca::Answer200>(value.clone()).map(|_| ())),
        ("getMetrics", 200) => Some(serde_json::from_value::<get_metrics::Answer200>(value.clone()).map(|_| ())),
        ("getMultiFactor", 200) => Some(serde_json::from_value::<get_multi_factor::Answer200>(value.clone()).map(|_| ())),
        ("clearEmailFactor", 200) => Some(serde_json::from_value::<clear_email_factor::Answer200>(value.clone()).map(|_| ())),
        ("clearHotpToken", 200) => Some(serde_json::from_value::<clear_hotp_token::Answer200>(value.clone()).map(|_| ())),
        ("clearSecurityKey", 200) => Some(serde_json::from_value::<clear_security_key::Answer200>(value.clone()).map(|_| ())),
        ("clearAuthenticatorApp", 200) => Some(serde_json::from_value::<clear_authenticator_app::Answer200>(value.clone()).map(|_| ())),
        ("clearYubiOtp", 200) => Some(serde_json::from_value::<clear_yubi_otp::Answer200>(value.clone()).map(|_| ())),
        ("getOauth2Settings", 200) => Some(serde_json::from_value::<get_oauth2_settings::Answer200>(value.clone()).map(|_| ())),
        ("getOauth2Monitor", 200) => Some(serde_json::from_value::<get_oauth2_monitor::Answer200>(value.clone()).map(|_| ())),
        ("deletePushedRequest", 200) => Some(serde_json::from_value::<delete_pushed_request::Answer200>(value.clone()).map(|_| ())),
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
        ("getPasskeyReport", 200) => Some(serde_json::from_value::<get_passkey_report::Answer200>(value.clone()).map(|_| ())),
        ("exportPasskeyAttestationEvidence", 200) => Some(serde_json::from_value::<export_passkey_attestation_evidence::Answer200>(value.clone()).map(|_| ())),
        ("exportPasskeyReport", 200) => Some(serde_json::from_value::<export_passkey_report::Answer200>(value.clone()).map(|_| ())),
        ("recountPasskeyReport", 200) => Some(serde_json::from_value::<recount_passkey_report::Answer200>(value.clone()).map(|_| ())),
        ("getPki", 200) => Some(serde_json::from_value::<get_pki::Answer200>(value.clone()).map(|_| ())),
        ("buildPkiChain", 200) => Some(serde_json::from_value::<build_pki_chain::Answer200>(value.clone()).map(|_| ())),
        ("buildPkiChain", 201) => Some(serde_json::from_value::<build_pki_chain::Answer201>(value.clone()).map(|_| ())),
        ("buildPkiRoot", 200) => Some(serde_json::from_value::<build_pki_root::Answer200>(value.clone()).map(|_| ())),
        ("buildPkiRoot", 202) => Some(serde_json::from_value::<build_pki_root::Answer202>(value.clone()).map(|_| ())),
        ("buildPkiScope", 200) => Some(serde_json::from_value::<build_pki_scope::Answer200>(value.clone()).map(|_| ())),
        ("buildPkiScope", 201) => Some(serde_json::from_value::<build_pki_scope::Answer201>(value.clone()).map(|_| ())),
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
        ("recertifyPkiUseCase", 201) => Some(serde_json::from_value::<recertify_pki_use_case::Answer201>(value.clone()).map(|_| ())),
        ("reissuePkiUseCase", 200) => Some(serde_json::from_value::<reissue_pki_use_case::Answer200>(value.clone()).map(|_| ())),
        ("reissuePkiUseCase", 202) => Some(serde_json::from_value::<reissue_pki_use_case::Answer202>(value.clone()).map(|_| ())),
        ("rekeyPkiCaIntoHsm", 200) => Some(serde_json::from_value::<rekey_pki_ca_into_hsm::Answer200>(value.clone()).map(|_| ())),
        ("rekeyPkiCaIntoHsm", 202) => Some(serde_json::from_value::<rekey_pki_ca_into_hsm::Answer202>(value.clone()).map(|_| ())),
        ("releasePkiCertificateHold", 200) => Some(serde_json::from_value::<release_pki_certificate_hold::Answer200>(value.clone()).map(|_| ())),
        ("removePkiObject", 200) => Some(serde_json::from_value::<remove_pki_object::Answer200>(value.clone()).map(|_| ())),
        ("revokePkiKeyPair", 200) => Some(serde_json::from_value::<revoke_pki_key_pair::Answer200>(value.clone()).map(|_| ())),
        ("revokePkiCertificate", 200) => Some(serde_json::from_value::<revoke_pki_certificate::Answer200>(value.clone()).map(|_| ())),
        ("revokePkiCertificate", 202) => Some(serde_json::from_value::<revoke_pki_certificate::Answer202>(value.clone()).map(|_| ())),
        ("getPkiRun", 200) => Some(serde_json::from_value::<get_pki_run::Answer200>(value.clone()).map(|_| ())),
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
