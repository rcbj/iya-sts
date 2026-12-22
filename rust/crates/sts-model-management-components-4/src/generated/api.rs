// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// GENERATED from models/api/ (#1390, #444) by models/lib/rust_lib.mjs.
// Do not edit: change the model and run
// tests/tools/regenerate-model-docs.sh. tests/model_domain.js fails when
// this differs.

pub type WithDescriptionPathLabel = Vec<crate::WithGroupSettingsDescription2>;

pub type WithDetailsTypeLinesNameIdentifier = Vec<sts_model_management_components_3::RfcDocumentResourcePublishedMay>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithDetailsTypeLinesNameIdentifier2 {
    #[serde(rename = "detailsTypeLines", default, skip_serializing_if = "Option::is_none")]
    pub details_type_lines: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(rename = "baseUri", default, skip_serializing_if = "Option::is_none")]
    pub base_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocols: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<crate::WithDetailsTypeLinesNameIdentifier>,
    #[serde(rename = "permissionLines", default, skip_serializing_if = "Option::is_none")]
    pub permission_lines: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warnings: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithDnNameKind {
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

pub type WithDnOriginCreatedAt = Vec<crate::WithValueAttributeHolds>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithDnOriginCreatedAt2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub created_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "modifiedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub modified_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operational: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members: Option<crate::WithDnOriginCreatedAt>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithEntityIdJwksMetadata {
    #[serde(rename = "entityId", default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<sts_model_management_components_2::JwkSetMetadataDocumentMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<sts_model_management_components_2::JwkSetMetadataDocumentMetadata>,
    #[serde(rename = "metadataPolicy", default, skip_serializing_if = "Option::is_none")]
    pub metadata_policy: Option<sts_model_management_components_2::JwkSetMetadataDocumentMetadata>,
    #[serde(rename = "metadataPolicyCrit", default, skip_serializing_if = "Option::is_none")]
    pub metadata_policy_crit: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraints: Option<sts_model_management_components_2::JwkSetMetadataDocumentMetadata>,
    #[serde(rename = "entityTypes", default, skip_serializing_if = "Option::is_none")]
    pub entity_types: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intermediate: Option<bool>,
    #[serde(rename = "localRealm", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub local_realm: Option<Option<String>>,
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub created_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "updatedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub updated_at: Option<Option<sts_model_base::unions::NumberOrString>>,
}

pub type WithFieldsProfilesPqModes = Vec<crate::WithIdCaProfile>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithFieldsProfilesPqModes2SignatureAlgorithmsItem {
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
pub struct WithFieldsProfilesPqModes2EverySignatureAlgorithmItem {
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
pub struct WithFieldsProfilesPqModes2KeyUsageBitsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithFieldsProfilesPqModes2ExtendedKeyUsagesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithFieldsProfilesPqModes2NetscapeTypesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithFieldsProfilesPqModes2DnFieldsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithFieldsProfilesPqModes2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profiles: Option<crate::WithIdLabelClassical>,
    #[serde(rename = "pqModes", default, skip_serializing_if = "Option::is_none")]
    pub pq_modes: Option<crate::WithIdLabelClassical2>,
    #[serde(rename = "pqMode", default, skip_serializing_if = "Option::is_none")]
    pub pq_mode: Option<String>,
    #[serde(rename = "keyAlgorithms", default, skip_serializing_if = "Option::is_none")]
    pub key_algorithms: Option<crate::WithIdLabelKind2>,
    #[serde(rename = "alternativeKeyAlgorithms", default, skip_serializing_if = "Option::is_none")]
    pub alternative_key_algorithms: Option<crate::WithIdLabelKind2>,
    #[serde(rename = "signatureAlgorithms", default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithms: Option<Vec<WithFieldsProfilesPqModes2SignatureAlgorithmsItem>>,
    #[serde(rename = "everyKeyAlgorithm", default, skip_serializing_if = "Option::is_none")]
    pub every_key_algorithm: Option<crate::WithIdLabelKind2>,
    #[serde(rename = "everySignatureAlgorithm", default, skip_serializing_if = "Option::is_none")]
    pub every_signature_algorithm: Option<Vec<WithFieldsProfilesPqModes2EverySignatureAlgorithmItem>>,
    #[serde(rename = "signaturesByKey", default, skip_serializing_if = "Option::is_none")]
    pub signatures_by_key: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(rename = "signerLabel", default, skip_serializing_if = "Option::is_none")]
    pub signer_label: Option<String>,
    #[serde(rename = "keystoreFormats", default, skip_serializing_if = "Option::is_none")]
    pub keystore_formats: Option<Vec<String>>,
    #[serde(rename = "keyUsageBits", default, skip_serializing_if = "Option::is_none")]
    pub key_usage_bits: Option<Vec<WithFieldsProfilesPqModes2KeyUsageBitsItem>>,
    #[serde(rename = "extendedKeyUsages", default, skip_serializing_if = "Option::is_none")]
    pub extended_key_usages: Option<Vec<WithFieldsProfilesPqModes2ExtendedKeyUsagesItem>>,
    #[serde(rename = "netscapeTypes", default, skip_serializing_if = "Option::is_none")]
    pub netscape_types: Option<Vec<WithFieldsProfilesPqModes2NetscapeTypesItem>>,
    #[serde(rename = "accessMethods", default, skip_serializing_if = "Option::is_none")]
    pub access_methods: Option<Vec<String>>,
    #[serde(rename = "dnFields", default, skip_serializing_if = "Option::is_none")]
    pub dn_fields: Option<Vec<WithFieldsProfilesPqModes2DnFieldsItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuers: Option<crate::WithIdLabelSubject>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub objects: Option<crate::WithFieldsProfilesPqModes>,
    #[serde(rename = "maxObjects", default, skip_serializing_if = "Option::is_none")]
    pub max_objects: Option<i64>,
    #[serde(rename = "slowFamilies", default, skip_serializing_if = "Option::is_none")]
    pub slow_families: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithFingerprint256PemKind {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purposes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(rename = "addedBy", default, skip_serializing_if = "Option::is_none")]
    pub added_by: Option<String>,
    #[serde(rename = "addedAt", default, skip_serializing_if = "Option::is_none")]
    pub added_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<f64>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unadmittable: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithFingerprintPemSummaryFingerprints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithFingerprintPemSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<crate::WithSubjectIssuerSerialHex>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprints: Option<WithFingerprintPemSummaryFingerprints>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<crate::WithTbsCertificateSignatureAlgorithmSignatureAlgorithmsAgree>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithFromSharedRegion {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticates: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wraps: Option<String>,
}

pub type WithGroupAuthzenGroupTotal = Vec<crate::WithNameKindDn>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithGroupAuthzenGroupTotal2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(rename = "authzenGroup", default, skip_serializing_if = "Option::is_none")]
    pub authzen_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlocated: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holders: Option<crate::WithGroupAuthzenGroupTotal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted: Option<crate::WithGroupAuthzenGroupTotal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<crate::WithGroupAuthzenGroupTotal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<crate::WithGroupAuthzenGroupTotal>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithGroupSettingsDescription2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<sts_model_management_components_3::WithGroupSettingsDescription>,
}

pub type WithHasKeyPairKeysDeclaredIssuers = Vec<crate::WithIdLabelKid2>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithHasKeyPairKeysDeclaredIssuers2 {
    #[serde(rename = "hasKeyPair", default, skip_serializing_if = "Option::is_none")]
    pub has_key_pair: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<crate::WithHasKeyPairKeysDeclaredIssuers>,
    #[serde(rename = "declaredIssuers", default, skip_serializing_if = "Option::is_none")]
    pub declared_issuers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdActivityGroups {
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
pub struct WithIdCaProfilePqc {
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
pub struct WithIdCaProfile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(rename = "profileLabel", default, skip_serializing_if = "Option::is_none")]
    pub profile_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(rename = "issuerSubject", default, skip_serializing_if = "Option::is_none")]
    pub issuer_subject: Option<String>,
    #[serde(rename = "issuerId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub issuer_id: Option<Option<String>>,
    #[serde(rename = "selfSigned", default, skip_serializing_if = "Option::is_none")]
    pub self_signed: Option<bool>,
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
    pub key_alg: Option<String>,
    #[serde(rename = "keyAlgLabel", default, skip_serializing_if = "Option::is_none")]
    pub key_alg_label: Option<String>,
    #[serde(rename = "signatureAlg", default, skip_serializing_if = "Option::is_none")]
    pub signature_alg: Option<String>,
    #[serde(rename = "signatureAlgLabel", default, skip_serializing_if = "Option::is_none")]
    pub signature_alg_label: Option<String>,
    #[serde(rename = "pqMode", default, skip_serializing_if = "Option::is_none")]
    pub pq_mode: Option<String>,
    #[serde(rename = "altKeyAlg", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub alt_key_alg: Option<Option<String>>,
    #[serde(rename = "altSigned", default, skip_serializing_if = "Option::is_none")]
    pub alt_signed: Option<bool>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub created_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "hasPrivateKey", default, skip_serializing_if = "Option::is_none")]
    pub has_private_key: Option<bool>,
    #[serde(rename = "hasCsr", default, skip_serializing_if = "Option::is_none")]
    pub has_csr: Option<bool>,
    #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
    #[serde(rename = "csrPem", default, skip_serializing_if = "Option::is_none")]
    pub csr_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc: Option<WithIdCaProfilePqc>,
    #[serde(rename = "publicKeyPem", default, skip_serializing_if = "Option::is_none")]
    pub public_key_pem: Option<String>,
    #[serde(rename = "altPublicKeyPem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub alt_public_key_pem: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdClientIdCommand {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounts: Option<f64>,
    #[serde(rename = "totalAccounts", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub total_accounts: Option<Option<f64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumes: Option<f64>,
    #[serde(rename = "lastEventId", default, skip_serializing_if = "Option::is_none")]
    pub last_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(rename = "startedAt", default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(rename = "finishedAt", default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdDialectHost {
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
pub struct WithIdDnAttestationTypeSelectorsItem {
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdDnAttestationType {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(rename = "attestationType", default, skip_serializing_if = "Option::is_none")]
    pub attestation_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selectors: Option<Vec<WithIdDnAttestationTypeSelectorsItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub banned: Option<bool>,
    #[serde(rename = "canReattest", default, skip_serializing_if = "Option::is_none")]
    pub can_reattest: Option<bool>,
    #[serde(rename = "svidHash", default, skip_serializing_if = "Option::is_none")]
    pub svid_hash: Option<String>,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<f64>,
    #[serde(rename = "firstSeen", default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<String>,
    #[serde(rename = "lastSeen", default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestations: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(rename = "selectorTexts", default, skip_serializing_if = "Option::is_none")]
    pub selector_texts: Option<Vec<String>>,
}

pub type WithIdDnSpiffeId = Vec<crate::WithTrustDomainTrustDomainIdX509Keys2>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdFamilyKindItemItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<bool>,
}

pub type WithIdFamilyKind = Vec<WithIdFamilyKindItemItem>;

pub type WithIdFromTo = Vec<crate::WithIdKindKey2>;

pub type WithIdFromTo2 = serde_json::Map<String, serde_json::Value>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdFromTo3AuthenticationsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub at: Option<Option<f64>>,
    #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub last_at: Option<Option<f64>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdFromTo3 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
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
    pub skipped: Option<Vec<String>>,
    #[serde(rename = "chainKey", default, skip_serializing_if = "Option::is_none")]
    pub chain_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub protocol: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocols: Option<Vec<String>>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub type_: Option<Option<String>>,
    #[serde(rename = "typeLabel", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub type_label: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub spec: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub subject: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub actor: Option<Option<String>>,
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
    #[serde(rename = "authorizedBy", default, skip_serializing_if = "Option::is_none")]
    pub authorized_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed: Option<crate::WithOkMessageErrors63>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub produced: Option<crate::WithOkMessageErrors63>,
    #[serde(rename = "consumedFold", default, skip_serializing_if = "Option::is_none")]
    pub consumed_fold: Option<crate::WithIdFromTo2>,
    #[serde(rename = "producedFold", default, skip_serializing_if = "Option::is_none")]
    pub produced_fold: Option<crate::WithIdFromTo2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanism: Option<String>,
    #[serde(rename = "setOn", default, skip_serializing_if = "Option::is_none")]
    pub set_on: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentications: Option<Vec<WithIdFromTo3AuthenticationsItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    #[serde(rename = "audienceRegistered", default, skip_serializing_if = "Option::is_none")]
    pub audience_registered: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    #[serde(rename = "permissionId", default, skip_serializing_if = "Option::is_none")]
    pub permission_id: Option<String>,
    #[serde(rename = "permissionName", default, skip_serializing_if = "Option::is_none")]
    pub permission_name: Option<String>,
    #[serde(rename = "baseUri", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub base_uri: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub description: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<bool>,
}

pub type WithIdKindKey = Vec<crate::WithSeqOriginAt3>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdKindKey2Roles {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intermediary: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdKindKey2Realm {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub name: Option<Option<String>>,
    #[serde(rename = "isDefault", default, skip_serializing_if = "Option::is_none")]
    pub is_default: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdKindKey2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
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
    pub roles: Option<WithIdKindKey2Roles>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocols: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<i64>,
    #[serde(rename = "firstAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub first_at: Option<Option<f64>>,
    #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub last_at: Option<Option<f64>>,
    #[serde(rename = "selfTarget", default, skip_serializing_if = "Option::is_none")]
    pub self_target: Option<bool>,
    #[serde(rename = "chiefRole", default, skip_serializing_if = "Option::is_none")]
    pub chief_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<WithIdKindKey2Realm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flows: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentications: Option<i64>,
    #[serde(rename = "isSubject", default, skip_serializing_if = "Option::is_none")]
    pub is_subject: Option<bool>,
    #[serde(rename = "isClient", default, skip_serializing_if = "Option::is_none")]
    pub is_client: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kinds: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposes: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dangling: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdLabelCa {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<bool>,
    #[serde(rename = "selfSigned", default, skip_serializing_if = "Option::is_none")]
    pub self_signed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub years: Option<f64>,
    #[serde(rename = "keyUsage", default, skip_serializing_if = "Option::is_none")]
    pub key_usage: Option<Vec<String>>,
    #[serde(rename = "extKeyUsage", default, skip_serializing_if = "Option::is_none")]
    pub ext_key_usage: Option<Vec<String>>,
    #[serde(rename = "pathLen", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub path_len: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

pub type WithIdLabelClassical = Vec<crate::WithIdLabelCa>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdLabelClassical2ItemItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classical: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub families: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

pub type WithIdLabelClassical2 = Vec<WithIdLabelClassical2ItemItem>;

pub type WithIdLabelKid = Vec<crate::WithSerialHexRevokedAtReason2>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdLabelKid2Pqc {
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
pub struct WithIdLabelKid2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(rename = "caId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub ca_id: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
    pub key_alg: Option<String>,
    #[serde(rename = "jwsAlg", default, skip_serializing_if = "Option::is_none")]
    pub jws_alg: Option<String>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
    #[serde(rename = "chainPem", default, skip_serializing_if = "Option::is_none")]
    pub chain_pem: Option<String>,
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub created_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwk: Option<sts_model_management_components_2::JwkValue>,
    #[serde(rename = "withdrawnAt", default, skip_serializing_if = "Option::is_none")]
    pub withdrawn_at: Option<String>,
    #[serde(rename = "withdrawnReason", default, skip_serializing_if = "Option::is_none")]
    pub withdrawn_reason: Option<String>,
    #[serde(rename = "replacedBy", default, skip_serializing_if = "Option::is_none")]
    pub replaced_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(rename = "revokedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub revoked_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub reason: Option<Option<String>>,
    #[serde(rename = "privateKeyHeld", default, skip_serializing_if = "Option::is_none")]
    pub private_key_held: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc: Option<WithIdLabelKid2Pqc>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdLabelKind2ItemItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signs: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slow: Option<bool>,
    #[serde(rename = "tlsUsable", default, skip_serializing_if = "Option::is_none")]
    pub tls_usable: Option<bool>,
}

pub type WithIdLabelKind2 = Vec<WithIdLabelKind2ItemItem>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdLabelSubjectItemItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
    pub key_alg: Option<String>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(rename = "signsUnderApproach", default, skip_serializing_if = "Option::is_none")]
    pub signs_under_approach: Option<bool>,
    #[serde(rename = "hasAlternativeKey", default, skip_serializing_if = "Option::is_none")]
    pub has_alternative_key: Option<bool>,
}

pub type WithIdLabelSubject = Vec<WithIdLabelSubjectItemItem>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdNameDoors {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doors: Option<Vec<String>>,
    #[serde(rename = "doorLabels", default, skip_serializing_if = "Option::is_none")]
    pub door_labels: Option<Vec<String>>,
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<f64>,
    #[serde(rename = "createdBy", default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(rename = "lastUsedAt", default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<f64>,
    #[serde(rename = "lastUsedDoor", default, skip_serializing_if = "Option::is_none")]
    pub last_used_door: Option<String>,
}

pub type WithIdNameType = Vec<crate::WithIdentifierNameOwnsResources>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdNameType2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    #[serde(rename = "resourceServer", default, skip_serializing_if = "Option::is_none")]
    pub resource_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(rename = "ownerKind", default, skip_serializing_if = "Option::is_none")]
    pub owner_kind: Option<String>,
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdNameType3 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(rename = "excludeAttributes", default, skip_serializing_if = "Option::is_none")]
    pub exclude_attributes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<sts_model_base::unions::NumberOrString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facility: Option<sts_model_base::unions::NumberOrString>,
    #[serde(rename = "appName", default, skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<sts_model_base::unions::NumberOrString>,
    #[serde(rename = "rotateBytes", default, skip_serializing_if = "Option::is_none")]
    pub rotate_bytes: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    #[serde(rename = "contentType", default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sourcetype: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub ack: Option<Option<sts_model_base::unions::BoolOrNumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<sts_model_base::unions::StringOrObject>,
    #[serde(rename = "headerText", default, skip_serializing_if = "Option::is_none")]
    pub header_text: Option<String>,
    #[serde(rename = "tokenSet", default, skip_serializing_if = "Option::is_none")]
    pub token_set: Option<bool>,
    #[serde(rename = "secretHeaderSet", default, skip_serializing_if = "Option::is_none")]
    pub secret_header_set: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(rename = "queueDepth", default, skip_serializing_if = "Option::is_none")]
    pub queue_depth: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered: Option<f64>,
    #[serde(rename = "failedPermanent", default, skip_serializing_if = "Option::is_none")]
    pub failed_permanent: Option<f64>,
    #[serde(rename = "droppedGap", default, skip_serializing_if = "Option::is_none")]
    pub dropped_gap: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retries: Option<f64>,
    #[serde(rename = "lastSuccessAt", default, skip_serializing_if = "Option::is_none")]
    pub last_success_at: Option<f64>,
    #[serde(rename = "lastFailureAt", default, skip_serializing_if = "Option::is_none")]
    pub last_failure_at: Option<f64>,
    #[serde(rename = "lastFailure", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub last_failure: Option<Option<String>>,
    #[serde(rename = "lastDisposition", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub last_disposition: Option<Option<String>>,
    #[serde(rename = "pausedUntil", default, skip_serializing_if = "Option::is_none")]
    pub paused_until: Option<f64>,
    #[serde(rename = "failingSince", default, skip_serializing_if = "Option::is_none")]
    pub failing_since: Option<f64>,
    #[serde(rename = "latencyMs", default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<f64>,
    #[serde(rename = "cursorSeq", default, skip_serializing_if = "Option::is_none")]
    pub cursor_seq: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primed: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdOwnerOwnerKindPermissionsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_scopes: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdOwnerOwnerKind {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(rename = "ownerKind", default, skip_serializing_if = "Option::is_none")]
    pub owner_kind: Option<String>,
    #[serde(rename = "requestingParty", default, skip_serializing_if = "Option::is_none")]
    pub requesting_party: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub requester: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(rename = "resourceServer", default, skip_serializing_if = "Option::is_none")]
    pub resource_server: Option<String>,
    #[serde(rename = "ticketKey", default, skip_serializing_if = "Option::is_none")]
    pub ticket_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<WithIdOwnerOwnerKindPermissionsItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<f64>,
    #[serde(rename = "updatedAt", default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<f64>,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdProviderTermsDigest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<sts_model_base::unions::NumberOrString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(rename = "termsDigest", default, skip_serializing_if = "Option::is_none")]
    pub terms_digest: Option<String>,
    #[serde(rename = "termsText", default, skip_serializing_if = "Option::is_none")]
    pub terms_text: Option<String>,
    #[serde(rename = "acceptedBy", default, skip_serializing_if = "Option::is_none")]
    pub accepted_by: Option<String>,
    #[serde(rename = "acceptedVia", default, skip_serializing_if = "Option::is_none")]
    pub accepted_via: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment: Option<String>,
    #[serde(rename = "pageDigest", default, skip_serializing_if = "Option::is_none")]
    pub page_digest: Option<String>,
    #[serde(rename = "acceptedAt", default, skip_serializing_if = "Option::is_none")]
    pub accepted_at: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdRealmClientId4 {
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
pub struct WithIdRealmClientId5 {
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
pub struct WithIdRealmUsername {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub realm: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub username: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub to: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub category: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub template: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub lang: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub subject: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub from: Option<Option<String>>,
    #[serde(rename = "messageId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub message_id: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub via: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub actor: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub transport: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempts: Option<f64>,
    #[serde(rename = "inFlight", default, skip_serializing_if = "Option::is_none")]
    pub in_flight: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub why: Option<Option<String>>,
    #[serde(rename = "providerId", default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(rename = "bodyKept", default, skip_serializing_if = "Option::is_none")]
    pub body_kept: Option<bool>,
    #[serde(rename = "queuedAt", default, skip_serializing_if = "Option::is_none")]
    pub queued_at: Option<String>,
    #[serde(rename = "nextAttemptAt", default, skip_serializing_if = "Option::is_none")]
    pub next_attempt_at: Option<String>,
    #[serde(rename = "lastAttemptAt", default, skip_serializing_if = "Option::is_none")]
    pub last_attempt_at: Option<String>,
    #[serde(rename = "finishedAt", default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub text: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub html: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdRecordedSource {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub recorded: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// When the retention job took this record's evidence off
    /// (`oauth2.idaEvidenceRetentionDays`, ASVS 5.0.0 14.2.7). The
    /// verification's framework, level, time, process and the verified claims
    /// stay.
    #[serde(rename = "evidenceRemoved", default, skip_serializing_if = "Option::is_none")]
    pub evidence_removed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<sts_model_management_components_2::OpenIdConnectIdentityAssuranceVerification>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<sts_model_management_components_3::VerifiedClaimsValuesOpenIdConnect>,
}

pub type WithIdResourceIdScopes = Vec<crate::WithIdStateOwner2>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdResourceIdScopes2Recipient {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdResourceIdScopes2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "resourceId", default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient: Option<WithIdResourceIdScopes2Recipient>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    #[serde(rename = "askMe", default, skip_serializing_if = "Option::is_none")]
    pub ask_me: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdStateAuthorizationServerFinalization {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub note: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdStateAuthorizationServerHistoryItem {
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub note: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdStateAuthorizationServer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(rename = "authorizationServer", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub authorization_server: Option<Option<String>>,
    #[serde(rename = "grantEndpoint", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub grant_endpoint: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub client: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub proof: Option<Option<String>>,
    #[serde(rename = "resourceOwner", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub resource_owner: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub decision: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interaction: Option<sts_model_management_components_2::InteractionValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<i64>,
    #[serde(rename = "derivedFrom", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub derived_from: Option<Option<String>>,
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub created_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "updatedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub updated_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finalization: Option<WithIdStateAuthorizationServerFinalization>,
    #[serde(rename = "grantExpiresAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub grant_expires_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<Vec<WithIdStateAuthorizationServerHistoryItem>>,
}

pub type WithIdStateOwner = Vec<crate::WithIdNameType2>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdStateOwner2PermissionsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdStateOwner2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(rename = "ownerKind", default, skip_serializing_if = "Option::is_none")]
    pub owner_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub requester: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(rename = "resourceServer", default, skip_serializing_if = "Option::is_none")]
    pub resource_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<WithIdStateOwner2PermissionsItem>>,
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<f64>,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdStatusEntryEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdStatusEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<WithIdStatusEntryEntry>,
    #[serde(rename = "entryUri", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub entry_uri: Option<Option<String>>,
    #[serde(rename = "eabKid", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub eab_kid: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orders: Option<i64>,
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub created_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "deactivatedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub deactivated_at: Option<Option<sts_model_base::unions::NumberOrString>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdStatusRequesterClient {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdStatusRequesterApproval {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "approvedAt", default, skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<f64>,
    #[serde(rename = "approvedUntil", default, skip_serializing_if = "Option::is_none")]
    pub approved_until: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdStatusRequesterApprovers {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owners: Option<bool>,
    /// The advice routes approval to the owners of a verified actor too (#2022,
    /// `approver-actor-owners`).
    #[serde(rename = "actorOwners", default, skip_serializing_if = "Option::is_none")]
    pub actor_owners: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum WithIdStatusRequesterCallbackDeliveryState {
    #[serde(rename = "pending")]
    Pending,
    #[serde(rename = "delivered")]
    Delivered,
    #[serde(rename = "failed")]
    Failed,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdStatusRequesterCallbackDeliveryAttemptsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// Empty for a delivery. STS-AUTHZEN-0091 for a failed attempt the job
    /// tries again, STS-AUTHZEN-0135 for the last one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdStatusRequesterCallbackDelivery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<WithIdStatusRequesterCallbackDeliveryState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound: Option<f64>,
    #[serde(rename = "backoffS", default, skip_serializing_if = "Option::is_none")]
    pub backoff_s: Option<f64>,
    #[serde(rename = "nextAt", default, skip_serializing_if = "Option::is_none")]
    pub next_at: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempts: Option<Vec<WithIdStatusRequesterCallbackDeliveryAttemptsItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdStatusRequesterActorChainItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum WithIdStatusRequesterActorVerifiedBy {
    #[serde(rename = "caller")]
    Caller,
    #[serde(rename = "token")]
    Token,
}

/// The verified actor chain (#1204, the ACTOR companion): immediate actor
/// first, and whether the caller itself or its token's act chain authorized it.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdStatusRequesterActor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<Vec<WithIdStatusRequesterActorChainItem>>,
    #[serde(rename = "verifiedBy", default, skip_serializing_if = "Option::is_none")]
    pub verified_by: Option<WithIdStatusRequesterActorVerifiedBy>,
    /// An actor chain an actor assertion proved (#2022): the assertion's
    /// issuer, `iss`. Present instead of verifiedBy, whose values stay the
    /// caller and its token.
    #[serde(rename = "assertedBy", default, skip_serializing_if = "Option::is_none")]
    pub asserted_by: Option<String>,
}

/// The submission's client.source, as recorded (#1204): audit metadata, never
/// verified and never a policy fact.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdStatusRequesterSource {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integration_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdStatusRequester {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<WithIdStatusRequesterClient>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub application: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<sts_model_management_components_1::AuthZenCallerSentDenialBound>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<sts_model_management_components_1::AuthZenCallerSentDenialBound>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<sts_model_management_components_1::AuthZenCallerSentDenialBound>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<sts_model_management_components_2::MembersCallerSAuthZenContext>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emergency: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub justification: Option<String>,
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<f64>,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<f64>,
    #[serde(rename = "finishedAt", default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<f64>,
    #[serde(rename = "decidedBy", default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<WithIdStatusRequesterApproval>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approvers: Option<WithIdStatusRequesterApprovers>,
    #[serde(rename = "callbackDelivery", default, skip_serializing_if = "Option::is_none")]
    pub callback_delivery: Option<WithIdStatusRequesterCallbackDelivery>,
    /// The person who made the request on the hosted form (#1204), when it was
    /// made there.
    #[serde(rename = "formSubmittedBy", default, skip_serializing_if = "Option::is_none")]
    pub form_submitted_by: Option<String>,
    /// The entitlement the request chose from the denial's catalog (#1204).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entitlement: Option<String>,
    /// Its item of the dependent catalog, scoped by the entitlement (#2022, the
    /// CATALOG companion's scope_params).
    #[serde(rename = "entitlementScope", default, skip_serializing_if = "Option::is_none")]
    pub entitlement_scope: Option<String>,
    /// The verified actor chain (#1204, the ACTOR companion): immediate actor
    /// first, and whether the caller itself or its token's act chain authorized
    /// it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<WithIdStatusRequesterActor>,
    /// The submission's client.source, as recorded (#1204): audit metadata,
    /// never verified and never a policy fact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<WithIdStatusRequesterSource>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdentifierNameOwnsResources {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "ownsResources", default, skip_serializing_if = "Option::is_none")]
    pub owns_resources: Option<bool>,
    #[serde(rename = "protectionGranted", default, skip_serializing_if = "Option::is_none")]
    pub protection_granted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tickets: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIndexIdOk {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signalled: Option<bool>,
}

pub type WithIsolatesCollectedFailed = Vec<crate::WithKindPidThreadId>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIsolatesCollectedFailed2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolates: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collected: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unanswered: Option<i64>,
    #[serde(rename = "freedBytes", default, skip_serializing_if = "Option::is_none")]
    pub freed_bytes: Option<f64>,
    #[serde(rename = "longestPauseMs", default, skip_serializing_if = "Option::is_none")]
    pub longest_pause_ms: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithIssuerMatchedAuthorizationServerIssuer {
    V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIssuerMatchedAuthorizationServer {
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub issuer: Option<Option<WithIssuerMatchedAuthorizationServerIssuer>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched: Option<bool>,
    #[serde(rename = "authorizationServer", default, skip_serializing_if = "Option::is_none")]
    pub authorization_server: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithKeyLabelDecides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decides: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(rename = "builtIn", default, skip_serializing_if = "Option::is_none")]
    pub built_in: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setting: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub enabled: Option<Option<bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<String>,
    #[serde(rename = "readsRisk", default, skip_serializing_if = "Option::is_none")]
    pub reads_risk: Option<bool>,
}

pub type WithKeyNamesLabel = serde_json::Map<String, serde_json::Value>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithKeyNamesLabel2ItemItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names: Option<Vec<Option<String>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
}

pub type WithKeyNamesLabel2 = Vec<WithKeyNamesLabel2ItemItem>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithKeyObjectProperty {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub property: Option<String>,
    #[serde(rename = "attributeId", default, skip_serializing_if = "Option::is_none")]
    pub attribute_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(rename = "dataType", default, skip_serializing_if = "Option::is_none")]
    pub data_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplicity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithKindCountIdentifiers {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifiers: Option<Vec<String>>,
    #[serde(rename = "moreIdentifiers", default, skip_serializing_if = "Option::is_none")]
    pub more_identifiers: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithKindPidThreadId {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i64>,
    #[serde(rename = "threadId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub thread_id: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(rename = "heapUsedBeforeBytes", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub heap_used_before_bytes: Option<Option<f64>>,
    #[serde(rename = "heapTotalBeforeBytes", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub heap_total_before_bytes: Option<Option<f64>>,
    #[serde(rename = "heapUsedAfterBytes", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub heap_used_after_bytes: Option<Option<f64>>,
    #[serde(rename = "heapTotalAfterBytes", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub heap_total_after_bytes: Option<Option<f64>>,
    #[serde(rename = "freedBytes", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub freed_bytes: Option<Option<f64>>,
    #[serde(rename = "durationMs", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub duration_ms: Option<Option<f64>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub error: Option<Option<String>>,
}

pub type WithKindTypeLexical = Vec<crate::WithKeyLabelDecides>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithKindTypeLexical2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lexical: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespaces: Option<serde_json::Map<String, serde_json::Value>>,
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
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub description: Option<Option<String>>,
    #[serde(rename = "variableId", default, skip_serializing_if = "Option::is_none")]
    pub variable_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithLabelEncryptionsDecryptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryptions: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decryptions: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failures: Option<i64>,
    #[serde(rename = "plaintextBytes", default, skip_serializing_if = "Option::is_none")]
    pub plaintext_bytes: Option<f64>,
    #[serde(rename = "ciphertextBytes", default, skip_serializing_if = "Option::is_none")]
    pub ciphertext_bytes: Option<f64>,
    /// Milliseconds, 0 when never.
    #[serde(rename = "firstAt", default, skip_serializing_if = "Option::is_none")]
    pub first_at: Option<f64>,
    /// Milliseconds, 0 when never.
    #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none")]
    pub last_at: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithLateFailedUndeliveredUndeliveredItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithLateFailedUndelivered {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub late: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undelivered: Option<Vec<WithLateFailedUndeliveredUndeliveredItem>>,
    #[serde(rename = "boundSeconds", default, skip_serializing_if = "Option::is_none")]
    pub bound_seconds: Option<f64>,
}

pub type WithLdapClaimValue = Vec<sts_model_management_components_1::ClaimValueWouldIssued>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithLdapClaimValue2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ldap: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<sts_model_management_components_1::ClaimValueWouldIssued>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(rename = "ldpTerm", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub ldp_term: Option<Option<String>>,
    #[serde(rename = "claimId", default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<crate::WithLdapClaimValue>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithLinkeddidsOkMessageContext {
    V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithLinkeddidsOkMessage {
    #[serde(rename = "@context", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub context: Option<Option<WithLinkeddidsOkMessageContext>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_dids: Option<Vec<String>>,
}

pub type WithListedMatchedAllMatched = Vec<crate::WithIssuerMatchedAuthorizationServer>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithListedMatchedAllMatched2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listed: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched: Option<i64>,
    #[serde(rename = "allMatched", default, skip_serializing_if = "Option::is_none")]
    pub all_matched: Option<bool>,
    #[serde(rename = "anyUnmatched", default, skip_serializing_if = "Option::is_none")]
    pub any_unmatched: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<crate::WithListedMatchedAllMatched>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<sts_model_management_components_3::RfcDocumentResourcePublishedMay>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithMinVersionTls12Tls13SuitesTls13SuitesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "postQuantum", default, skip_serializing_if = "Option::is_none")]
    pub post_quantum: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithMinVersionTls12Tls13Suites {
    #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub min_version: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls12: Option<bool>,
    #[serde(rename = "tls13Suites", default, skip_serializing_if = "Option::is_none")]
    pub tls13_suites: Option<Vec<WithMinVersionTls12Tls13SuitesTls13SuitesItem>>,
    #[serde(rename = "tls12Ciphers", default, skip_serializing_if = "Option::is_none")]
    pub tls12_ciphers: Option<Vec<String>>,
    #[serde(rename = "pqcOnly", default, skip_serializing_if = "Option::is_none")]
    pub pqc_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<String>,
    #[serde(rename = "signatureAlgorithms", default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithms: Option<String>,
    #[serde(rename = "sessionTimeoutS", default, skip_serializing_if = "Option::is_none")]
    pub session_timeout_s: Option<f64>,
    #[serde(rename = "sessionCacheSize", default, skip_serializing_if = "Option::is_none")]
    pub session_cache_size: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truststore: Option<String>,
    #[serde(rename = "clientAuth", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub client_auth: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithNameCoseAlgOffered {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "coseAlg", default, skip_serializing_if = "Option::is_none")]
    pub cose_alg: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offered: Option<bool>,
    #[serde(rename = "postQuantum", default, skip_serializing_if = "Option::is_none")]
    pub post_quantum: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rank: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insecure: Option<bool>,
    #[serde(rename = "notOfferedBecause", default, skip_serializing_if = "Option::is_none")]
    pub not_offered_because: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithNameDnDescription {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precedence: Option<i64>,
    #[serde(rename = "selectApplications", default, skip_serializing_if = "Option::is_none")]
    pub select_applications: Option<Vec<String>>,
    #[serde(rename = "selectGroups", default, skip_serializing_if = "Option::is_none")]
    pub select_groups: Option<Vec<String>>,
    #[serde(rename = "namedBy", default, skip_serializing_if = "Option::is_none")]
    pub named_by: Option<sts_model_management_components_3::WithApplicationsGroupsPeople>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<sts_model_management_components_3::WithContainerDefinitionContainerObjectClasses>,
    #[serde(rename = "registrationAlgorithms", default, skip_serializing_if = "Option::is_none")]
    pub registration_algorithms: Option<Vec<String>>,
    #[serde(rename = "registrationMode", default, skip_serializing_if = "Option::is_none")]
    pub registration_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanisms: Option<Vec<String>>,
    #[serde(rename = "secondFactors", default, skip_serializing_if = "Option::is_none")]
    pub second_factors: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithNameKindDn {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoped: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNameMethodsUrlMethods {
    V1(Vec<String>),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithNameMethodsUrl {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<WithNameMethodsUrlMethods>,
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
pub struct WithNamePostQuantumRequiredPrecedence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "postQuantumRequired", default, skip_serializing_if = "Option::is_none")]
    pub post_quantum_required: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precedence: Option<f64>,
    #[serde(rename = "selectGroups", default, skip_serializing_if = "Option::is_none")]
    pub select_groups: Option<Vec<String>>,
    #[serde(rename = "namedByApplications", default, skip_serializing_if = "Option::is_none")]
    pub named_by_applications: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNamePrecedenceStoredMinLength {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNamePrecedenceStoredHistory {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNamePrecedenceStoredMinSymbols {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNamePrecedenceStoredRequireUppercase {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNamePrecedenceStoredRequireDigit {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNamePrecedenceStoredGeneratedLength {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNamePrecedenceStoredHashAlgorithm {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNamePrecedenceStoredArgon2Memory {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNamePrecedenceStoredArgon2Iterations {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNamePrecedenceStoredArgon2Parallelism {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNamePrecedenceStoredScryptLogN {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNamePrecedenceStoredScryptBlockSize {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNamePrecedenceStoredScryptParallelism {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithNamePrecedenceStored {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precedence: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherited: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced: Option<bool>,
    #[serde(rename = "minLength", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub min_length: Option<Option<WithNamePrecedenceStoredMinLength>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub history: Option<Option<WithNamePrecedenceStoredHistory>>,
    #[serde(rename = "minSymbols", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub min_symbols: Option<Option<WithNamePrecedenceStoredMinSymbols>>,
    #[serde(rename = "requireUppercase", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub require_uppercase: Option<Option<WithNamePrecedenceStoredRequireUppercase>>,
    #[serde(rename = "requireDigit", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub require_digit: Option<Option<WithNamePrecedenceStoredRequireDigit>>,
    #[serde(rename = "generatedLength", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub generated_length: Option<Option<WithNamePrecedenceStoredGeneratedLength>>,
    #[serde(rename = "hashAlgorithm", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub hash_algorithm: Option<Option<WithNamePrecedenceStoredHashAlgorithm>>,
    #[serde(rename = "argon2Memory", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub argon2_memory: Option<Option<WithNamePrecedenceStoredArgon2Memory>>,
    #[serde(rename = "argon2Iterations", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub argon2_iterations: Option<Option<WithNamePrecedenceStoredArgon2Iterations>>,
    #[serde(rename = "argon2Parallelism", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub argon2_parallelism: Option<Option<WithNamePrecedenceStoredArgon2Parallelism>>,
    #[serde(rename = "scryptLogN", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub scrypt_log_n: Option<Option<WithNamePrecedenceStoredScryptLogN>>,
    #[serde(rename = "scryptBlockSize", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub scrypt_block_size: Option<Option<WithNamePrecedenceStoredScryptBlockSize>>,
    #[serde(rename = "scryptParallelism", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub scrypt_parallelism: Option<Option<WithNamePrecedenceStoredScryptParallelism>>,
}

pub type WithNamePrecedenceStored2 = Vec<crate::WithNameDnDescription>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNamePrecedenceStored6DefaultLocale {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNamePrecedenceStored6PopulatePreferredLanguage {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithNamePrecedenceStored6 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precedence: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherited: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced: Option<bool>,
    #[serde(rename = "defaultLocale", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub default_locale: Option<Option<WithNamePrecedenceStored6DefaultLocale>>,
    #[serde(rename = "populatePreferredLanguage", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub populate_preferred_language: Option<Option<WithNamePrecedenceStored6PopulatePreferredLanguage>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNamePrecedenceStored7RequiredAttributes {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithNamePrecedenceStored7 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precedence: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherited: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<Vec<String>>,
    #[serde(rename = "requiredAttributes", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub required_attributes: Option<Option<WithNamePrecedenceStored7RequiredAttributes>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithNameTitleDescription {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persisted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<i64>,
    #[serde(rename = "largestRealm", default, skip_serializing_if = "Option::is_none")]
    pub largest_realm: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired: Option<i64>,
    #[serde(rename = "maxEntries", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub max_entries: Option<Option<f64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound: Option<String>,
    #[serde(rename = "atBound", default, skip_serializing_if = "Option::is_none")]
    pub at_bound: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifetime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counted: Option<bool>,
    #[serde(rename = "notCountedWhy", default, skip_serializing_if = "Option::is_none")]
    pub not_counted_why: Option<String>,
    #[serde(rename = "hitMeaning", default, skip_serializing_if = "Option::is_none")]
    pub hit_meaning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub hits: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub misses: Option<Option<i64>>,
    #[serde(rename = "hitRatio", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub hit_ratio: Option<Option<f64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evictions: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusals: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub problem: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithNameValueAttribute {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multi: Option<bool>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    #[serde(rename = "nameFormat", default, skip_serializing_if = "Option::is_none")]
    pub name_format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(rename = "claimId", default, skip_serializing_if = "Option::is_none")]
    pub claim_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithNameValueNameFormatValue {
    V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithNameValueNameFormat {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub value: Option<Option<WithNameValueNameFormatValue>>,
    #[serde(rename = "nameFormat", default, skip_serializing_if = "Option::is_none")]
    pub name_format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multi: Option<bool>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithNotBeforeNotAfterAdditionalPropertiesNotBefore {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iso: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithNotBeforeNotAfterAdditionalPropertiesNotAfter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iso: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithNotBeforeNotAfterAdditionalProperties {
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<WithNotBeforeNotAfterAdditionalPropertiesNotBefore>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<WithNotBeforeNotAfterAdditionalPropertiesNotAfter>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOfferedDigitsSecretBitsAlgorithmsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "inUse", default, skip_serializing_if = "Option::is_none")]
    pub in_use: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOfferedDigitsSecretBits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offered: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digits: Option<f64>,
    #[serde(rename = "secretBits", default, skip_serializing_if = "Option::is_none")]
    pub secret_bits: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithms: Option<Vec<WithOfferedDigitsSecretBitsAlgorithmsItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOfferedRpNameRpIdLanesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithms: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOfferedRpNameRpIdCurvesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "coseCurve", default, skip_serializing_if = "Option::is_none")]
    pub cose_curve: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOfferedRpNameRpId {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offered: Option<bool>,
    #[serde(rename = "rpName", default, skip_serializing_if = "Option::is_none")]
    pub rp_name: Option<String>,
    #[serde(rename = "rpId", default, skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
    #[serde(rename = "rpIdSource", default, skip_serializing_if = "Option::is_none")]
    pub rp_id_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithms: Option<crate::WithUrlRowsSerial>,
    #[serde(rename = "algorithmsSource", default, skip_serializing_if = "Option::is_none")]
    pub algorithms_source: Option<String>,
    #[serde(rename = "registrationMode", default, skip_serializing_if = "Option::is_none")]
    pub registration_mode: Option<String>,
    #[serde(rename = "insecureAlgorithms", default, skip_serializing_if = "Option::is_none")]
    pub insecure_algorithms: Option<bool>,
    #[serde(rename = "pqcOnly", default, skip_serializing_if = "Option::is_none")]
    pub pqc_only: Option<bool>,
    #[serde(rename = "pqcAlongsideClassical", default, skip_serializing_if = "Option::is_none")]
    pub pqc_alongside_classical: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lanes: Option<Vec<WithOfferedRpNameRpIdLanesItem>>,
    #[serde(rename = "upgradeMode", default, skip_serializing_if = "Option::is_none")]
    pub upgrade_mode: Option<String>,
    #[serde(rename = "upgradeAlgorithms", default, skip_serializing_if = "Option::is_none")]
    pub upgrade_algorithms: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curves: Option<Vec<WithOfferedRpNameRpIdCurvesItem>>,
    #[serde(rename = "userVerification", default, skip_serializing_if = "Option::is_none")]
    pub user_verification: Option<String>,
    #[serde(rename = "userVerificationEnforced", default, skip_serializing_if = "Option::is_none")]
    pub user_verification_enforced: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<String>,
    #[serde(rename = "attestationPolicy", default, skip_serializing_if = "Option::is_none")]
    pub attestation_policy: Option<String>,
    #[serde(rename = "attestationPolicyConfigured", default, skip_serializing_if = "Option::is_none")]
    pub attestation_policy_configured: Option<String>,
    #[serde(rename = "attestationVerified", default, skip_serializing_if = "Option::is_none")]
    pub attestation_verified: Option<bool>,
    #[serde(rename = "attestationDemandsTrust", default, skip_serializing_if = "Option::is_none")]
    pub attestation_demands_trust: Option<bool>,
    #[serde(rename = "attestationFormats", default, skip_serializing_if = "Option::is_none")]
    pub attestation_formats: Option<Vec<String>>,
    #[serde(rename = "attestationAllowedAaguids", default, skip_serializing_if = "Option::is_none")]
    pub attestation_allowed_aaguids: Option<Vec<String>>,
    #[serde(rename = "attestationMinCertificationLevel", default, skip_serializing_if = "Option::is_none")]
    pub attestation_min_certification_level: Option<String>,
    #[serde(rename = "attestationRequireFips", default, skip_serializing_if = "Option::is_none")]
    pub attestation_require_fips: Option<bool>,
    #[serde(rename = "attestationAllowSafetynet", default, skip_serializing_if = "Option::is_none")]
    pub attestation_allow_safetynet: Option<bool>,
    #[serde(rename = "attestationAndroidSoftwareKeys", default, skip_serializing_if = "Option::is_none")]
    pub attestation_android_software_keys: Option<bool>,
    #[serde(rename = "attestationTrustAnchors", default, skip_serializing_if = "Option::is_none")]
    pub attestation_trust_anchors: Option<f64>,
    #[serde(rename = "timeoutMs", default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<f64>,
    #[serde(rename = "authenticatorAttachment", default, skip_serializing_if = "Option::is_none")]
    pub authenticator_attachment: Option<String>,
    #[serde(rename = "residentKey", default, skip_serializing_if = "Option::is_none")]
    pub resident_key: Option<String>,
    #[serde(rename = "credProps", default, skip_serializing_if = "Option::is_none")]
    pub cred_props: Option<bool>,
    #[serde(rename = "primaryAllowed", default, skip_serializing_if = "Option::is_none")]
    pub primary_allowed: Option<bool>,
    #[serde(rename = "mfaAllowed", default, skip_serializing_if = "Option::is_none")]
    pub mfa_allowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usernameless: Option<bool>,
    #[serde(rename = "maxKeysPerPerson", default, skip_serializing_if = "Option::is_none")]
    pub max_keys_per_person: Option<f64>,
    #[serde(rename = "signatureCounter", default, skip_serializing_if = "Option::is_none")]
    pub signature_counter: Option<String>,
    #[serde(rename = "clientDataHash", default, skip_serializing_if = "Option::is_none")]
    pub client_data_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mds: Option<crate::WithUrlRowsSerial2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOidNameLabel {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub critical: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<crate::X>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub text: Option<Option<String>>,
    #[serde(rename = "parseError", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub parse_error: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkDeliveredHeld {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<bool>,
    #[serde(rename = "deadLettered", default, skip_serializing_if = "Option::is_none")]
    pub dead_lettered: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<sts_model_management_components_3::SecurityEventTokenSClaims>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub status: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub err: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub why: Option<Option<String>>,
}

pub type WithOkKeyScope = Vec<crate::WithRelationshipLabelProtocol>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkKeyScope2NotificationsItem {
    #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(rename = "sessionRequired", default, skip_serializing_if = "Option::is_none")]
    pub session_required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkKeyScope2CleanupsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wreply: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkKeyScope2LogoutRequestsItem {
    #[serde(rename = "entityId", default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkKeyScope2AcrossClusterItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkKeyScope2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminated: Option<crate::WithIdFamilyKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<crate::WithIdFamilyKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notifications: Option<Vec<WithOkKeyScope2NotificationsItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanups: Option<Vec<WithOkKeyScope2CleanupsItem>>,
    #[serde(rename = "logoutRequests", default, skip_serializing_if = "Option::is_none")]
    pub logout_requests: Option<Vec<WithOkKeyScope2LogoutRequestsItem>>,
    #[serde(rename = "partnerLogouts", default, skip_serializing_if = "Option::is_none")]
    pub partner_logouts: Option<crate::WithOkKeyScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel: Option<sts_model_management_components_2::WithAdditionalPropertiesPropertiesEnded>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(rename = "acrossCluster", default, skip_serializing_if = "Option::is_none")]
    pub across_cluster: Option<Vec<WithOkKeyScope2AcrossClusterItem>>,
}

pub type WithOkKindHolder = Vec<crate::WithSerialHexLabelSubject>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkKindHolder2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<String>,
    #[serde(rename = "implicitName", default, skip_serializing_if = "Option::is_none")]
    pub implicit_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificates: Option<crate::WithOkKindHolder>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    #[serde(rename = "keyAlgorithms", default, skip_serializing_if = "Option::is_none")]
    pub key_algorithms: Option<Vec<String>>,
    #[serde(rename = "defaultKeyAlg", default, skip_serializing_if = "Option::is_none")]
    pub default_key_alg: Option<String>,
    #[serde(rename = "revocationReasons", default, skip_serializing_if = "Option::is_none")]
    pub revocation_reasons: Option<Vec<String>>,
    #[serde(rename = "passwordMin", default, skip_serializing_if = "Option::is_none")]
    pub password_min: Option<f64>,
    #[serde(rename = "caAvailable", default, skip_serializing_if = "Option::is_none")]
    pub ca_available: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkLoadedExamined {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub examined: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<sts_model_base::unions::BoolOrString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors10 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<sts_model_management_components_2::DeviceView>,
    /// The key's id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(rename = "sessionsEnded", default, skip_serializing_if = "Option::is_none")]
    pub sessions_ended: Option<f64>,
    #[serde(rename = "certificatesRevoked", default, skip_serializing_if = "Option::is_none")]
    pub certificates_revoked: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors100Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors100 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors100Changed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<crate::WithSerialHexLabelSubject2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<sts_model_management_components_2::EntryValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// True when the certificate was already revoked. The earlier entry is kept
    /// and its date does not move.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub already: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors101Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors101 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors101Changed>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub dn: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificates: Option<crate::WithSubjectLabelEnrolledAt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors102Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors102 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors102Changed>,
    #[serde(rename = "softwareStatement", default, skip_serializing_if = "Option::is_none")]
    pub software_statement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<sts_model_management_components_3::SoftwareStatementSClaimsRfc>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors103Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors103AssertionConsumerServicesItem {
    V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors103SingleLogoutServicesItem {
    V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors103 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors103Changed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub how: Option<String>,
    #[serde(rename = "entityId", default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(rename = "certificateUse", default, skip_serializing_if = "Option::is_none")]
    pub certificate_use: Option<String>,
    #[serde(rename = "signingCertificates", default, skip_serializing_if = "Option::is_none")]
    pub signing_certificates: Option<i64>,
    #[serde(rename = "assertionConsumerServices", default, skip_serializing_if = "Option::is_none")]
    pub assertion_consumer_services: Option<Vec<Option<WithOkMessageErrors103AssertionConsumerServicesItem>>>,
    #[serde(rename = "singleLogoutServices", default, skip_serializing_if = "Option::is_none")]
    pub single_logout_services: Option<Vec<Option<WithOkMessageErrors103SingleLogoutServicesItem>>>,
    #[serde(rename = "nameIdFormats", default, skip_serializing_if = "Option::is_none")]
    pub name_id_formats: Option<Vec<String>>,
    #[serde(rename = "authnRequestsSigned", default, skip_serializing_if = "Option::is_none")]
    pub authn_requests_signed: Option<bool>,
    #[serde(rename = "wantAssertionsSigned", default, skip_serializing_if = "Option::is_none")]
    pub want_assertions_signed: Option<bool>,
    #[serde(rename = "validUntil", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub valid_until: Option<Option<String>>,
    #[serde(rename = "cacheDuration", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub cache_duration: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors104Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors104 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors104Changed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(rename = "contentType", default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<sts_model_management_components_3::RfcDocumentResourcePublishedMay>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pretty: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members: Option<sts_model_management_components_3::WithCheckedMatchesExpected>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Vec<String>>,
    #[serde(rename = "signedMetadata", default, skip_serializing_if = "Option::is_none")]
    pub signed_metadata: Option<sts_model_management_components_3::RfcDocumentResourcePublishedMay>,
    #[serde(rename = "resourceCheck", default, skip_serializing_if = "Option::is_none")]
    pub resource_check: Option<sts_model_management_components_3::WithCheckedMatchesExpected2>,
    #[serde(rename = "authorizationServers", default, skip_serializing_if = "Option::is_none")]
    pub authorization_servers: Option<crate::WithListedMatchedAllMatched2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<crate::WithDetailsTypeLinesNameIdentifier2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warnings: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors105Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors105FilesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors105 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors105Changed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Vec<String>>,
    #[serde(rename = "leftOut", default, skip_serializing_if = "Option::is_none")]
    pub left_out: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ldif: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<WithOkMessageErrors105FilesItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors106 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<crate::WithIdStateAuthorizationServer>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors107 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub problems: Option<Option<Vec<serde_json::Value>>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors108 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub problems: Option<Option<Vec<serde_json::Value>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pep: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
    #[serde(rename = "dnsNames", default, skip_serializing_if = "Option::is_none")]
    pub dns_names: Option<Vec<String>>,
    #[serde(rename = "ipAddresses", default, skip_serializing_if = "Option::is_none")]
    pub ip_addresses: Option<Vec<String>>,
    #[serde(rename = "replacedSerialHex", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub replaced_serial_hex: Option<Option<String>>,
    #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
    #[serde(rename = "chainPem", default, skip_serializing_if = "Option::is_none")]
    pub chain_pem: Option<Vec<String>>,
    #[serde(rename = "fullChainPem", default, skip_serializing_if = "Option::is_none")]
    pub full_chain_pem: Option<String>,
    #[serde(rename = "anchorPem", default, skip_serializing_if = "Option::is_none")]
    pub anchor_pem: Option<String>,
    #[serde(rename = "privateKeyPem", default, skip_serializing_if = "Option::is_none")]
    pub private_key_pem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors109 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<sts_model_management_components_3::ReportValue>,
}

pub type WithOkMessageErrors11 = Vec<crate::WithIndexIdOk>;

pub type WithOkMessageErrors110 = Vec<crate::WithOkDeliveredHeld>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors111 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warnings: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reports: Option<crate::WithOkMessageErrors110>,
}

pub type WithOkMessageErrors112 = Vec<crate::WithFingerprint256PemKind>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors113RefusedItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors113 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added: Option<crate::WithOkMessageErrors112>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicates: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<Vec<WithOkMessageErrors113RefusedItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors114 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pins: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truststore: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changes: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors115 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<sts_model_management_components_1::ChainValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workbench: Option<crate::WithFieldsProfilesPqModes2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors116 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared: Option<bool>,
    #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
    #[serde(rename = "chainPem", default, skip_serializing_if = "Option::is_none")]
    pub chain_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<sts_model_management_components_2::JwksValue>,
    #[serde(rename = "privateKeyPem", default, skip_serializing_if = "Option::is_none")]
    pub private_key_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(rename = "jwsAlg", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub jws_alg: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workbench: Option<crate::WithFieldsProfilesPqModes2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors117 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub reason: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub already: Option<bool>,
    #[serde(rename = "onList", default, skip_serializing_if = "Option::is_none")]
    pub on_list: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undeclared: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workbench: Option<crate::WithFieldsProfilesPqModes2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors118Revocation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors118 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<WithOkMessageErrors118Revocation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(rename = "jwsAlg", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub jws_alg: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workbench: Option<crate::WithFieldsProfilesPqModes2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors119 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workbench: Option<crate::WithFieldsProfilesPqModes2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors12 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub results: Option<crate::WithOkMessageErrors11>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors120 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<crate::WithIdCaProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workbench: Option<crate::WithFieldsProfilesPqModes2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors121FilesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors121 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<WithOkMessageErrors121FilesItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workbench: Option<crate::WithFieldsProfilesPqModes2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors122 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<sts_model_management_components_3::RootValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workbench: Option<crate::WithFieldsProfilesPqModes2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors123 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(rename = "activatesAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub activates_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workbench: Option<crate::WithFieldsProfilesPqModes2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors124 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unpinned: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workbench: Option<crate::WithFieldsProfilesPqModes2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors125 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<sts_model_management_components_2::EntryValue2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub already: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workbench: Option<crate::WithFieldsProfilesPqModes2>,
}

pub type WithOkMessageErrors126 = Vec<crate::WithSubjectIssuerSerial>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors127AddedAnchorsItem {
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub subject: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub fingerprint256: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub source: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors127 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicates: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchors: Option<f64>,
    #[serde(rename = "addedAnchors", default, skip_serializing_if = "Option::is_none")]
    pub added_anchors: Option<Vec<WithOkMessageErrors127AddedAnchorsItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persisted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors128RemovedAnchor {
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub subject: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub fingerprint256: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub source: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors128 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchors: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persisted: Option<bool>,
    #[serde(rename = "removedAnchor", default, skip_serializing_if = "Option::is_none")]
    pub removed_anchor: Option<WithOkMessageErrors128RemovedAnchor>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors129 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    /// The identifier of the application entry that holds the key (#2668): the
    /// application that lists the SPN on `krb5ServicePrincipalName`, or
    /// `<spn>@<realm>` when none does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kvno: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etypes: Option<Vec<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retained: Option<sts_model_management_components_2::WithAdditionalPropertiesPropertiesPrincipal>,
    #[serde(rename = "keytabKvnos", default, skip_serializing_if = "Option::is_none")]
    pub keytab_kvnos: Option<Vec<i64>>,
    #[serde(rename = "keytabFilename", default, skip_serializing_if = "Option::is_none")]
    pub keytab_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keytab: Option<String>,
    #[serde(rename = "trustRealm", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub trust_realm: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors13 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors130 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    /// The identifier of the application entry that holds the key (#2668): the
    /// application that lists the SPN on `krb5ServicePrincipalName`, or
    /// `<spn>@<realm>` when none does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    #[serde(rename = "trustRealm", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub trust_realm: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors131 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(rename = "trustRealm", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub trust_realm: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors132 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kvnos: Option<Vec<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    #[serde(rename = "currentKvno", default, skip_serializing_if = "Option::is_none")]
    pub current_kvno: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spn: Option<String>,
    /// The identifier of the application entry that holds the key (#2668): the
    /// application that lists the SPN on `krb5ServicePrincipalName`, or
    /// `<spn>@<realm>` when none does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    #[serde(rename = "trustRealm", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub trust_realm: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors133SignedOut {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminated: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub message: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors133 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub realm: Option<Option<String>>,
    #[serde(rename = "trustRealm", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub trust_realm: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kvno: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etypes: Option<Vec<i64>>,
    #[serde(rename = "keytabKvnos", default, skip_serializing_if = "Option::is_none")]
    pub keytab_kvnos: Option<Vec<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(rename = "keytabFilename", default, skip_serializing_if = "Option::is_none")]
    pub keytab_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keytab: Option<String>,
    #[serde(rename = "passwordSet", default, skip_serializing_if = "Option::is_none")]
    pub password_set: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated: Option<bool>,
    #[serde(rename = "signedOut", default, skip_serializing_if = "Option::is_none")]
    pub signed_out: Option<WithOkMessageErrors133SignedOut>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors134 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queued: Option<bool>,
    #[serde(rename = "runId", default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<sts_model_base::unions::NumberOrString>,
    #[serde(rename = "alreadyQueued", default, skip_serializing_if = "Option::is_none")]
    pub already_queued: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalidate: Option<bool>,
    #[serde(rename = "trustRealm", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub trust_realm: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors135 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(rename = "trustRealm", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub trust_realm: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<sts_model_management_components_3::TrustValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shown: Option<sts_model_management_components_3::ShownValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub here: Option<sts_model_management_components_3::TrustValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub there: Option<sts_model_management_components_3::TrustValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<bool>,
    #[serde(rename = "otherRealm", default, skip_serializing_if = "Option::is_none")]
    pub other_realm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotated: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors136 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationSummaryWithSeen>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors137 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "stillRequired", default, skip_serializing_if = "Option::is_none")]
    pub still_required: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors138 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors139 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gated: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors14LeaderAtRequest {
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub node: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub pid: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub token: Option<Option<f64>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors14 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<bool>,
    #[serde(rename = "runId", default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(rename = "alreadyQueued", default, skip_serializing_if = "Option::is_none")]
    pub already_queued: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<crate::WithRunIdJobIdRealm2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(rename = "leaderAtRequest", default, skip_serializing_if = "Option::is_none")]
    pub leader_at_request: Option<WithOkMessageErrors14LeaderAtRequest>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors140OwnersItem {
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
pub struct WithOkMessageErrors140 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owners: Option<Vec<WithOkMessageErrors140OwnersItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors141 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "ownerProtected", default, skip_serializing_if = "Option::is_none")]
    pub owner_protected: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<sts_model_management_components_3::ServiceAccountView>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors142 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<crate::WithNamePrecedenceStored>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors143 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<sts_model_management_components_1::AuthenticationPolicyRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors144 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<sts_model_management_components_2::PolicyValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors145 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<sts_model_management_components_3::ServiceAccountPolicyRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors146 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<sts_model_management_components_2::PasskeyPolicyRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors147 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors148 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<crate::WithNamePrecedenceStored6>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors149 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<crate::WithNamePrecedenceStored7>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors15UnansweredItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i64>,
    #[serde(rename = "threadId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub thread_id: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors15 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(rename = "generatedAt", default, skip_serializing_if = "Option::is_none")]
    pub generated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub node: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<crate::WithIsolatesCollectedFailed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unanswered: Option<Vec<WithOkMessageErrors15UnansweredItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totals: Option<crate::WithIsolatesCollectedFailed2>,
    #[serde(rename = "threadIds", default, skip_serializing_if = "Option::is_none")]
    pub thread_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors150 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<sts_model_management_components_1::CustomAttributeDefinition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holders: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors151 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<sts_model_management_components_3::PostLoginPolicyRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors152 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationSummaryWithSeen>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked: Option<i64>,
    #[serde(rename = "withdrawnAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub withdrawn_at: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub dn: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors153 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<sts_model_management_components_3::SpiffeRegistrationView>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors154 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "referenceTypes", default, skip_serializing_if = "Option::is_none")]
    pub reference_types: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors155 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<crate::WithIdDnAttestationType>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors156 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub expires_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "agentSpiffeId", default, skip_serializing_if = "Option::is_none")]
    pub agent_spiffe_id: Option<String>,
}

pub type WithOkMessageErrors157 = Vec<sts_model_management_components_3::WithAtOperationOutcome2>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors158Target {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors158 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(rename = "hmacKey", default, skip_serializing_if = "Option::is_none")]
    pub hmac_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub expires_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<WithOkMessageErrors158Target>,
    #[serde(rename = "targetUri", default, skip_serializing_if = "Option::is_none")]
    pub target_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certbot: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors159 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<crate::WithIdStatusEntry>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors16 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<bool>,
    #[serde(rename = "runId", default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emergency: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub units: Option<Vec<String>>,
    /// The address to follow the run at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors160 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors161 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(rename = "hostNames", default, skip_serializing_if = "Option::is_none")]
    pub host_names: Option<Vec<String>>,
    #[serde(rename = "entryUri", default, skip_serializing_if = "Option::is_none")]
    pub entry_uri: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors162Target {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors162 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<WithOkMessageErrors162Target>,
    #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
    pub key_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<crate::WithSerialHexEntryEntryUri>,
    #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
    #[serde(rename = "chainPem", default, skip_serializing_if = "Option::is_none")]
    pub chain_pem: Option<Vec<String>>,
    #[serde(rename = "privateKeyPem", default, skip_serializing_if = "Option::is_none")]
    pub private_key_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors163Entry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors163 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<WithOkMessageErrors163Entry>,
    #[serde(rename = "entryUri", default, skip_serializing_if = "Option::is_none")]
    pub entry_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors164Entry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors164 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(rename = "hostNames", default, skip_serializing_if = "Option::is_none")]
    pub host_names: Option<Vec<String>>,
    #[serde(rename = "entryUri", default, skip_serializing_if = "Option::is_none")]
    pub entry_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<WithOkMessageErrors164Entry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unchanged: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors165Target {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors165 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub expires_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<WithOkMessageErrors165Target>,
    #[serde(rename = "entryUri", default, skip_serializing_if = "Option::is_none")]
    pub entry_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(rename = "plainUrl", default, skip_serializing_if = "Option::is_none")]
    pub plain_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors166 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ra: Option<crate::WithPresentStatusSubject>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors167 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(rename = "entryUri", default, skip_serializing_if = "Option::is_none")]
    pub entry_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors168 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(rename = "entryUri", default, skip_serializing_if = "Option::is_none")]
    pub entry_uri: Option<String>,
    #[serde(rename = "hostNames", default, skip_serializing_if = "Option::is_none")]
    pub host_names: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors169 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subordinate: Option<crate::WithEntityIdJwksMetadata>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors17 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(rename = "activationUrl", default, skip_serializing_if = "Option::is_none")]
    pub activation_url: Option<String>,
    #[serde(rename = "activationLink", default, skip_serializing_if = "Option::is_none")]
    pub activation_link: Option<String>,
    #[serde(rename = "mailedTo", default, skip_serializing_if = "Option::is_none")]
    pub mailed_to: Option<String>,
    #[serde(rename = "mailError", default, skip_serializing_if = "Option::is_none")]
    pub mail_error: Option<String>,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub expires_at: Option<Option<sts_model_base::unions::NumberOrString>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors170 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collection: Option<sts_model_management_components_3::WithCrawlCrawlEverySJobOff>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors171 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<sts_model_management_components_2::JwkSetMetadataDocumentMetadata>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors172MarkType {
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
pub struct WithOkMessageErrors172 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(rename = "markType", default, skip_serializing_if = "Option::is_none")]
    pub mark_type: Option<WithOkMessageErrors172MarkType>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors173 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(rename = "markPolicy", default, skip_serializing_if = "Option::is_none")]
    pub mark_policy: Option<crate::WithTypeIssuersOwner>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors174 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<crate::WithSubjectAnchorExpiresAt>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors175ClientId {
    V1(Vec<sts_model_base::unions::BoolOrNumberOrString>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors175 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_uri_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub client_id: Option<Option<WithOkMessageErrors175ClientId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors176FailuresItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors176 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<crate::WithIdDialectHost>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row: Option<sts_model_management_components_3::RowValue>,
    #[serde(rename = "runId", default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<sts_model_base::unions::NumberOrString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failures: Option<Vec<WithOkMessageErrors176FailuresItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors177 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<sts_model_management_components_2::DestinationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub version: Option<Option<sts_model_base::unions::NumberOrString>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors178 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row: Option<crate::WithKeyObjectProperty>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors179 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller: Option<crate::WithDnNameKind>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors18Existing {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors18 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<crate::WithDnOriginCreatedAt2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typed: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invented: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    #[serde(rename = "serviceAccount", default, skip_serializing_if = "Option::is_none")]
    pub service_account: Option<bool>,
    #[serde(rename = "serviceAccountError", default, skip_serializing_if = "Option::is_none")]
    pub service_account_error: Option<String>,
    #[serde(rename = "credentialError", default, skip_serializing_if = "Option::is_none")]
    pub credential_error: Option<String>,
    #[serde(rename = "passwordSet", default, skip_serializing_if = "Option::is_none")]
    pub password_set: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(rename = "activationUrl", default, skip_serializing_if = "Option::is_none")]
    pub activation_url: Option<String>,
    #[serde(rename = "activationLink", default, skip_serializing_if = "Option::is_none")]
    pub activation_link: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing: Option<WithOkMessageErrors18Existing>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown: Option<Vec<String>>,
    #[serde(rename = "mailedTo", default, skip_serializing_if = "Option::is_none")]
    pub mailed_to: Option<String>,
    #[serde(rename = "mailError", default, skip_serializing_if = "Option::is_none")]
    pub mail_error: Option<String>,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub expires_at: Option<Option<sts_model_base::unions::NumberOrString>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors180 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<crate::WithIdStatusRequester>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors181 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked: Option<i64>,
    #[serde(rename = "ownsResources", default, skip_serializing_if = "Option::is_none")]
    pub owns_resources: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors182 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors183 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<crate::WithIdResourceIdScopes2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors184 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<crate::WithIdOwnerOwnerKind>,
}

pub type WithOkMessageErrors185 = Vec<crate::WithUsernameDnKind2>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors186 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(rename = "runId", default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(rename = "alreadyQueued", default, skip_serializing_if = "Option::is_none")]
    pub already_queued: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors187 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started: Option<crate::WithIdActivityGroups>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors188Diagnostic {
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub disposition: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors188 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<crate::WithIdNameType3>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<WithOkMessageErrors188Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors189 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo: Option<crate::WithTypeWidthHeight>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors19 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors190 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors191Certificate {
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub subject: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub serial: Option<Option<String>>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_after: Option<Option<String>>,
    #[serde(rename = "rootPem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub root_pem: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors191CellsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cell: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors191 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<sts_model_management_components_1::ClientValue2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<WithOkMessageErrors191Certificate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery: Option<crate::WithOkPatchFilter>,
    #[serde(rename = "totalResults", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub total_results: Option<Option<f64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cells: Option<Vec<WithOkMessageErrors191CellsItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cell: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deprovisioned: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(rename = "notPushedHere", default, skip_serializing_if = "Option::is_none")]
    pub not_pushed_here: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors192 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row: Option<crate::WithIdRealmClientId4>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<crate::WithIdClientIdCommand>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors193 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row: Option<crate::WithIdRealmClientId5>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors194TlsCertificatesItem {
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
    pub key_alg: Option<String>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_before: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_after: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub reason: Option<Option<String>>,
    #[serde(rename = "revokedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub revoked_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors194Tls {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<String>,
    #[serde(rename = "implicitName", default, skip_serializing_if = "Option::is_none")]
    pub implicit_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificates: Option<Vec<WithOkMessageErrors194TlsCertificatesItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    #[serde(rename = "keyAlgorithms", default, skip_serializing_if = "Option::is_none")]
    pub key_algorithms: Option<Vec<String>>,
    #[serde(rename = "defaultKeyAlg", default, skip_serializing_if = "Option::is_none")]
    pub default_key_alg: Option<String>,
    #[serde(rename = "revocationReasons", default, skip_serializing_if = "Option::is_none")]
    pub revocation_reasons: Option<Vec<String>>,
    #[serde(rename = "passwordMin", default, skip_serializing_if = "Option::is_none")]
    pub password_min: Option<f64>,
    #[serde(rename = "caAvailable", default, skip_serializing_if = "Option::is_none")]
    pub ca_available: Option<bool>,
    #[serde(rename = "entryDn", default, skip_serializing_if = "Option::is_none")]
    pub entry_dn: Option<String>,
    #[serde(rename = "subjectDn", default, skip_serializing_if = "Option::is_none")]
    pub subject_dn: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors194 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<crate::WithSerialHexSubjectKeyAlg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<crate::WithPkcs12KeyChain>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<WithOkMessageErrors194Tls>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors195TlsCertificatesItem {
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
    pub key_alg: Option<String>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_before: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_after: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub reason: Option<Option<String>>,
    #[serde(rename = "revokedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub revoked_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors195Tls {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<String>,
    #[serde(rename = "implicitName", default, skip_serializing_if = "Option::is_none")]
    pub implicit_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificates: Option<Vec<WithOkMessageErrors195TlsCertificatesItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    #[serde(rename = "keyAlgorithms", default, skip_serializing_if = "Option::is_none")]
    pub key_algorithms: Option<Vec<String>>,
    #[serde(rename = "defaultKeyAlg", default, skip_serializing_if = "Option::is_none")]
    pub default_key_alg: Option<String>,
    #[serde(rename = "revocationReasons", default, skip_serializing_if = "Option::is_none")]
    pub revocation_reasons: Option<Vec<String>>,
    #[serde(rename = "passwordMin", default, skip_serializing_if = "Option::is_none")]
    pub password_min: Option<f64>,
    #[serde(rename = "caAvailable", default, skip_serializing_if = "Option::is_none")]
    pub ca_available: Option<bool>,
    #[serde(rename = "entryDn", default, skip_serializing_if = "Option::is_none")]
    pub entry_dn: Option<String>,
    #[serde(rename = "subjectDn", default, skip_serializing_if = "Option::is_none")]
    pub subject_dn: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors195 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<crate::WithSlotLabelSerialHex>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub already: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<crate::WithSerialHexRevokedAtReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<WithOkMessageErrors195Tls>,
}

pub type WithOkMessageErrors2 = Vec<crate::WithLabelEncryptionsDecryptions>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors20 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(rename = "sessionsEnded", default, skip_serializing_if = "Option::is_none")]
    pub sessions_ended: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors21 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<bool>,
    #[serde(rename = "sessionsEnded", default, skip_serializing_if = "Option::is_none")]
    pub sessions_ended: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors22 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pseudonyms: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub pending: Option<Option<sts_model_base::unions::BoolOrStringOrObject>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors23 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors24 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors25SignedOut {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminated: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors25 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(rename = "forcedChange", default, skip_serializing_if = "Option::is_none")]
    pub forced_change: Option<bool>,
    #[serde(rename = "signedOut", default, skip_serializing_if = "Option::is_none")]
    pub signed_out: Option<WithOkMessageErrors25SignedOut>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors26SignedOut {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminated: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors26 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(rename = "resetUrl", default, skip_serializing_if = "Option::is_none")]
    pub reset_url: Option<String>,
    #[serde(rename = "passwordRevoked", default, skip_serializing_if = "Option::is_none")]
    pub password_revoked: Option<bool>,
    #[serde(rename = "signedOut", default, skip_serializing_if = "Option::is_none")]
    pub signed_out: Option<WithOkMessageErrors26SignedOut>,
    #[serde(rename = "mailedTo", default, skip_serializing_if = "Option::is_none")]
    pub mailed_to: Option<String>,
    #[serde(rename = "mailError", default, skip_serializing_if = "Option::is_none")]
    pub mail_error: Option<String>,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub expires_at: Option<Option<sts_model_base::unions::NumberOrString>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors27RemovedItem {
    #[serde(rename = "credentialId", default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(rename = "enrolledAt", default, skip_serializing_if = "Option::is_none")]
    pub enrolled_at: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors27 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<Vec<WithOkMessageErrors27RemovedItem>>,
    #[serde(rename = "sessionsEnded", default, skip_serializing_if = "Option::is_none")]
    pub sessions_ended: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors28 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<crate::WithTotpKeysBackupCodes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirement: Option<crate::WithRequiredByUserByRealm>,
    #[serde(rename = "sessionsEnded", default, skip_serializing_if = "Option::is_none")]
    pub sessions_ended: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors29 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirement: Option<crate::WithRequiredByUserByRealm>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors3 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted: Option<bool>,
    #[serde(rename = "runId", default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// The address to follow the run at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors30SignedOut {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminated: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors30 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(rename = "serviceAccount", default, skip_serializing_if = "Option::is_none")]
    pub service_account: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<sts_model_management_components_3::ServiceAccountView>,
    #[serde(rename = "signedOut", default, skip_serializing_if = "Option::is_none")]
    pub signed_out: Option<WithOkMessageErrors30SignedOut>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors31 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<sts_model_management_components_3::ServiceAccountView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors32 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(rename = "runId", default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<sts_model_base::unions::NumberOrString>,
    #[serde(rename = "alreadyQueued", default, skip_serializing_if = "Option::is_none")]
    pub already_queued: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors33 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(rename = "notDelegated", default, skip_serializing_if = "Option::is_none")]
    pub not_delegated: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors34 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(rename = "mayAct", default, skip_serializing_if = "Option::is_none")]
    pub may_act: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors35 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantics: Option<Vec<String>>,
    #[serde(rename = "defaultSemantics", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub default_semantics: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors36 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors37 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors38SshCertificatesItem {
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
pub struct WithOkMessageErrors38 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificates: Option<crate::WithSubjectLabelEnrolledAt>,
    #[serde(rename = "smimeCertificates", default, skip_serializing_if = "Option::is_none")]
    pub smime_certificates: Option<crate::WithSubjectLabelEnrolledAt>,
    #[serde(rename = "sshCertificates", default, skip_serializing_if = "Option::is_none")]
    pub ssh_certificates: Option<Vec<WithOkMessageErrors38SshCertificatesItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors39 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<crate::WithSerialHexSubjectKeyAlg>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<crate::WithPkcs12KeyChain>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing: Option<crate::WithOkKindHolder2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors4 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors40 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<crate::WithSlotLabelSerialHex>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub already: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<crate::WithSerialHexRevokedAtReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signing: Option<crate::WithOkKindHolder2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors41 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolled: Option<crate::WithSubjectLabelEnrolledAt2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors42 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub preferred: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors43 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deactivated: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors44 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<crate::WithIdRecordedSource>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors45 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<sts_model_management_components_2::EndedValue>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors46 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors47 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(rename = "appPassword", default, skip_serializing_if = "Option::is_none")]
    pub app_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doors: Option<Vec<String>>,
    #[serde(rename = "doorLabels", default, skip_serializing_if = "Option::is_none")]
    pub door_labels: Option<Vec<String>>,
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<f64>,
    #[serde(rename = "createdBy", default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(rename = "lastUsedAt", default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<f64>,
    #[serde(rename = "lastUsedDoor", default, skip_serializing_if = "Option::is_none")]
    pub last_used_door: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors48 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked: Option<crate::WithIdNameDoors>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors49 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(rename = "upgradeId", default, skip_serializing_if = "Option::is_none")]
    pub upgrade_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ceremony: Option<sts_model_management_components_3::WithChallengeRpIdAllow>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors5RealmsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streams: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors5 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streams: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realms: Option<Vec<WithOkMessageErrors5RealmsItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors50 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ceremony: Option<sts_model_management_components_3::WithChallengeRpIdUser>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors51 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(rename = "credentialId", default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(rename = "previousAlgorithm", default, skip_serializing_if = "Option::is_none")]
    pub previous_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors52 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(rename = "enrolmentId", default, skip_serializing_if = "Option::is_none")]
    pub enrolment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub expires_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ceremony: Option<sts_model_management_components_3::WithChallengeRpIdUser>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors53EnrolledBy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors53 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane: Option<String>,
    #[serde(rename = "credentialId", default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held: Option<f64>,
    #[serde(rename = "enrolledBy", default, skip_serializing_if = "Option::is_none")]
    pub enrolled_by: Option<WithOkMessageErrors53EnrolledBy>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors54 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<crate::WithOkKeyScope2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors55 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<sts_model_management_components_2::WithIdRealmClientId>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors56Existing {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors56 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dangling: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<crate::WithDnOriginCreatedAt2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing: Option<WithOkMessageErrors56Existing>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors57 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub present: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute: Option<String>,
    #[serde(rename = "memberCount", default, skip_serializing_if = "Option::is_none")]
    pub member_count: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<crate::WithDnOriginCreatedAt2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors58 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<crate::WithDnOriginCreatedAt2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors59 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors6 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub realm: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors60OwnersItem {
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
pub struct WithOkMessageErrors60 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owners: Option<Vec<WithOkMessageErrors60OwnersItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors61 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolves: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<crate::WithDnOriginCreatedAt2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors62 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<sts_model_base::unions::StringOrObject>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<f64>,
}

pub type WithOkMessageErrors63 = Vec<crate::WithKindCountIdentifiers>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors64 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(rename = "revocationReach", default, skip_serializing_if = "Option::is_none")]
    pub revocation_reach: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors65 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(rename = "setKey", default, skip_serializing_if = "Option::is_none")]
    pub set_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocable: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored: Option<i64>,
    #[serde(rename = "reachedProtocol", default, skip_serializing_if = "Option::is_none")]
    pub reached_protocol: Option<i64>,
    #[serde(rename = "recordOnly", default, skip_serializing_if = "Option::is_none")]
    pub record_only: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kinds: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors66Bootstrap {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<bool>,
    #[serde(rename = "passwordResetRequired", default, skip_serializing_if = "Option::is_none")]
    pub password_reset_required: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors66 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<WithOkMessageErrors66Bootstrap>,
    /// The bootstrap administrator's generated password, in product mode, once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retiring: Option<crate::WithSinceSinceIsoInProgress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retirement: Option<crate::WithLateFailedUndelivered>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors67 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setting: Option<sts_model_management_components_2::SettingSetWhereCame>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub realm: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors68 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<sts_model_management_components_2::WithDescriptionGroupSettings>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors69 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub realm: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors7 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors70 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<sts_model_management_components_3::WithGroupSettingsDescription>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors71 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<sts_model_management_components_3::WithGroupSettingsDescription>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors72 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<sts_model_management_components_3::WithGroupSettingsConfigFile3>,
}

pub type WithOkMessageErrors73 = Vec<crate::WithNameValueAttribute>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors74 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<crate::WithOkMessageErrors73>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors75 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sweep: Option<crate::WithOkLoadedExamined>,
}

pub type WithOkMessageErrors76 = Vec<crate::WithStateFormatResponseType>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors77 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors78 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(rename = "responseType", default, skip_serializing_if = "Option::is_none")]
    pub response_type: Option<String>,
    #[serde(rename = "responseMode", default, skip_serializing_if = "Option::is_none")]
    pub response_mode: Option<String>,
    #[serde(rename = "byReference", default, skip_serializing_if = "Option::is_none")]
    pub by_reference: Option<bool>,
    #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dcql_query: Option<sts_model_management_components_3::WithCredentialsCredentialsetsState2>,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet: Option<String>,
    #[serde(rename = "walletUrl", default, skip_serializing_if = "Option::is_none")]
    pub wallet_url: Option<String>,
    #[serde(rename = "requestUri", default, skip_serializing_if = "Option::is_none")]
    pub request_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(rename = "redirectUri", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub redirect_uri: Option<Option<String>>,
    #[serde(rename = "request_uri", default, skip_serializing_if = "Option::is_none")]
    pub request_uri_2: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors79Readiness {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors79 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship: Option<sts_model_management_components_3::RelationshipValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readiness: Option<WithOkMessageErrors79Readiness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors8 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub dataset: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub version: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub realm: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duplicate: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overridden: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unloaded: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acceptance: Option<crate::WithIdProviderTermsDigest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors80Endpoints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors80 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoints: Option<WithOkMessageErrors80Endpoints>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovered: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readable: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors81Polled {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acted: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rounds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors81 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signals: Option<crate::WithRelationshipNameKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<sts_model_management_components_2::PartnerSOwnAnswerSsf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub polled: Option<WithOkMessageErrors81Polled>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors82 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors83 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub how: Option<String>,
    #[serde(rename = "entityId", default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(rename = "certificateUse", default, skip_serializing_if = "Option::is_none")]
    pub certificate_use: Option<String>,
    #[serde(rename = "signingCertificates", default, skip_serializing_if = "Option::is_none")]
    pub signing_certificates: Option<f64>,
    #[serde(rename = "assertionConsumerServices", default, skip_serializing_if = "Option::is_none")]
    pub assertion_consumer_services: Option<Vec<String>>,
    #[serde(rename = "singleLogoutServices", default, skip_serializing_if = "Option::is_none")]
    pub single_logout_services: Option<Vec<String>>,
    #[serde(rename = "nameIdFormats", default, skip_serializing_if = "Option::is_none")]
    pub name_id_formats: Option<Vec<String>>,
    #[serde(rename = "authnRequestsSigned", default, skip_serializing_if = "Option::is_none")]
    pub authn_requests_signed: Option<bool>,
    #[serde(rename = "wantAssertionsSigned", default, skip_serializing_if = "Option::is_none")]
    pub want_assertions_signed: Option<bool>,
    #[serde(rename = "validUntil", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub valid_until: Option<Option<String>>,
    #[serde(rename = "cacheDuration", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub cache_duration: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warnings: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors84 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<sts_model_management_components_3::ProfileValue>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors85Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors85 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors85Changed>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors86Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors86WarningsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors86 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors86Changed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warnings: Option<Vec<WithOkMessageErrors86WarningsItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors87Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors87OwnersItem {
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
pub struct WithOkMessageErrors87 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors87Changed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owners: Option<Vec<WithOkMessageErrors87OwnersItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors88Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors88 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors88Changed>,
    #[serde(rename = "clientSecret", default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(rename = "secretId", default, skip_serializing_if = "Option::is_none")]
    pub secret_id: Option<String>,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced: Option<bool>,
    #[serde(rename = "overlapUntil", default, skip_serializing_if = "Option::is_none")]
    pub overlap_until: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors89Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors89 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors89Changed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors9 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row: Option<crate::WithIdRealmUsername>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors90Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors90 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors90Changed>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub did: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    #[serde(rename = "verificationMethod", default, skip_serializing_if = "Option::is_none")]
    pub verification_method: Option<String>,
    #[serde(rename = "documentUrl", default, skip_serializing_if = "Option::is_none")]
    pub document_url: Option<String>,
    /// A JWK's members, which its algorithm decides.
    #[serde(rename = "publicJwk", default, skip_serializing_if = "Option::is_none")]
    pub public_jwk: Option<serde_json::Map<String, serde_json::Value>>,
    /// A JWK's members, which its algorithm decides.
    #[serde(rename = "privateJwk", default, skip_serializing_if = "Option::is_none")]
    pub private_jwk: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(rename = "privateKeyPem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub private_key_pem: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors91Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors91 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors91Changed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub did: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(rename = "didConfiguration", default, skip_serializing_if = "Option::is_none")]
    pub did_configuration: Option<crate::WithLinkeddidsOkMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(rename = "hostAt", default, skip_serializing_if = "Option::is_none")]
    pub host_at: Option<String>,
}

pub type WithOkMessageErrors92 = Vec<crate::WithNameValueNameFormat>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors93Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors93 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors93Changed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<crate::WithOkMessageErrors92>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors94Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors94 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors94Changed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherited: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub attributes: Option<Option<Vec<serde_json::Value>>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors95Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors95SetsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherited: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors95 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors95Changed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sets: Option<Vec<WithOkMessageErrors95SetsItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors96Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors96 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors96Changed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub attributes: Option<Option<Vec<serde_json::Value>>>,
    /// Each permission's claims.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mappings: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors97Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors97 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors97Changed>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<sts_model_management_components_2::JsonOperatorWroteIntoAccess>,
    /// On a refusal of an access type's XACML mapping (`STS-FGA-0023`,
    /// `STS-FGA-0019`): the member of the request that was wrong — `path`,
    /// `attributeId`, `category`, `dataType`, `multiplicity` or `notForPolicy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors98Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors98 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors98Changed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peps: Option<crate::WithGroupAuthzenGroupTotal2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithOkMessageErrors99Changed {
    V1(Vec<String>),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkMessageErrors99 {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<sts_model_management_components_1::ApplicationValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<WithOkMessageErrors99Changed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<crate::WithSerialHexSubjectKeyAlg2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files: Option<crate::WithPkcs12KeyChain>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithOkPatchFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<bool>,
    /// The path of each resource type, by its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoints: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithPageGroupsSettingCount {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<crate::WithDescriptionPathLabel>,
    #[serde(rename = "settingCount", default, skip_serializing_if = "Option::is_none")]
    pub setting_count: Option<i64>,
    #[serde(rename = "editableCount", default, skip_serializing_if = "Option::is_none")]
    pub editable_count: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overridden: Option<Vec<String>>,
    #[serde(rename = "setWith", default, skip_serializing_if = "Option::is_none")]
    pub set_with: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<sts_model_management_components_3::WithConfigFileDefaultsFilePersistsAppconfig3>,
    #[serde(rename = "sharedWith", default, skip_serializing_if = "Option::is_none")]
    pub shared_with: Option<sts_model_management_components_2::OtherPagesSettingsGroupDrawn>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithPageGroupsSettingCount2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<sts_model_management_components_3::WithConfigFileDefaultsFilePersistsAppconfig4>,
    #[serde(rename = "settingCount", default, skip_serializing_if = "Option::is_none")]
    pub setting_count: Option<i64>,
    #[serde(rename = "editableCount", default, skip_serializing_if = "Option::is_none")]
    pub editable_count: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overridden: Option<Vec<String>>,
    #[serde(rename = "setWith", default, skip_serializing_if = "Option::is_none")]
    pub set_with: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<sts_model_management_components_3::WithConfigFileDefaultsFilePersistsAppconfig5>,
    /// The other pages, by settings group.
    #[serde(rename = "sharedWith", default, skip_serializing_if = "Option::is_none")]
    pub shared_with: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithPagePagesPerPage {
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
pub struct WithPagePagesPerPage2 {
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
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub param: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub noun: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithPagePagesPerPage3 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pages: Option<i64>,
    #[serde(rename = "perPage", default, skip_serializing_if = "Option::is_none")]
    pub per_page: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<i64>,
    #[serde(rename = "firstRow", default, skip_serializing_if = "Option::is_none")]
    pub first_row: Option<i64>,
    #[serde(rename = "lastRow", default, skip_serializing_if = "Option::is_none")]
    pub last_row: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub param: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub noun: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithPageTitleWhatLinksItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithPageTitleWhat {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Vec<WithPageTitleWhatLinksItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<crate::WithPageGroupsSettingCount>,
    #[serde(rename = "leadHtml", default, skip_serializing_if = "Option::is_none")]
    pub lead_html: Option<String>,
    #[serde(rename = "alsoHtml", default, skip_serializing_if = "Option::is_none")]
    pub also_html: Option<Vec<String>>,
    #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
    pub protocol_endpoints: Option<crate::WithParamsDescriptionParams>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithPageTitleWhat2LinksItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithPageTitleWhat2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Vec<WithPageTitleWhat2LinksItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<crate::WithPageGroupsSettingCount2>,
    #[serde(rename = "leadHtml", default, skip_serializing_if = "Option::is_none")]
    pub lead_html: Option<String>,
    #[serde(rename = "alsoHtml", default, skip_serializing_if = "Option::is_none")]
    pub also_html: Option<Vec<String>>,
    #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
    pub protocol_endpoints: Option<crate::WithParamsDescriptionParams>,
}

pub type WithPagingRowsEntry = Vec<crate::WithSerialHexEntryEntryUri>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithPagingRowsEntry2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paging: Option<crate::WithPagePagesPerPage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<crate::WithPagingRowsEntry>,
}

pub type WithParamsDescriptionParams = Vec<crate::WithNameMethodsUrl>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithPidThreadIdKind {
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub pid: Option<Option<sts_model_base::unions::IntegerOrString>>,
    #[serde(rename = "threadId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub thread_id: Option<Option<sts_model_base::unions::IntegerOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(rename = "rssBytes", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub rss_bytes: Option<Option<f64>>,
    /// On the Rust runtime: resident memory that is no file's, which the
    /// allocator and the thread stacks hold.
    #[serde(rename = "allocatedBytes", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub allocated_bytes: Option<Option<f64>>,
    #[serde(rename = "heapUsedBytes", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub heap_used_bytes: Option<Option<f64>>,
    #[serde(rename = "heapTotalBytes", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub heap_total_bytes: Option<Option<f64>>,
    #[serde(rename = "externalBytes", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub external_bytes: Option<Option<f64>>,
    #[serde(rename = "arrayBuffersBytes", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub array_buffers_bytes: Option<Option<f64>>,
    #[serde(rename = "peakRssBytes", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub peak_rss_bytes: Option<Option<f64>>,
    #[serde(rename = "cpuUserSeconds", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub cpu_user_seconds: Option<Option<f64>>,
    #[serde(rename = "cpuSystemSeconds", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub cpu_system_seconds: Option<Option<f64>>,
    #[serde(rename = "uptimeSeconds", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub uptime_seconds: Option<Option<f64>>,
    #[serde(rename = "processWide", default, skip_serializing_if = "Option::is_none")]
    pub process_wide: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub unreadable: Option<Option<String>>,
    #[serde(rename = "notReported", default, skip_serializing_if = "Option::is_none")]
    pub not_reported: Option<String>,
}

pub type WithPidThreadIdRole = Vec<crate::WithPidThreadIdKind>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithPidThreadIdRole2 {
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub pid: Option<Option<sts_model_base::unions::IntegerOrString>>,
    #[serde(rename = "threadId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub thread_id: Option<Option<sts_model_base::unions::IntegerOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithPkcs12KeyChainPkcs12 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithPkcs12KeyChainKey {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithPkcs12KeyChainChain {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithPkcs12KeyChain {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pkcs12: Option<WithPkcs12KeyChainPkcs12>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<WithPkcs12KeyChainKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<WithPkcs12KeyChainChain>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithPresentStatusSubject {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub present: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(rename = "keyAlgorithm", default, skip_serializing_if = "Option::is_none")]
    pub key_algorithm: Option<String>,
    #[serde(rename = "wantedKeyAlgorithm", default, skip_serializing_if = "Option::is_none")]
    pub wanted_key_algorithm: Option<String>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
    #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
}

pub type WithRealmIssuerNodes = Vec<crate::WithSeqAtKind2>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithRealmIssuerNodes2Realm {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub name: Option<Option<String>>,
    #[serde(rename = "isDefault", default, skip_serializing_if = "Option::is_none")]
    pub is_default: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithRealmIssuerNodes2Counts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nodes: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edges: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithRealmIssuerNodes2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<WithRealmIssuerNodes2Realm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nodes: Option<crate::WithIdFromTo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edges: Option<crate::WithSeqAtKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<crate::WithRealmIssuerNodes>,
    #[serde(rename = "tokensLeftOff", default, skip_serializing_if = "Option::is_none")]
    pub tokens_left_off: Option<i64>,
    #[serde(rename = "maxTokenRows", default, skip_serializing_if = "Option::is_none")]
    pub max_token_rows: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chains: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<crate::WithSeqOriginAt2>,
    #[serde(rename = "credentialsOnDelegationLines", default, skip_serializing_if = "Option::is_none")]
    pub credentials_on_delegation_lines: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counts: Option<WithRealmIssuerNodes2Counts>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithRelationshipLabelProtocol {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithRelationshipNameKindCredential {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(rename = "tokenEndpoint", default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(rename = "secretHeld", default, skip_serializing_if = "Option::is_none")]
    pub secret_held: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithRelationshipNameKindCounts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acted: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithRelationshipNameKind {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(rename = "signalsEnabled", default, skip_serializing_if = "Option::is_none")]
    pub signals_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receiving: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<String>,
    #[serde(rename = "eventsRequested", default, skip_serializing_if = "Option::is_none")]
    pub events_requested: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<WithRelationshipNameKindCredential>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<sts_model_management_components_1::ConfigValue>,
    #[serde(rename = "discoveryUrl", default, skip_serializing_if = "Option::is_none")]
    pub discovery_url: Option<String>,
    #[serde(rename = "discoveredAt", default, skip_serializing_if = "Option::is_none")]
    pub discovered_at: Option<String>,
    #[serde(rename = "streamId", default, skip_serializing_if = "Option::is_none")]
    pub stream_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<sts_model_management_components_3::StreamValue>,
    #[serde(rename = "streamDelivery", default, skip_serializing_if = "Option::is_none")]
    pub stream_delivery: Option<String>,
    #[serde(rename = "streamAud", default, skip_serializing_if = "Option::is_none")]
    pub stream_aud: Option<Vec<String>>,
    #[serde(rename = "pollEndpoint", default, skip_serializing_if = "Option::is_none")]
    pub poll_endpoint: Option<String>,
    #[serde(rename = "pushEndpoint", default, skip_serializing_if = "Option::is_none")]
    pub push_endpoint: Option<String>,
    #[serde(rename = "pushEndpointSet", default, skip_serializing_if = "Option::is_none")]
    pub push_endpoint_set: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(rename = "streamStatus", default, skip_serializing_if = "Option::is_none")]
    pub stream_status: Option<String>,
    #[serde(rename = "verifiedAt", default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
    #[serde(rename = "lastPollAt", default, skip_serializing_if = "Option::is_none")]
    pub last_poll_at: Option<String>,
    #[serde(rename = "lastPollResult", default, skip_serializing_if = "Option::is_none")]
    pub last_poll_result: Option<String>,
    #[serde(rename = "lastError", default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counts: Option<WithRelationshipNameKindCounts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocks: Option<crate::WithRelationshipUsernameAt>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithRelationshipUsernameAtItemItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

pub type WithRelationshipUsernameAt = Vec<WithRelationshipUsernameAtItemItem>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithRequiredByUserByRealm {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    #[serde(rename = "byUser", default, skip_serializing_if = "Option::is_none")]
    pub by_user: Option<bool>,
    #[serde(rename = "byRealm", default, skip_serializing_if = "Option::is_none")]
    pub by_realm: Option<bool>,
    #[serde(rename = "byAdministrator", default, skip_serializing_if = "Option::is_none")]
    pub by_administrator: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offered: Option<bool>,
    #[serde(rename = "exemptServiceAccount", default, skip_serializing_if = "Option::is_none")]
    pub exempt_service_account: Option<bool>,
}

pub type WithRowsProcessesWorkerThreads = Vec<crate::WithPidThreadIdRole2>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithRowsProcessesWorkerThreads2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processes: Option<i64>,
    #[serde(rename = "workerThreads", default, skip_serializing_if = "Option::is_none")]
    pub worker_threads: Option<i64>,
    #[serde(rename = "rssBytes", default, skip_serializing_if = "Option::is_none")]
    pub rss_bytes: Option<f64>,
    #[serde(rename = "processesWithRss", default, skip_serializing_if = "Option::is_none")]
    pub processes_with_rss: Option<i64>,
    #[serde(rename = "heapUsedBytes", default, skip_serializing_if = "Option::is_none")]
    pub heap_used_bytes: Option<f64>,
    #[serde(rename = "heapTotalBytes", default, skip_serializing_if = "Option::is_none")]
    pub heap_total_bytes: Option<f64>,
    #[serde(rename = "externalBytes", default, skip_serializing_if = "Option::is_none")]
    pub external_bytes: Option<f64>,
    #[serde(rename = "isolatesWithHeap", default, skip_serializing_if = "Option::is_none")]
    pub isolates_with_heap: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithRowsUnansweredDebuggerNote {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<crate::WithPidThreadIdRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unanswered: Option<crate::WithRowsProcessesWorkerThreads>,
    #[serde(rename = "debuggerNote", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub debugger_note: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totals: Option<crate::WithRowsProcessesWorkerThreads2>,
    #[serde(rename = "totalsText", default, skip_serializing_if = "Option::is_none")]
    pub totals_text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithRunIdJobIdRealm2 {
    #[serde(rename = "runId", default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(rename = "jobId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub job_id: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub realm: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<i64>,
    #[serde(rename = "fenceAt", default, skip_serializing_if = "Option::is_none")]
    pub fence_at: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(rename = "nodeName", default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub pid: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<bool>,
    #[serde(rename = "dueAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub due_at: Option<Option<String>>,
    #[serde(rename = "queuedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub queued_at: Option<Option<String>>,
    #[serde(rename = "queuedAtMs", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub queued_at_ms: Option<Option<f64>>,
    #[serde(rename = "startedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub started_at: Option<Option<String>>,
    #[serde(rename = "endedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub ended_at: Option<Option<String>>,
    #[serde(rename = "durationMs", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub duration_ms: Option<Option<f64>>,
    #[serde(rename = "requestedBy", default, skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<String>,
    #[serde(rename = "requestedVia", default, skip_serializing_if = "Option::is_none")]
    pub requested_via: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<sts_model_management_components_2::ManualRunSParamsJson>,
    #[serde(rename = "takenOver", default, skip_serializing_if = "Option::is_none")]
    pub taken_over: Option<bool>,
    #[serde(rename = "abandonedOf", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub abandoned_of: Option<Option<String>>,
    #[serde(rename = "ranIn", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub ran_in: Option<Option<String>>,
    #[serde(rename = "deferredMs", default, skip_serializing_if = "Option::is_none")]
    pub deferred_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// `summaryOf()`: the job's answer as text, 500 characters at most.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub result: Option<Option<String>>,
    #[serde(rename = "nextRunAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub next_run_at: Option<Option<String>>,
    #[serde(rename = "nextRunInMs", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub next_run_in_ms: Option<Option<f64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale: Option<bool>,
}

pub type WithSeqAtKind = Vec<crate::WithIdFromTo3>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSeqAtKind2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub at: Option<Option<f64>>,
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
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub subject: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub actor: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub target: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSeqOriginAtInitial {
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
pub struct WithSeqOriginAtIntermediary {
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
pub struct WithSeqOriginAtTarget {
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
pub struct WithSeqOriginAtConsumedItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSeqOriginAtProducedItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSeqOriginAt {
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
    pub initial: Option<WithSeqOriginAtInitial>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intermediary: Option<WithSeqOriginAtIntermediary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<WithSeqOriginAtTarget>,
    #[serde(rename = "authorizedBy", default, skip_serializing_if = "Option::is_none")]
    pub authorized_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed: Option<Vec<WithSeqOriginAtConsumedItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub produced: Option<Vec<WithSeqOriginAtProducedItem>>,
    #[serde(rename = "sessionId", default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(rename = "chainKey", default, skip_serializing_if = "Option::is_none")]
    pub chain_key: Option<String>,
}

pub type WithSeqOriginAt2 = Vec<sts_model_management_components_3::WithAtFamilyKind>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSeqOriginAt3Initial {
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
pub struct WithSeqOriginAt3Intermediary {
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
pub struct WithSeqOriginAt3Target {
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
pub struct WithSeqOriginAt3ConsumedItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSeqOriginAt3ProducedItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSeqOriginAt3 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub at: Option<Option<f64>>,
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
    pub initial: Option<WithSeqOriginAt3Initial>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intermediary: Option<WithSeqOriginAt3Intermediary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<WithSeqOriginAt3Target>,
    #[serde(rename = "authorizedBy", default, skip_serializing_if = "Option::is_none")]
    pub authorized_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed: Option<Vec<WithSeqOriginAt3ConsumedItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub produced: Option<Vec<WithSeqOriginAt3ProducedItem>>,
    #[serde(rename = "sessionId", default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(rename = "chainKey", default, skip_serializing_if = "Option::is_none")]
    pub chain_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSerialHexEntryEntryUriEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSerialHexEntryEntryUriRequestedBy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSerialHexEntryEntryUriRevoked {
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSerialHexEntryEntryUri {
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<WithSerialHexEntryEntryUriEntry>,
    #[serde(rename = "entryUri", default, skip_serializing_if = "Option::is_none")]
    pub entry_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub profile: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub subject: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names: Option<Vec<String>>,
    #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
    pub key_alg: Option<String>,
    #[serde(rename = "keySource", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub key_source: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub via: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(rename = "issuedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub issued_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "requestedBy", default, skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<WithSerialHexEntryEntryUriRequestedBy>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub replaces: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked: Option<WithSerialHexEntryEntryUriRevoked>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub thumbprint: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub account: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSerialHexLabelSubject {
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
    pub key_alg: Option<String>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_before: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_after: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub reason: Option<Option<String>>,
    #[serde(rename = "revokedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub revoked_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSerialHexLabelSubject2 {
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub label: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub subject: Option<Option<String>>,
    #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub key_alg: Option<Option<String>>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_before: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_after: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub thumbprint: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub reason: Option<Option<String>>,
    #[serde(rename = "revokedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub revoked_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub certificate_pem: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub slot: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub created_at: Option<Option<sts_model_base::unions::NumberOrString>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSerialHexRevokedAtReason {
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(rename = "revokedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub revoked_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(rename = "reasonCode", default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<f64>,
    #[serde(rename = "reasonWhat", default, skip_serializing_if = "Option::is_none")]
    pub reason_what: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSerialHexRevokedAtReason2 {
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(rename = "revokedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub revoked_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(rename = "reasonCode", default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<i64>,
    #[serde(rename = "reasonWhat", default, skip_serializing_if = "Option::is_none")]
    pub reason_what: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSerialHexSubjectKeyAlg {
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
    pub key_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_before: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_after: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
    #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
    #[serde(rename = "chainPem", default, skip_serializing_if = "Option::is_none")]
    pub chain_pem: Option<Vec<String>>,
    #[serde(rename = "implicitName", default, skip_serializing_if = "Option::is_none")]
    pub implicit_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum WithSerialHexSubjectKeyAlg2ChainPem {
    V1(Vec<String>),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSerialHexSubjectKeyAlg2 {
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
    pub key_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub label: Option<Option<String>>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
    #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
    #[serde(rename = "chainPem", default, skip_serializing_if = "Option::is_none")]
    pub chain_pem: Option<WithSerialHexSubjectKeyAlg2ChainPem>,
    #[serde(rename = "implicitName", default, skip_serializing_if = "Option::is_none")]
    pub implicit_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSha256SubjectIssuer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(rename = "serialNumber", default, skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readable: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithShapeLabelSublabel {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shape: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sublabel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub identifier: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub href: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dashed: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSinceSinceIsoInProgress {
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
pub struct WithSlotLabelSerialHex {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
    pub key_alg: Option<String>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_before: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_after: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub created_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(rename = "revokedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub revoked_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub reason: Option<Option<String>>,
    #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithStateFormatResponseType {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(rename = "responseType", default, skip_serializing_if = "Option::is_none")]
    pub response_type: Option<String>,
    #[serde(rename = "responseMode", default, skip_serializing_if = "Option::is_none")]
    pub response_mode: Option<String>,
    #[serde(rename = "byReference", default, skip_serializing_if = "Option::is_none")]
    pub by_reference: Option<bool>,
    #[serde(rename = "clientId", default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested: Option<Vec<String>>,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub ok: Option<Option<bool>>,
    #[serde(rename = "decidedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub decided_at: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<Vec<String>>,
    #[serde(rename = "failedChecks", default, skip_serializing_if = "Option::is_none")]
    pub failed_checks: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSubJwksType {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<sts_model_management_components_2::JwkSetMetadataDocumentMetadata>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSubjectAnchorExpiresAtChainItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSubjectAnchorExpiresAt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
    #[serde(rename = "expiresAt", default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<Vec<WithSubjectAnchorExpiresAtChainItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<sts_model_management_components_2::JwkSetMetadataDocumentMetadata>,
    #[serde(rename = "trustMarks", default, skip_serializing_if = "Option::is_none")]
    pub trust_marks: Option<Vec<Option<String>>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSubjectIssuerSerial {
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub subject: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub issuer: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub serial: Option<Option<String>>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_before: Option<Option<String>>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_after: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persisted: Option<bool>,
    #[serde(rename = "addedAt", default, skip_serializing_if = "Option::is_none")]
    pub added_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unadmittable: Option<String>,
    #[serde(rename = "shadowedBy", default, skip_serializing_if = "Option::is_none")]
    pub shadowed_by: Option<String>,
    /// The SHA-256 of the anchor's SubjectPublicKeyInfo, lower-case hex: what a
    /// certificate sign-in profile's `issuers` names a CA by
    /// (`certSignIn.profiles`). Empty where its key could not be read.
    #[serde(rename = "spkiSha256", default, skip_serializing_if = "Option::is_none")]
    pub spki_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSubjectIssuerSerialHex {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired: Option<bool>,
    #[serde(rename = "notYetValid", default, skip_serializing_if = "Option::is_none")]
    pub not_yet_valid: Option<bool>,
    #[serde(rename = "daysRemaining", default, skip_serializing_if = "Option::is_none")]
    pub days_remaining: Option<i64>,
    #[serde(rename = "publicKey", default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(rename = "signatureAlgorithm", default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<String>,
    #[serde(rename = "selfIssued", default, skip_serializing_if = "Option::is_none")]
    pub self_issued: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<bool>,
    #[serde(rename = "extensionCount", default, skip_serializing_if = "Option::is_none")]
    pub extension_count: Option<i64>,
}

pub type WithSubjectLabelEnrolledAt = Vec<crate::WithSha256SubjectIssuer>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSubjectLabelEnrolledAt2Location {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSubjectLabelEnrolledAt2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(rename = "enrolledAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub enrolled_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
    #[serde(rename = "provedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub proved_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
    pub key_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<WithSubjectLabelEnrolledAt2Location>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred: Option<bool>,
    #[serde(rename = "pinnedKeys", default, skip_serializing_if = "Option::is_none")]
    pub pinned_keys: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithTbsCertificateSignatureAlgorithmSignatureAlgorithmsAgreeSignatureAlgorithm {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub name: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub parameters: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithTbsCertificateSignatureAlgorithmSignatureAlgorithmsAgreeSignatureValue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub octets: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithTbsCertificateSignatureAlgorithmSignatureAlgorithmsAgree {
    #[serde(rename = "tbsCertificate", default, skip_serializing_if = "Option::is_none")]
    pub tbs_certificate: Option<crate::WithVersionValueEncoded2>,
    #[serde(rename = "signatureAlgorithm", default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<WithTbsCertificateSignatureAlgorithmSignatureAlgorithmsAgreeSignatureAlgorithm>,
    #[serde(rename = "signatureAlgorithmsAgree", default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithms_agree: Option<bool>,
    #[serde(rename = "signatureValue", default, skip_serializing_if = "Option::is_none")]
    pub signature_value: Option<WithTbsCertificateSignatureAlgorithmSignatureAlgorithmsAgreeSignatureValue>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithTextAttributesOidAttributesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithTextAttributesOid {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Vec<WithTextAttributesOidAttributesItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithThreadCounts {
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub total: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crypto: Option<i64>,
    #[serde(rename = "blockingLimit", default, skip_serializing_if = "Option::is_none")]
    pub blocking_limit: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithThreadPool {
    /// request, crypto, blocking or database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setting: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threads: Option<i64>,
    #[serde(rename = "inFlight", default, skip_serializing_if = "Option::is_none")]
    pub in_flight: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub busy: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting: Option<i64>,
    #[serde(rename = "queueLimit", default, skip_serializing_if = "Option::is_none")]
    pub queue_limit: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancelled: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<i64>,
    #[serde(rename = "waitedMs", default, skip_serializing_if = "Option::is_none")]
    pub waited_ms: Option<f64>,
    #[serde(rename = "longestWaitMs", default, skip_serializing_if = "Option::is_none")]
    pub longest_wait_ms: Option<f64>,
    #[serde(rename = "oldestWaitingMs", default, skip_serializing_if = "Option::is_none")]
    pub oldest_waiting_ms: Option<f64>,
    #[serde(rename = "ranMs", default, skip_serializing_if = "Option::is_none")]
    pub ran_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub lateness: Option<Option<crate::WithThreadPoolLateness>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch: Option<crate::WithThreadPoolBatch>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithThreadPoolBatch {
    #[serde(rename = "inFlight", default, skip_serializing_if = "Option::is_none")]
    pub in_flight: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub limit: Option<Option<i64>>,
    #[serde(rename = "queueLimit", default, skip_serializing_if = "Option::is_none")]
    pub queue_limit: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queued: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<i64>,
    #[serde(rename = "timedOut", default, skip_serializing_if = "Option::is_none")]
    pub timed_out: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithThreadPoolLateness {
    #[serde(rename = "windowSeconds", default, skip_serializing_if = "Option::is_none")]
    pub window_seconds: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub samples: Option<i64>,
    #[serde(rename = "averageMs", default, skip_serializing_if = "Option::is_none")]
    pub average_ms: Option<f64>,
    #[serde(rename = "p99Ms", default, skip_serializing_if = "Option::is_none")]
    pub p99_ms: Option<f64>,
    #[serde(rename = "maxMs", default, skip_serializing_if = "Option::is_none")]
    pub max_ms: Option<f64>,
    /// The latest a thread has been since the process started.
    #[serde(rename = "worstMs", default, skip_serializing_if = "Option::is_none")]
    pub worst_ms: Option<f64>,
}

pub type WithThreadPools = Vec<crate::WithThreadPool>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithTotalEntriesSliceSlice {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithTotalEntriesSlice {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entries: Option<crate::WithKeyNamesLabel2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice: Option<WithTotalEntriesSliceSlice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complete: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithTotpKeysBackupCodesKeysItem {
    #[serde(rename = "credentialId", default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(rename = "enrolledAt", default, skip_serializing_if = "Option::is_none")]
    pub enrolled_at: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithTotpKeysBackupCodes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<Vec<WithTotpKeysBackupCodesKeysItem>>,
    #[serde(rename = "backupCodes", default, skip_serializing_if = "Option::is_none")]
    pub backup_codes: Option<bool>,
}

pub type WithTrustDomainTrustDomainIdX509Keys = Vec<sts_model_management_components_3::WithAddressListeningError>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithTrustDomainTrustDomainIdX509Keys2 {
    #[serde(rename = "trustDomain", default, skip_serializing_if = "Option::is_none")]
    pub trust_domain: Option<String>,
    #[serde(rename = "trustDomainId", default, skip_serializing_if = "Option::is_none")]
    pub trust_domain_id: Option<String>,
    #[serde(rename = "x509Keys", default, skip_serializing_if = "Option::is_none")]
    pub x509_keys: Option<i64>,
    #[serde(rename = "jwtKeys", default, skip_serializing_if = "Option::is_none")]
    pub jwt_keys: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<f64>,
    #[serde(rename = "refreshHint", default, skip_serializing_if = "Option::is_none")]
    pub refresh_hint: Option<f64>,
    #[serde(rename = "bundleEndpointUrl", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub bundle_endpoint_url: Option<Option<String>>,
    #[serde(rename = "bundleEndpointProfile", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub bundle_endpoint_profile: Option<Option<String>>,
    #[serde(rename = "endpointSpiffeId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub endpoint_spiffe_id: Option<Option<String>>,
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub created_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "updatedAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub updated_at: Option<Option<sts_model_base::unions::NumberOrString>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithTrustRealmKerberosRealmEnabled {
    #[serde(rename = "trustRealm", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub trust_realm: Option<Option<String>>,
    #[serde(rename = "kerberosRealm", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub kerberos_realm: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub reason: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub served: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithTypeIssuersOwner {
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuers: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<crate::WithSubJwksType>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithTypeWidthHeight {
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(rename = "updatedAt", default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(rename = "updatedBy", default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src: Option<String>,
}

pub type WithUrlRowsSerial = Vec<crate::WithNameCoseAlgOffered>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithUrlRowsSerial2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
    #[serde(rename = "loadedAt", default, skip_serializing_if = "Option::is_none")]
    pub loaded_at: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known: Option<bool>,
    #[serde(rename = "nextUpdateAt", default, skip_serializing_if = "Option::is_none")]
    pub next_update_at: Option<f64>,
}

pub type WithUsernameDnKind = Vec<sts_model_management_components_3::WithAlgorithmCoseAlgPostQuantum>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithUsernameDnKind2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkeys: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<crate::WithUsernameDnKind>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithUsersAppsName {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apps: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithValueAttributeHolds {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holds: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub present: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(rename = "userKey", default, skip_serializing_if = "Option::is_none")]
    pub user_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail: Option<String>,
    #[serde(rename = "displayName", default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

pub type WithVersionValueEncoded = Vec<crate::WithOidNameLabel>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithVersionValueEncoded2Version {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoded: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithVersionValueEncoded2SerialNumber {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decimal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub octets: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithVersionValueEncoded2Signature {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub name: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub parameters: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithVersionValueEncoded2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<WithVersionValueEncoded2Version>,
    #[serde(rename = "serialNumber", default, skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<WithVersionValueEncoded2SerialNumber>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<WithVersionValueEncoded2Signature>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<crate::WithTextAttributesOid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validity: Option<crate::WithNotBeforeNotAfterAdditionalProperties>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<crate::WithTextAttributesOid>,
    #[serde(rename = "subjectPublicKeyInfo", default, skip_serializing_if = "Option::is_none")]
    pub subject_public_key_info: Option<sts_model_management_components_3::WithAlgorithmDescriptionKey>,
    #[serde(rename = "issuerUniqueID", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub issuer_unique_id: Option<Option<String>>,
    #[serde(rename = "subjectUniqueID", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub subject_unique_id: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<crate::WithVersionValueEncoded>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum WsFedMetadataConsumedSignature {
    #[serde(rename = "verified")]
    Verified,
    #[serde(rename = "signed-not-verified")]
    SignedNotVerified,
    #[serde(rename = "unsigned")]
    Unsigned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum WsFedMetadataConsumedCertificateUse {
    #[serde(rename = "")]
    Empty,
    #[serde(rename = "encryption")]
    Encryption,
    #[serde(rename = "unspecified")]
    Unspecified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum WsFedMetadataConsumedReplyUrlState {
    #[serde(rename = "added")]
    Added,
    #[serde(rename = "present")]
    Present,
    #[serde(rename = "kept")]
    Kept,
    #[serde(rename = "none")]
    None,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WsFedMetadataConsumed {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub how: Option<String>,
    #[serde(rename = "entityId", default, skip_serializing_if = "Option::is_none")]
    pub entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<WsFedMetadataConsumedSignature>,
    #[serde(rename = "certificateUse", default, skip_serializing_if = "Option::is_none")]
    pub certificate_use: Option<WsFedMetadataConsumedCertificateUse>,
    #[serde(rename = "replyUrl", default, skip_serializing_if = "Option::is_none")]
    pub reply_url: Option<String>,
    #[serde(rename = "replyUrlState", default, skip_serializing_if = "Option::is_none")]
    pub reply_url_state: Option<WsFedMetadataConsumedReplyUrlState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<Vec<String>>,
}

pub type X = serde_json::Value;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlSettingsGroupsItemSettingsItemSelectAllOnlyWhileOnItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setting: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<bool>,
    #[serde(rename = "canBeOn", default, skip_serializing_if = "Option::is_none")]
    pub can_be_on: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlSettingsGroupsItemSettingsItemSelectAllAloneWhileOnItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setting: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<bool>,
    #[serde(rename = "canBeOn", default, skip_serializing_if = "Option::is_none")]
    pub can_be_on: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlSettingsGroupsItemSettingsItemSelectAll {
    #[serde(rename = "onlyWhileOn", default, skip_serializing_if = "Option::is_none")]
    pub only_while_on: Option<Vec<XacmlSettingsGroupsItemSettingsItemSelectAllOnlyWhileOnItem>>,
    #[serde(rename = "aloneWhileOn", default, skip_serializing_if = "Option::is_none")]
    pub alone_while_on: Option<Vec<XacmlSettingsGroupsItemSettingsItemSelectAllAloneWhileOnItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum XacmlSettingsGroupsItemSettingsItemValue {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum XacmlSettingsGroupsItemSettingsItemEnv {
    V1(Vec<String>),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum XacmlSettingsGroupsItemSettingsItemLegacyEnv {
    V1(Vec<String>),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum XacmlSettingsGroupsItemSettingsItemDefault {
    V1(Vec<Option<sts_model_base::unions::BoolOrNumberOrString>>),
    Bool(bool),
    Number(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlSettingsGroupsItemSettingsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    #[serde(rename = "enumValues", default, skip_serializing_if = "Option::is_none")]
    pub enum_values: Option<Vec<String>>,
    #[serde(rename = "csvValues", default, skip_serializing_if = "Option::is_none")]
    pub csv_values: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordered: Option<bool>,
    #[serde(rename = "csvValueNotes", default, skip_serializing_if = "Option::is_none")]
    pub csv_value_notes: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(rename = "selectAll", default, skip_serializing_if = "Option::is_none")]
    pub select_all: Option<XacmlSettingsGroupsItemSettingsItemSelectAll>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub value: Option<Option<XacmlSettingsGroupsItemSettingsItemValue>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub text: Option<Option<sts_model_base::unions::BoolOrNumberOrString>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editable: Option<bool>,
    #[serde(rename = "restartReason", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub restart_reason: Option<Option<String>>,
    #[serde(rename = "editRefusal", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub edit_refusal: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub env: Option<Option<XacmlSettingsGroupsItemSettingsItemEnv>>,
    #[serde(rename = "legacyEnv", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub legacy_env: Option<Option<XacmlSettingsGroupsItemSettingsItemLegacyEnv>>,
    #[serde(rename = "appconfigPath", default, skip_serializing_if = "Option::is_none")]
    pub appconfig_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub default: Option<Option<XacmlSettingsGroupsItemSettingsItemDefault>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masked: Option<bool>,
    #[serde(rename = "realmSettable", default, skip_serializing_if = "Option::is_none")]
    pub realm_settable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overridden: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlSettingsGroupsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Vec<XacmlSettingsGroupsItemSettingsItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlSettingsContext {
    #[serde(rename = "configFile", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub config_file: Option<Option<String>>,
    #[serde(rename = "defaultsFile", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub defaults_file: Option<Option<String>>,
    #[serde(rename = "persistsAppconfig", default, skip_serializing_if = "Option::is_none")]
    pub persists_appconfig: Option<bool>,
    #[serde(rename = "persistsRealms", default, skip_serializing_if = "Option::is_none")]
    pub persists_realms: Option<bool>,
    #[serde(rename = "persistenceMode", default, skip_serializing_if = "Option::is_none")]
    pub persistence_mode: Option<String>,
    #[serde(rename = "inRealm", default, skip_serializing_if = "Option::is_none")]
    pub in_realm: Option<bool>,
    #[serde(rename = "realmId", default, skip_serializing_if = "Option::is_none")]
    pub realm_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<XacmlSettingsGroupsItem>>,
    #[serde(rename = "settingCount", default, skip_serializing_if = "Option::is_none")]
    pub setting_count: Option<i64>,
    #[serde(rename = "editableCount", default, skip_serializing_if = "Option::is_none")]
    pub editable_count: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overridden: Option<Vec<String>>,
    #[serde(rename = "setWith", default, skip_serializing_if = "Option::is_none")]
    pub set_with: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<XacmlSettingsContext>,
    #[serde(rename = "sharedWith", default, skip_serializing_if = "Option::is_none")]
    pub shared_with: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlProtocolEndpointsItem {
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
pub struct Xacml {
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
    pub settings: Option<XacmlSettings>,
    #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
    pub protocol_endpoints: Option<Vec<XacmlProtocolEndpointsItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlDecisionStatusDetail {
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
pub struct XacmlDecisionStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub message: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<XacmlDecisionStatusDetail>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlDecisionApplicablePoliciesItemV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum XacmlDecisionApplicablePoliciesItem {
    V1(XacmlDecisionApplicablePoliciesItemV1),
    String(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlDecisionEnforcement {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub why: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlDecisionEnforcementsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub why: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlDecisionProtocolEndpointsItem {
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
pub struct XacmlDecision {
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
    pub status: Option<XacmlDecisionStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obligations: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advice: Option<Vec<String>>,
    #[serde(rename = "applicablePolicies", default, skip_serializing_if = "Option::is_none")]
    pub applicable_policies: Option<Vec<XacmlDecisionApplicablePoliciesItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforcement: Option<XacmlDecisionEnforcement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforcements: Option<Vec<XacmlDecisionEnforcementsItem>>,
    #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
    pub protocol_endpoints: Option<Vec<XacmlDecisionProtocolEndpointsItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlEditorServiceOwnItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decides: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(rename = "builtIn", default, skip_serializing_if = "Option::is_none")]
    pub built_in: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setting: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub enabled: Option<Option<bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<String>,
    #[serde(rename = "readsRisk", default, skip_serializing_if = "Option::is_none")]
    pub reads_risk: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlEditorPolicy {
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
pub struct XacmlEditorTreeItemOptionsAdditionsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlEditorTreeItemOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additions: Option<Vec<XacmlEditorTreeItemOptionsAdditionsItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlEditorTreeItemEditNodeValue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lexical: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespaces: Option<serde_json::Map<String, serde_json::Value>>,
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
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub description: Option<Option<String>>,
    #[serde(rename = "variableId", default, skip_serializing_if = "Option::is_none")]
    pub variable_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlEditorTreeItemEditNodeReference {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lexical: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespaces: Option<serde_json::Map<String, serde_json::Value>>,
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
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub description: Option<Option<String>>,
    #[serde(rename = "variableId", default, skip_serializing_if = "Option::is_none")]
    pub variable_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlEditorTreeItemEditNode {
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
    pub value: Option<XacmlEditorTreeItemEditNodeValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<XacmlEditorTreeItemEditNodeReference>,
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
pub struct XacmlEditorTreeItemEditAlgorithmsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlEditorTreeItemEditScopeItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlEditorTreeItemEdit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<XacmlEditorTreeItemEditNode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithms: Option<Vec<XacmlEditorTreeItemEditAlgorithmsItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Vec<XacmlEditorTreeItemEditScopeItem>>,
    #[serde(rename = "valueShortType", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub value_short_type: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlEditorTreeItem {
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
    pub options: Option<XacmlEditorTreeItemOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit: Option<XacmlEditorTreeItemEdit>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlEditorMenusTypesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlEditorMenusCategoriesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlEditorMenusFunctionsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlEditorMenusMatchFunctionsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlEditorMenus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub types: Option<Vec<XacmlEditorMenusTypesItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub categories: Option<Vec<XacmlEditorMenusCategoriesItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub functions: Option<Vec<XacmlEditorMenusFunctionsItem>>,
    #[serde(rename = "matchFunctions", default, skip_serializing_if = "Option::is_none")]
    pub match_functions: Option<Vec<XacmlEditorMenusMatchFunctionsItem>>,
    #[serde(rename = "xpathType", default, skip_serializing_if = "Option::is_none")]
    pub xpath_type: Option<String>,
    #[serde(rename = "resourceCategory", default, skip_serializing_if = "Option::is_none")]
    pub resource_category: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlEditorProtocolEndpointsItem {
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
pub struct XacmlEditor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xacml: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policies: Option<Vec<String>>,
    #[serde(rename = "serviceOwn", default, skip_serializing_if = "Option::is_none")]
    pub service_own: Option<Vec<XacmlEditorServiceOwnItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<XacmlEditorPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub problem: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree: Option<Vec<XacmlEditorTreeItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub menus: Option<XacmlEditorMenus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problems: Option<Vec<Option<String>>>,
    #[serde(rename = "xpathVersionGaps", default, skip_serializing_if = "Option::is_none")]
    pub xpath_version_gaps: Option<Vec<Option<String>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub alfa: Option<Option<String>>,
    #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
    pub protocol_endpoints: Option<Vec<XacmlEditorProtocolEndpointsItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlMonitorPolicies {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub root: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlMonitorPeps {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedded: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlMonitorDecisionsHere {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decisions: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unenforced: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undischargeable: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlMonitorDecisionsRemote {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decisions: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unenforced: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undischargeable: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlMonitorDecisionsCombined {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decisions: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unenforced: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undischargeable: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlMonitorDecisions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub here: Option<XacmlMonitorDecisionsHere>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<XacmlMonitorDecisionsRemote>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub combined: Option<XacmlMonitorDecisionsCombined>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlMonitorRealm {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub name: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlMonitorRowsItemRemote {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticated: Option<bool>,
    #[serde(rename = "certificateSubject", default, skip_serializing_if = "Option::is_none")]
    pub certificate_subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(rename = "registeredAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub registered_at: Option<Option<String>>,
    #[serde(rename = "lastSeen", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub last_seen: Option<Option<String>>,
    #[serde(rename = "syncToken", default, skip_serializing_if = "Option::is_none")]
    pub sync_token: Option<String>,
    #[serde(rename = "policyCount", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub policy_count: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(rename = "lastNotify", default, skip_serializing_if = "Option::is_none")]
    pub last_notify: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlMonitorRowsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(rename = "where", default, skip_serializing_if = "Option::is_none")]
    pub where_: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guards: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforces: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub bias: Option<Option<String>>,
    #[serde(rename = "dischargesObligations", default, skip_serializing_if = "Option::is_none")]
    pub discharges_obligations: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decisions: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub allowed: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub refused: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub permit: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub deny: Option<Option<i64>>,
    #[serde(rename = "notApplicable", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_applicable: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub indeterminate: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub other: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undischargeable: Option<i64>,
    #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub last_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "lastDecision", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub last_decision: Option<Option<String>>,
    #[serde(rename = "lastAllowed", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub last_allowed: Option<Option<bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<XacmlMonitorRowsItemRemote>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlMonitorRemoteRowsItemRemote {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticated: Option<bool>,
    #[serde(rename = "certificateSubject", default, skip_serializing_if = "Option::is_none")]
    pub certificate_subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(rename = "registeredAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub registered_at: Option<Option<String>>,
    #[serde(rename = "lastSeen", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub last_seen: Option<Option<String>>,
    #[serde(rename = "syncToken", default, skip_serializing_if = "Option::is_none")]
    pub sync_token: Option<String>,
    #[serde(rename = "policyCount", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub policy_count: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(rename = "lastNotify", default, skip_serializing_if = "Option::is_none")]
    pub last_notify: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlMonitorRemoteRowsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(rename = "where", default, skip_serializing_if = "Option::is_none")]
    pub where_: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guards: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforces: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub bias: Option<Option<String>>,
    #[serde(rename = "dischargesObligations", default, skip_serializing_if = "Option::is_none")]
    pub discharges_obligations: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decisions: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub allowed: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub refused: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub permit: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub deny: Option<Option<i64>>,
    #[serde(rename = "notApplicable", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_applicable: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub indeterminate: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub other: Option<Option<i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undischargeable: Option<i64>,
    #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub last_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "lastDecision", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub last_decision: Option<Option<String>>,
    #[serde(rename = "lastAllowed", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub last_allowed: Option<Option<bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<XacmlMonitorRemoteRowsItemRemote>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlMonitorElsewhereItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub name: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlMonitorProtocolEndpointsItem {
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
pub struct XacmlMonitor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xacml: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policies: Option<XacmlMonitorPolicies>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peps: Option<XacmlMonitorPeps>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decisions: Option<XacmlMonitorDecisions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(rename = "remotePepsEnabled", default, skip_serializing_if = "Option::is_none")]
    pub remote_peps_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<XacmlMonitorRealm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows: Option<Vec<XacmlMonitorRowsItem>>,
    #[serde(rename = "remoteRows", default, skip_serializing_if = "Option::is_none")]
    pub remote_rows: Option<Vec<XacmlMonitorRemoteRowsItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elsewhere: Option<Vec<XacmlMonitorElsewhereItem>>,
    #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
    pub protocol_endpoints: Option<Vec<XacmlMonitorProtocolEndpointsItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepBindingAnswer {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub problems: Option<Option<Vec<serde_json::Value>>>,
    /// The PEP's entry, by username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pep: Option<String>,
    /// The application it is bound to now; empty when it is bound to none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    /// The application it was bound to before; empty when it was bound to none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepClusterAnswerDiscardedProxyRoutesItemMatch {
    #[serde(rename = "prefix")]
    Prefix,
    #[serde(rename = "exact")]
    Exact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepClusterAnswerDiscardedProxyRoutesItemAuthorizationKind {
    #[serde(rename = "policy")]
    Policy,
    #[serde(rename = "simple")]
    Simple,
    #[serde(rename = "public")]
    Public,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepClusterAnswerDiscardedProxyRoutesItemAuthorizationActionModel {
    #[serde(rename = "method")]
    Method,
    #[serde(rename = "crud")]
    Crud,
    #[serde(rename = "read-write")]
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepClusterAnswerDiscardedProxyRoutesItemAuthorization {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<XacmlPepClusterAnswerDiscardedProxyRoutesItemAuthorizationKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(rename = "actionModel", default, skip_serializing_if = "Option::is_none")]
    pub action_model: Option<XacmlPepClusterAnswerDiscardedProxyRoutesItemAuthorizationActionModel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepClusterAnswerDiscardedProxyRoutesItemIdentityMode {
    #[serde(rename = "headers")]
    Headers,
    #[serde(rename = "saml")]
    Saml,
    #[serde(rename = "jwt")]
    Jwt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepClusterAnswerDiscardedProxyRoutesItemIdentityHeadersItemClaim {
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
pub struct XacmlPepClusterAnswerDiscardedProxyRoutesItemIdentityHeadersItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<XacmlPepClusterAnswerDiscardedProxyRoutesItemIdentityHeadersItemClaim>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepClusterAnswerDiscardedProxyRoutesItemIdentity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<XacmlPepClusterAnswerDiscardedProxyRoutesItemIdentityMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<Vec<XacmlPepClusterAnswerDiscardedProxyRoutesItemIdentityHeadersItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub separator: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepClusterAnswerDiscardedProxyRoutesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(rename = "match", default, skip_serializing_if = "Option::is_none")]
    pub match_: Option<XacmlPepClusterAnswerDiscardedProxyRoutesItemMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanisms: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<XacmlPepClusterAnswerDiscardedProxyRoutesItemAuthorization>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<XacmlPepClusterAnswerDiscardedProxyRoutesItemIdentity>,
    #[serde(rename = "forwardCredentials", default, skip_serializing_if = "Option::is_none")]
    pub forward_credentials: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signals: Option<bool>,
    #[serde(rename = "multipleAccounts", default, skip_serializing_if = "Option::is_none")]
    pub multiple_accounts: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepClusterAnswerDiscardedProxy {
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
    pub routes: Option<Vec<XacmlPepClusterAnswerDiscardedProxyRoutesItem>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepClusterAnswerDiscardedSettingsBias {
    #[serde(rename = "deny-biased")]
    DenyBiased,
    #[serde(rename = "permit-biased")]
    PermitBiased,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepClusterAnswerDiscardedSettingsLogLevel {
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
pub struct XacmlPepClusterAnswerDiscardedSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(rename = "notifyUrl", default, skip_serializing_if = "Option::is_none")]
    pub notify_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bias: Option<XacmlPepClusterAnswerDiscardedSettingsBias>,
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
    pub log_level: Option<XacmlPepClusterAnswerDiscardedSettingsLogLevel>,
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

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepClusterAnswerDiscarded {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<XacmlPepClusterAnswerDiscardedProxy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<XacmlPepClusterAnswerDiscardedSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub listeners: Option<Option<Vec<serde_json::Value>>>,
}

/// set-pep-cluster-member: the member as saved.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepClusterAnswerMember {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pep: Option<String>,
    #[serde(rename = "publicBaseUrl", default, skip_serializing_if = "Option::is_none")]
    pub public_base_url: Option<String>,
    #[serde(rename = "notifyUrl", default, skip_serializing_if = "Option::is_none")]
    pub notify_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listeners: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepClusterAnswerProxyRoutesItemMatch {
    #[serde(rename = "prefix")]
    Prefix,
    #[serde(rename = "exact")]
    Exact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepClusterAnswerProxyRoutesItemAuthorizationKind {
    #[serde(rename = "policy")]
    Policy,
    #[serde(rename = "simple")]
    Simple,
    #[serde(rename = "public")]
    Public,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepClusterAnswerProxyRoutesItemAuthorizationActionModel {
    #[serde(rename = "method")]
    Method,
    #[serde(rename = "crud")]
    Crud,
    #[serde(rename = "read-write")]
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepClusterAnswerProxyRoutesItemAuthorization {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<XacmlPepClusterAnswerProxyRoutesItemAuthorizationKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(rename = "actionModel", default, skip_serializing_if = "Option::is_none")]
    pub action_model: Option<XacmlPepClusterAnswerProxyRoutesItemAuthorizationActionModel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepClusterAnswerProxyRoutesItemIdentityMode {
    #[serde(rename = "headers")]
    Headers,
    #[serde(rename = "saml")]
    Saml,
    #[serde(rename = "jwt")]
    Jwt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepClusterAnswerProxyRoutesItemIdentityHeadersItemClaim {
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
pub struct XacmlPepClusterAnswerProxyRoutesItemIdentityHeadersItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<XacmlPepClusterAnswerProxyRoutesItemIdentityHeadersItemClaim>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepClusterAnswerProxyRoutesItemIdentity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<XacmlPepClusterAnswerProxyRoutesItemIdentityMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<Vec<XacmlPepClusterAnswerProxyRoutesItemIdentityHeadersItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub separator: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepClusterAnswerProxyRoutesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(rename = "match", default, skip_serializing_if = "Option::is_none")]
    pub match_: Option<XacmlPepClusterAnswerProxyRoutesItemMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanisms: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<XacmlPepClusterAnswerProxyRoutesItemAuthorization>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<XacmlPepClusterAnswerProxyRoutesItemIdentity>,
    #[serde(rename = "forwardCredentials", default, skip_serializing_if = "Option::is_none")]
    pub forward_credentials: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signals: Option<bool>,
    #[serde(rename = "multipleAccounts", default, skip_serializing_if = "Option::is_none")]
    pub multiple_accounts: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepClusterAnswerProxy {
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
    pub routes: Option<Vec<XacmlPepClusterAnswerProxyRoutesItem>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepClusterAnswerSettingsBias {
    #[serde(rename = "deny-biased")]
    DenyBiased,
    #[serde(rename = "permit-biased")]
    PermitBiased,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepClusterAnswerSettingsLogLevel {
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
pub struct XacmlPepClusterAnswerSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(rename = "notifyUrl", default, skip_serializing_if = "Option::is_none")]
    pub notify_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bias: Option<XacmlPepClusterAnswerSettingsBias>,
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
    pub log_level: Option<XacmlPepClusterAnswerSettingsLogLevel>,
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

/// What the act did to the routes' generated policies: written, removed, and
/// left in the repository with no route naming them.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepClusterAnswerPolicies {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreferenced: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepClusterAnswer {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub problems: Option<Option<Vec<serde_json::Value>>>,
    /// The cluster acted on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
    /// The member acted on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pep: Option<String>,
    /// create-pep-cluster: the PEP it was created from, or null.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub from: Option<Option<String>>,
    /// add-pep-cluster-member: whether the PEP is registered yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered: Option<bool>,
    /// remove-pep-cluster-member: whether the member kept a copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept: Option<bool>,
    /// delete-pep-cluster: the members that kept a copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released: Option<Vec<String>>,
    /// add-pep-cluster-member with discard: the PEP's own documents that
    /// joining replaced, for the console to offer as a download; null when it
    /// held none.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub discarded: Option<Option<XacmlPepClusterAnswerDiscarded>>,
    /// set-pep-cluster-member: the member as saved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<XacmlPepClusterAnswerMember>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<XacmlPepClusterAnswerProxy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<XacmlPepClusterAnswerSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub listeners: Option<Option<Vec<serde_json::Value>>>,
    /// What the act did to the routes' generated policies: written, removed,
    /// and left in the repository with no route naming them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policies: Option<XacmlPepClusterAnswerPolicies>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepCredentialAnswer {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub problems: Option<Option<Vec<serde_json::Value>>>,
    /// The PEP's entry, by username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pep: Option<String>,
    /// The realm whose Issuing CA certified it; empty for the default realm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    /// The URI subjectAltName the leaf carries, urn:sts:sa:<name>.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urn: Option<String>,
    /// The key's kid on the entry's JWKS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// The key algorithm, ec-p256 or rsa-<bits>.
    #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
    pub key_alg: Option<String>,
    /// The JWS algorithm the PEP signs with.
    #[serde(rename = "jwsAlg", default, skip_serializing_if = "Option::is_none")]
    pub jws_alg: Option<String>,
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none")]
    pub serial_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
    /// The Issuing CA and the realm Intermediate, leaf excluded.
    #[serde(rename = "chainPem", default, skip_serializing_if = "Option::is_none")]
    pub chain_pem: Option<Vec<String>>,
    /// The leaf followed by its chain through the service Root.
    #[serde(rename = "fullChainPem", default, skip_serializing_if = "Option::is_none")]
    pub full_chain_pem: Option<String>,
    /// What the PEP is started with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<crate::XacmlPepCredentialEnvironment>,
    /// The kids of the entry's other keys revokePrevious revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked: Option<Vec<String>>,
    /// The application the PEP was bound to in the same call (#2025), when the
    /// request named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepCredentialEnvironment {
    /// The PEP's name: its entry's username, the iss and sub of its
    /// self-assertion.
    #[serde(rename = "PEP_NAME")]
    pub pep_name: String,
    /// The client its token is issued through, sts-remote-pep.
    #[serde(rename = "PEP_CLIENT_ID")]
    pub pep_client_id: String,
    /// A reminder, not a path: the key file the caller generated the request
    /// with. This service never had it.
    #[serde(rename = "PEP_ASSERTION_KEY")]
    pub pep_assertion_key: String,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepListenersAnswer {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub problems: Option<Option<Vec<serde_json::Value>>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub listeners: Option<Option<Vec<serde_json::Value>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepProxyAnswerProxyRoutesItemMatch {
    #[serde(rename = "prefix")]
    Prefix,
    #[serde(rename = "exact")]
    Exact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepProxyAnswerProxyRoutesItemAuthorizationKind {
    #[serde(rename = "policy")]
    Policy,
    #[serde(rename = "simple")]
    Simple,
    #[serde(rename = "public")]
    Public,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepProxyAnswerProxyRoutesItemAuthorizationActionModel {
    #[serde(rename = "method")]
    Method,
    #[serde(rename = "crud")]
    Crud,
    #[serde(rename = "read-write")]
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepProxyAnswerProxyRoutesItemAuthorization {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<XacmlPepProxyAnswerProxyRoutesItemAuthorizationKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(rename = "actionModel", default, skip_serializing_if = "Option::is_none")]
    pub action_model: Option<XacmlPepProxyAnswerProxyRoutesItemAuthorizationActionModel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepProxyAnswerProxyRoutesItemIdentityMode {
    #[serde(rename = "headers")]
    Headers,
    #[serde(rename = "saml")]
    Saml,
    #[serde(rename = "jwt")]
    Jwt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepProxyAnswerProxyRoutesItemIdentityHeadersItemClaim {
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
pub struct XacmlPepProxyAnswerProxyRoutesItemIdentityHeadersItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<XacmlPepProxyAnswerProxyRoutesItemIdentityHeadersItemClaim>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepProxyAnswerProxyRoutesItemIdentity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<XacmlPepProxyAnswerProxyRoutesItemIdentityMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<Vec<XacmlPepProxyAnswerProxyRoutesItemIdentityHeadersItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub separator: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepProxyAnswerProxyRoutesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(rename = "match", default, skip_serializing_if = "Option::is_none")]
    pub match_: Option<XacmlPepProxyAnswerProxyRoutesItemMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanisms: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<XacmlPepProxyAnswerProxyRoutesItemAuthorization>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<XacmlPepProxyAnswerProxyRoutesItemIdentity>,
    #[serde(rename = "forwardCredentials", default, skip_serializing_if = "Option::is_none")]
    pub forward_credentials: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signals: Option<bool>,
    #[serde(rename = "multipleAccounts", default, skip_serializing_if = "Option::is_none")]
    pub multiple_accounts: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepProxyAnswerProxy {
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
    pub routes: Option<Vec<XacmlPepProxyAnswerProxyRoutesItem>>,
}

/// What the save did to the routes' generated policies (#1760): written,
/// removed with a removed or renamed route, and left in the repository with no
/// route naming them.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepProxyAnswerPolicies {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreferenced: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepProxyAnswer {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub problems: Option<Option<Vec<serde_json::Value>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<XacmlPepProxyAnswerProxy>,
    /// What the save did to the routes' generated policies (#1760): written,
    /// removed with a removed or renamed route, and left in the repository with
    /// no route naming them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policies: Option<XacmlPepProxyAnswerPolicies>,
    /// generate-pep-route-policy: the policy's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// generate-pep-route-policy: whether it was written; false when it already
    /// said what the route chooses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepSettingsAnswerSettingsBias {
    #[serde(rename = "deny-biased")]
    DenyBiased,
    #[serde(rename = "permit-biased")]
    PermitBiased,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepSettingsAnswerSettingsLogLevel {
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
pub struct XacmlPepSettingsAnswerSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(rename = "notifyUrl", default, skip_serializing_if = "Option::is_none")]
    pub notify_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bias: Option<XacmlPepSettingsAnswerSettingsBias>,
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
    pub log_level: Option<XacmlPepSettingsAnswerSettingsLogLevel>,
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

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepSettingsAnswer {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub problems: Option<Option<Vec<serde_json::Value>>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<XacmlPepSettingsAnswerSettings>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepSyncAnswer {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub problems: Option<Option<Vec<serde_json::Value>>>,
    /// The PEP nudged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pep: Option<String>,
    /// The remote PEP cluster it is a member of, whose configuration it pulls;
    /// null for a standalone PEP.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub cluster: Option<Option<String>>,
    /// Whether the nudge was delivered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered: Option<bool>,
    /// The HTTP status the PEP answered the nudge with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepAuthentication {
    #[serde(rename = "certificate")]
    Certificate,
    #[serde(rename = "token")]
    Token,
    #[serde(rename = "either")]
    Either,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsNotifyTransport {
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
pub struct XacmlPepsNotify {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<bool>,
    #[serde(rename = "allowedHosts", default, skip_serializing_if = "Option::is_none")]
    pub allowed_hosts: Option<Vec<String>>,
    #[serde(rename = "timeoutMs", default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<XacmlPepsNotifyTransport>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemListenerCertificate {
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
pub enum XacmlPepsPepsItemProxyRoutesItemMatch {
    #[serde(rename = "prefix")]
    Prefix,
    #[serde(rename = "exact")]
    Exact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemProxyRoutesItemAuthorizationKind {
    #[serde(rename = "policy")]
    Policy,
    #[serde(rename = "simple")]
    Simple,
    #[serde(rename = "public")]
    Public,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemProxyRoutesItemAuthorizationActionModel {
    #[serde(rename = "method")]
    Method,
    #[serde(rename = "crud")]
    Crud,
    #[serde(rename = "read-write")]
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemProxyRoutesItemAuthorization {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<XacmlPepsPepsItemProxyRoutesItemAuthorizationKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(rename = "actionModel", default, skip_serializing_if = "Option::is_none")]
    pub action_model: Option<XacmlPepsPepsItemProxyRoutesItemAuthorizationActionModel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemProxyRoutesItemIdentityMode {
    #[serde(rename = "headers")]
    Headers,
    #[serde(rename = "saml")]
    Saml,
    #[serde(rename = "jwt")]
    Jwt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemProxyRoutesItemIdentityHeadersItemClaim {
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
pub struct XacmlPepsPepsItemProxyRoutesItemIdentityHeadersItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<XacmlPepsPepsItemProxyRoutesItemIdentityHeadersItemClaim>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemProxyRoutesItemIdentity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<XacmlPepsPepsItemProxyRoutesItemIdentityMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<Vec<XacmlPepsPepsItemProxyRoutesItemIdentityHeadersItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub separator: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemProxyRoutesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(rename = "match", default, skip_serializing_if = "Option::is_none")]
    pub match_: Option<XacmlPepsPepsItemProxyRoutesItemMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanisms: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<XacmlPepsPepsItemProxyRoutesItemAuthorization>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<XacmlPepsPepsItemProxyRoutesItemIdentity>,
    #[serde(rename = "forwardCredentials", default, skip_serializing_if = "Option::is_none")]
    pub forward_credentials: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signals: Option<bool>,
    #[serde(rename = "multipleAccounts", default, skip_serializing_if = "Option::is_none")]
    pub multiple_accounts: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemProxy {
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
    pub routes: Option<Vec<XacmlPepsPepsItemProxyRoutesItem>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemProxyRoutesItem_2Authorization {
    #[serde(rename = "policy")]
    Policy,
    #[serde(rename = "simple")]
    Simple,
    #[serde(rename = "public")]
    Public,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemProxyRoutesItem_2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub why: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<XacmlPepsPepsItemProxyRoutesItem_2Authorization>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(rename = "policyProblem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub policy_problem: Option<Option<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemProxyResourceBaseSource {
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
pub struct XacmlPepsPepsItemProxyResourceBase {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemProxyResourceBaseSource>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSignalsLibrarySessions {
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
pub struct XacmlPepsPepsItemSignalsStreamsItem {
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
pub struct XacmlPepsPepsItemSignals {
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
    pub library_sessions: Option<XacmlPepsPepsItemSignalsLibrarySessions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streams: Option<Vec<XacmlPepsPepsItemSignalsStreamsItem>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsBias {
    #[serde(rename = "deny-biased")]
    DenyBiased,
    #[serde(rename = "permit-biased")]
    PermitBiased,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsLogLevel {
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
pub struct XacmlPepsPepsItemSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(rename = "notifyUrl", default, skip_serializing_if = "Option::is_none")]
    pub notify_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bias: Option<XacmlPepsPepsItemSettingsBias>,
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
    pub log_level: Option<XacmlPepsPepsItemSettingsLogLevel>,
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
pub enum XacmlPepsPepsItemSettingsInUseValuesDescriptionSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesDescription {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesDescriptionSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesResourceSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesResource {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesResourceSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesNotifyUrlSource {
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
pub struct XacmlPepsPepsItemSettingsInUseValuesNotifyUrl {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesNotifyUrlSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesBiasValue {
    #[serde(rename = "deny-biased")]
    DenyBiased,
    #[serde(rename = "permit-biased")]
    PermitBiased,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesBiasSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesBias {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<XacmlPepsPepsItemSettingsInUseValuesBiasValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesBiasSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesPipSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesPip {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesPipSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesPollIntervalMsSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesPollIntervalMs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesPollIntervalMsSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesHeartbeatIntervalMsSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesHeartbeatIntervalMs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesHeartbeatIntervalMsSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesBackoffMaxMsSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesBackoffMaxMs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesBackoffMaxMsSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesTimeoutMsSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesTimeoutMs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesTimeoutMsSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesMaxBodyBytesSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesMaxBodyBytes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesMaxBodyBytesSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesHttpsReloadIntervalMsSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesHttpsReloadIntervalMs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesHttpsReloadIntervalMsSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesLogLevelValue {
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
pub enum XacmlPepsPepsItemSettingsInUseValuesLogLevelSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesLogLevel {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<XacmlPepsPepsItemSettingsInUseValuesLogLevelValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesLogLevelSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesAuthzenSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesAuthzen {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesAuthzenSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesAuthzenPdpIdentifierSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesAuthzenPdpIdentifier {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesAuthzenPdpIdentifierSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesAuthzenForwardTimeoutMsSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesAuthzenForwardTimeoutMs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesAuthzenForwardTimeoutMsSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesProxySessionRecheckMsSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesProxySessionRecheckMs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesProxySessionRecheckMsSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesProxySessionTtlMsSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesProxySessionTtlMs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesProxySessionTtlMsSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesProxyMaxSessionsSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesProxyMaxSessions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesProxyMaxSessionsSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesProxyMaxAccountsSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesProxyMaxAccounts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesProxyMaxAccountsSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesProxyJwksTtlMsSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesProxyJwksTtlMs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesProxyJwksTtlMsSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesProxyUpstreamInsecureSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesProxyUpstreamInsecure {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesProxyUpstreamInsecureSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesProxyRpAllowInsecureSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesProxyRpAllowInsecure {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesProxyRpAllowInsecureSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesProxySignalsPollMsSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesProxySignalsPollMs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesProxySignalsPollMsSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesProxySignalsStaleMsSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesProxySignalsStaleMs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesProxySignalsStaleMsSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesProxyStripCookiesSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesProxyStripCookies {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesProxyStripCookiesSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesAuditEnabledSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesAuditEnabled {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesAuditEnabledSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesAuditIntervalMsSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesAuditIntervalMs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesAuditIntervalMsSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesAuditBatchSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesAuditBatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesAuditBatchSource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemSettingsInUseValuesAuditBufferSource {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValuesAuditBuffer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemSettingsInUseValuesAuditBufferSource>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUseValues {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<XacmlPepsPepsItemSettingsInUseValuesDescription>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<XacmlPepsPepsItemSettingsInUseValuesResource>,
    #[serde(rename = "notifyUrl", default, skip_serializing_if = "Option::is_none")]
    pub notify_url: Option<XacmlPepsPepsItemSettingsInUseValuesNotifyUrl>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bias: Option<XacmlPepsPepsItemSettingsInUseValuesBias>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pip: Option<XacmlPepsPepsItemSettingsInUseValuesPip>,
    #[serde(rename = "pollIntervalMs", default, skip_serializing_if = "Option::is_none")]
    pub poll_interval_ms: Option<XacmlPepsPepsItemSettingsInUseValuesPollIntervalMs>,
    #[serde(rename = "heartbeatIntervalMs", default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_interval_ms: Option<XacmlPepsPepsItemSettingsInUseValuesHeartbeatIntervalMs>,
    #[serde(rename = "backoffMaxMs", default, skip_serializing_if = "Option::is_none")]
    pub backoff_max_ms: Option<XacmlPepsPepsItemSettingsInUseValuesBackoffMaxMs>,
    #[serde(rename = "timeoutMs", default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<XacmlPepsPepsItemSettingsInUseValuesTimeoutMs>,
    #[serde(rename = "maxBodyBytes", default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<XacmlPepsPepsItemSettingsInUseValuesMaxBodyBytes>,
    #[serde(rename = "httpsReloadIntervalMs", default, skip_serializing_if = "Option::is_none")]
    pub https_reload_interval_ms: Option<XacmlPepsPepsItemSettingsInUseValuesHttpsReloadIntervalMs>,
    #[serde(rename = "logLevel", default, skip_serializing_if = "Option::is_none")]
    pub log_level: Option<XacmlPepsPepsItemSettingsInUseValuesLogLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authzen: Option<XacmlPepsPepsItemSettingsInUseValuesAuthzen>,
    #[serde(rename = "authzenPdpIdentifier", default, skip_serializing_if = "Option::is_none")]
    pub authzen_pdp_identifier: Option<XacmlPepsPepsItemSettingsInUseValuesAuthzenPdpIdentifier>,
    #[serde(rename = "authzenForwardTimeoutMs", default, skip_serializing_if = "Option::is_none")]
    pub authzen_forward_timeout_ms: Option<XacmlPepsPepsItemSettingsInUseValuesAuthzenForwardTimeoutMs>,
    #[serde(rename = "proxySessionRecheckMs", default, skip_serializing_if = "Option::is_none")]
    pub proxy_session_recheck_ms: Option<XacmlPepsPepsItemSettingsInUseValuesProxySessionRecheckMs>,
    #[serde(rename = "proxySessionTtlMs", default, skip_serializing_if = "Option::is_none")]
    pub proxy_session_ttl_ms: Option<XacmlPepsPepsItemSettingsInUseValuesProxySessionTtlMs>,
    #[serde(rename = "proxyMaxSessions", default, skip_serializing_if = "Option::is_none")]
    pub proxy_max_sessions: Option<XacmlPepsPepsItemSettingsInUseValuesProxyMaxSessions>,
    #[serde(rename = "proxyMaxAccounts", default, skip_serializing_if = "Option::is_none")]
    pub proxy_max_accounts: Option<XacmlPepsPepsItemSettingsInUseValuesProxyMaxAccounts>,
    #[serde(rename = "proxyJwksTtlMs", default, skip_serializing_if = "Option::is_none")]
    pub proxy_jwks_ttl_ms: Option<XacmlPepsPepsItemSettingsInUseValuesProxyJwksTtlMs>,
    #[serde(rename = "proxyUpstreamInsecure", default, skip_serializing_if = "Option::is_none")]
    pub proxy_upstream_insecure: Option<XacmlPepsPepsItemSettingsInUseValuesProxyUpstreamInsecure>,
    #[serde(rename = "proxyRpAllowInsecure", default, skip_serializing_if = "Option::is_none")]
    pub proxy_rp_allow_insecure: Option<XacmlPepsPepsItemSettingsInUseValuesProxyRpAllowInsecure>,
    #[serde(rename = "proxySignalsPollMs", default, skip_serializing_if = "Option::is_none")]
    pub proxy_signals_poll_ms: Option<XacmlPepsPepsItemSettingsInUseValuesProxySignalsPollMs>,
    #[serde(rename = "proxySignalsStaleMs", default, skip_serializing_if = "Option::is_none")]
    pub proxy_signals_stale_ms: Option<XacmlPepsPepsItemSettingsInUseValuesProxySignalsStaleMs>,
    #[serde(rename = "proxyStripCookies", default, skip_serializing_if = "Option::is_none")]
    pub proxy_strip_cookies: Option<XacmlPepsPepsItemSettingsInUseValuesProxyStripCookies>,
    #[serde(rename = "auditEnabled", default, skip_serializing_if = "Option::is_none")]
    pub audit_enabled: Option<XacmlPepsPepsItemSettingsInUseValuesAuditEnabled>,
    #[serde(rename = "auditIntervalMs", default, skip_serializing_if = "Option::is_none")]
    pub audit_interval_ms: Option<XacmlPepsPepsItemSettingsInUseValuesAuditIntervalMs>,
    #[serde(rename = "auditBatch", default, skip_serializing_if = "Option::is_none")]
    pub audit_batch: Option<XacmlPepsPepsItemSettingsInUseValuesAuditBatch>,
    #[serde(rename = "auditBuffer", default, skip_serializing_if = "Option::is_none")]
    pub audit_buffer: Option<XacmlPepsPepsItemSettingsInUseValuesAuditBuffer>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemSettingsInUse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<XacmlPepsPepsItemSettingsInUseValues>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemListenersInUseListenersItemSource {
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "service")]
    Service,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemListenersInUseListenersItemProtocol {
    #[serde(rename = "http")]
    Http,
    #[serde(rename = "https")]
    Https,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemListenersInUseListenersItemPurpose {
    #[serde(rename = "api")]
    Api,
    #[serde(rename = "proxy")]
    Proxy,
    #[serde(rename = "crl")]
    Crl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemListenersInUseListenersItemState {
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
pub enum XacmlPepsPepsItemListenersInUseListenersItemReason {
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
pub struct XacmlPepsPepsItemListenersInUseListenersItemCertificate {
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
pub struct XacmlPepsPepsItemListenersInUseListenersItemStatsPool {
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
pub struct XacmlPepsPepsItemListenersInUseListenersItemStats {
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
    pub pool: Option<XacmlPepsPepsItemListenersInUseListenersItemStatsPool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemListenersInUseListenersItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemListenersInUseListenersItemSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<XacmlPepsPepsItemListenersInUseListenersItemProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<XacmlPepsPepsItemListenersInUseListenersItemPurpose>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<XacmlPepsPepsItemListenersInUseListenersItemState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<XacmlPepsPepsItemListenersInUseListenersItemReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renew: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<XacmlPepsPepsItemListenersInUseListenersItemCertificate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<XacmlPepsPepsItemListenersInUseListenersItemStats>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemListenersInUseMemory {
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
pub struct XacmlPepsPepsItemListenersInUsePathsItem {
    pub method: String,
    pub path: String,
    pub count: i64,
    pub refused: i64,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemListenersInUse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listeners: Option<Vec<XacmlPepsPepsItemListenersInUseListenersItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<XacmlPepsPepsItemListenersInUseMemory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths: Option<Vec<XacmlPepsPepsItemListenersInUsePathsItem>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemListenerRowsItemSource {
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "service")]
    Service,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemListenerRowsItemProtocol {
    #[serde(rename = "http")]
    Http,
    #[serde(rename = "https")]
    Https,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemListenerRowsItemPurpose {
    #[serde(rename = "api")]
    Api,
    #[serde(rename = "proxy")]
    Proxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemListenerRowsItemDefinitionProtocol {
    #[serde(rename = "http")]
    Http,
    #[serde(rename = "https")]
    Https,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemListenerRowsItemDefinitionPurpose {
    #[serde(rename = "api")]
    Api,
    #[serde(rename = "proxy")]
    Proxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemListenerRowsItemDefinitionTuningMinVersion {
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
pub struct XacmlPepsPepsItemListenerRowsItemDefinitionTuning {
    #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<XacmlPepsPepsItemListenerRowsItemDefinitionTuningMinVersion>,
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
pub struct XacmlPepsPepsItemListenerRowsItemDefinition {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<XacmlPepsPepsItemListenerRowsItemDefinitionProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<XacmlPepsPepsItemListenerRowsItemDefinitionPurpose>,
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
    pub tuning: Option<XacmlPepsPepsItemListenerRowsItemDefinitionTuning>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemListenerRowsItemReportedSource {
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "service")]
    Service,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemListenerRowsItemReportedProtocol {
    #[serde(rename = "http")]
    Http,
    #[serde(rename = "https")]
    Https,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemListenerRowsItemReportedPurpose {
    #[serde(rename = "api")]
    Api,
    #[serde(rename = "proxy")]
    Proxy,
    #[serde(rename = "crl")]
    Crl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemListenerRowsItemReportedState {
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
pub enum XacmlPepsPepsItemListenerRowsItemReportedReason {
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
pub struct XacmlPepsPepsItemListenerRowsItemReportedCertificate {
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
pub struct XacmlPepsPepsItemListenerRowsItemReportedStatsPool {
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
pub struct XacmlPepsPepsItemListenerRowsItemReportedStats {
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
    pub pool: Option<XacmlPepsPepsItemListenerRowsItemReportedStatsPool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemListenerRowsItemReported {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemListenerRowsItemReportedSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<XacmlPepsPepsItemListenerRowsItemReportedProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<XacmlPepsPepsItemListenerRowsItemReportedPurpose>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<XacmlPepsPepsItemListenerRowsItemReportedState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<XacmlPepsPepsItemListenerRowsItemReportedReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renew: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<XacmlPepsPepsItemListenerRowsItemReportedCertificate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats: Option<XacmlPepsPepsItemListenerRowsItemReportedStats>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemListenerRowsItemIssued {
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
pub enum XacmlPepsPepsItemListenerRowsItemTuningMinVersion {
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
pub struct XacmlPepsPepsItemListenerRowsItemTuning {
    #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<XacmlPepsPepsItemListenerRowsItemTuningMinVersion>,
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
pub struct XacmlPepsPepsItemListenerRowsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsPepsItemListenerRowsItemSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<XacmlPepsPepsItemListenerRowsItemProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<XacmlPepsPepsItemListenerRowsItemPurpose>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable: Option<String>,
    #[serde(rename = "defaultPort", default, skip_serializing_if = "Option::is_none")]
    pub default_port: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<XacmlPepsPepsItemListenerRowsItemDefinition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported: Option<XacmlPepsPepsItemListenerRowsItemReported>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued: Option<XacmlPepsPepsItemListenerRowsItemIssued>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tuning: Option<XacmlPepsPepsItemListenerRowsItemTuning>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemIdentityAccountOwnersItemKind {
    #[serde(rename = "person")]
    Person,
    #[serde(rename = "group")]
    Group,
    #[serde(rename = "")]
    Empty,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemIdentityAccountOwnersItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<XacmlPepsPepsItemIdentityAccountOwnersItemKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// The person entry the PEP's certificate resolves to, read as a service
/// account (#1760): a remote PEP's identity is made one, owned by the realm's
/// Admin Write group or its bootstrap administrator, when it joins the
/// REMOTE_PEPS group. Null where no person entry answers to `identity`.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemIdentityAccount {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
    #[serde(rename = "serviceAccount", default, skip_serializing_if = "Option::is_none")]
    pub service_account: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owners: Option<Vec<XacmlPepsPepsItemIdentityAccountOwnersItem>>,
}

/// What kind of remote PEP registered (#2026): container (the xacml-pep image;
/// every PEP that sends no kind) or embedded (a PEP inside an authentication
/// library).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemKind {
    #[serde(rename = "container")]
    Container,
    #[serde(rename = "embedded")]
    Embedded,
}

/// An embedded PEP's mode (#2026): central (it asks POST /access/v1/evaluation
/// for every decision) or local (it pulls its application's policies and
/// decides in process); empty for a container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsPepsItemMode {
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
pub enum XacmlPepsPepsItemPolicyEvents {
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
pub enum XacmlPepsPepsItemPullScope {
    #[serde(rename = "")]
    Empty,
    #[serde(rename = "repository")]
    Repository,
    #[serde(rename = "bound-application")]
    BoundApplication,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsPepsItemClusterMember {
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
pub struct XacmlPepsPepsItem {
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
    pub listener_certificate: Option<XacmlPepsPepsItemListenerCertificate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<XacmlPepsPepsItemProxy>,
    #[serde(rename = "proxyProblem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub proxy_problem: Option<Option<String>>,
    #[serde(rename = "proxyRoutes", default, skip_serializing_if = "Option::is_none")]
    pub proxy_routes: Option<Vec<XacmlPepsPepsItemProxyRoutesItem_2>>,
    /// Where a simple or public route with no resource of its own is sent from
    /// (#1760): the proxy's public base URL, else the PEP's HTTPS proxy
    /// listener as https://<hostname>:<port>; the route's path follows it.
    #[serde(rename = "proxyResourceBase", default, skip_serializing_if = "Option::is_none")]
    pub proxy_resource_base: Option<XacmlPepsPepsItemProxyResourceBase>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signals: Option<XacmlPepsPepsItemSignals>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<XacmlPepsPepsItemSettings>,
    #[serde(rename = "settingsProblem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub settings_problem: Option<Option<String>>,
    #[serde(rename = "settingsCurrent", default, skip_serializing_if = "Option::is_none")]
    pub settings_current: Option<bool>,
    #[serde(rename = "settingsInUse", default, skip_serializing_if = "Option::is_none")]
    pub settings_in_use: Option<XacmlPepsPepsItemSettingsInUse>,
    #[serde(rename = "effectiveNotifyUrl", default, skip_serializing_if = "Option::is_none")]
    pub effective_notify_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub listeners: Option<Option<Vec<serde_json::Value>>>,
    #[serde(rename = "listenersProblem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub listeners_problem: Option<Option<String>>,
    #[serde(rename = "listenersInUse", default, skip_serializing_if = "Option::is_none")]
    pub listeners_in_use: Option<XacmlPepsPepsItemListenersInUse>,
    #[serde(rename = "listenerRows", default, skip_serializing_if = "Option::is_none")]
    pub listener_rows: Option<Vec<XacmlPepsPepsItemListenerRowsItem>>,
    /// The person entry the PEP's certificate resolves to, read as a service
    /// account (#1760): a remote PEP's identity is made one, owned by the
    /// realm's Admin Write group or its bootstrap administrator, when it joins
    /// the REMOTE_PEPS group. Null where no person entry answers to `identity`.
    #[serde(rename = "identityAccount", default, skip_serializing_if = "Option::is_none")]
    pub identity_account: Option<XacmlPepsPepsItemIdentityAccount>,
    /// The application an embedded PEP's entry is bound to (#2025),
    /// stsPepApplication; empty when it is bound to none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    /// What kind of remote PEP registered (#2026): container (the xacml-pep
    /// image; every PEP that sends no kind) or embedded (a PEP inside an
    /// authentication library).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<XacmlPepsPepsItemKind>,
    /// The application an embedded PEP registered as embedded in (#2026), which
    /// had to be its binding (`application`); empty for a container.
    #[serde(rename = "registeredApplication", default, skip_serializing_if = "Option::is_none")]
    pub registered_application: Option<String>,
    /// An embedded PEP's mode (#2026): central (it asks POST
    /// /access/v1/evaluation for every decision) or local (it pulls its
    /// application's policies and decides in process); empty for a container.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<XacmlPepsPepsItemMode>,
    /// The PEP protocol version its package speaks (#2026); null when it sent
    /// none.
    #[serde(rename = "protocolVersion", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub protocol_version: Option<Option<f64>>,
    /// An embedded PEP's report on its heartbeat (#2026, D4 of #1206): whether
    /// its application's stream can carry pep-policies-changed. none,
    /// requested, excluded or down; empty until reported, and for a container.
    #[serde(rename = "policyEvents", default, skip_serializing_if = "Option::is_none")]
    pub policy_events: Option<XacmlPepsPepsItemPolicyEvents>,
    /// What the PEP last pulled from GET /xacml/pep/policies (#2027):
    /// repository (every enabled policy but those withheld) or
    /// bound-application (a local embedded PEP's: its application's own policy,
    /// or the realm root, and the reference closure); empty until it pulled.
    #[serde(rename = "pullScope", default, skip_serializing_if = "Option::is_none")]
    pub pull_scope: Option<XacmlPepsPepsItemPullScope>,
    /// The remote PEP cluster this PEP is a member of (#1760), present only on
    /// a member: its proxy, settings and listeners are then the cluster's, with
    /// its own addresses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
    /// A member's own addresses in its cluster (#1760): { publicBaseUrl,
    /// notifyUrl, listeners }.
    #[serde(rename = "clusterMember", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub cluster_member: Option<Option<XacmlPepsPepsItemClusterMember>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsElsewhereItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub name: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsListenerCertificates {
    #[serde(rename = "useCase", default, skip_serializing_if = "Option::is_none")]
    pub use_case: Option<String>,
    #[serde(rename = "keyAlgorithms", default, skip_serializing_if = "Option::is_none")]
    pub key_algorithms: Option<Vec<String>>,
    #[serde(rename = "defaultKeyAlg", default, skip_serializing_if = "Option::is_none")]
    pub default_key_alg: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsSettingsCatalogueSettingsItemType {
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
pub enum XacmlPepsSettingsCatalogueSettingsItemGroup {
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
pub enum XacmlPepsSettingsCatalogueSettingsItemApplies {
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
pub struct XacmlPepsSettingsCatalogueSettingsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<XacmlPepsSettingsCatalogueSettingsItemType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<XacmlPepsSettingsCatalogueSettingsItemGroup>,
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
    pub applies: Option<XacmlPepsSettingsCatalogueSettingsItemApplies>,
    #[serde(rename = "refusedInProduct", default, skip_serializing_if = "Option::is_none")]
    pub refused_in_product: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsSettingsCatalogueBootstrapItemReason {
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
pub struct XacmlPepsSettingsCatalogueBootstrapItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<XacmlPepsSettingsCatalogueBootstrapItemReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsSettingsCataloguePrecedenceItem {
    #[serde(rename = "service")]
    Service,
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "default")]
    Default,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsSettingsCatalogue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Vec<XacmlPepsSettingsCatalogueSettingsItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<Vec<XacmlPepsSettingsCatalogueBootstrapItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precedence: Option<Vec<XacmlPepsSettingsCataloguePrecedenceItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsListenersCatalogueBootstrapItem {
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
pub enum XacmlPepsListenersCatalogueTuningDefaultsApiMinVersion {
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
pub struct XacmlPepsListenersCatalogueTuningDefaultsApi {
    #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<XacmlPepsListenersCatalogueTuningDefaultsApiMinVersion>,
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
pub enum XacmlPepsListenersCatalogueTuningDefaultsProxyMinVersion {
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
pub struct XacmlPepsListenersCatalogueTuningDefaultsProxy {
    #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<XacmlPepsListenersCatalogueTuningDefaultsProxyMinVersion>,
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
pub enum XacmlPepsListenersCatalogueTuningDefaultsCrlMinVersion {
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
pub struct XacmlPepsListenersCatalogueTuningDefaultsCrl {
    #[serde(rename = "minVersion", default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<XacmlPepsListenersCatalogueTuningDefaultsCrlMinVersion>,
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
pub struct XacmlPepsListenersCatalogueTuningDefaults {
    pub api: XacmlPepsListenersCatalogueTuningDefaultsApi,
    pub proxy: XacmlPepsListenersCatalogueTuningDefaultsProxy,
    pub crl: XacmlPepsListenersCatalogueTuningDefaultsCrl,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsListenersCatalogue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<Vec<XacmlPepsListenersCatalogueBootstrapItem>>,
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
    pub tuning_defaults: Option<XacmlPepsListenersCatalogueTuningDefaults>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsApplicationChoicesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsRouteDetailRouteMatch {
    #[serde(rename = "prefix")]
    Prefix,
    #[serde(rename = "exact")]
    Exact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsRouteDetailRouteAuthorizationKind {
    #[serde(rename = "policy")]
    Policy,
    #[serde(rename = "simple")]
    Simple,
    #[serde(rename = "public")]
    Public,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsRouteDetailRouteAuthorizationActionModel {
    #[serde(rename = "method")]
    Method,
    #[serde(rename = "crud")]
    Crud,
    #[serde(rename = "read-write")]
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsRouteDetailRouteAuthorization {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<XacmlPepsRouteDetailRouteAuthorizationKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(rename = "actionModel", default, skip_serializing_if = "Option::is_none")]
    pub action_model: Option<XacmlPepsRouteDetailRouteAuthorizationActionModel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsRouteDetailRouteIdentityMode {
    #[serde(rename = "headers")]
    Headers,
    #[serde(rename = "saml")]
    Saml,
    #[serde(rename = "jwt")]
    Jwt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsRouteDetailRouteIdentityHeadersItemClaim {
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
pub struct XacmlPepsRouteDetailRouteIdentityHeadersItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<XacmlPepsRouteDetailRouteIdentityHeadersItemClaim>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsRouteDetailRouteIdentity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<XacmlPepsRouteDetailRouteIdentityMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<Vec<XacmlPepsRouteDetailRouteIdentityHeadersItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub separator: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsRouteDetailRoute {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(rename = "match", default, skip_serializing_if = "Option::is_none")]
    pub match_: Option<XacmlPepsRouteDetailRouteMatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanisms: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<XacmlPepsRouteDetailRouteAuthorization>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<XacmlPepsRouteDetailRouteIdentity>,
    #[serde(rename = "forwardCredentials", default, skip_serializing_if = "Option::is_none")]
    pub forward_credentials: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signals: Option<bool>,
    #[serde(rename = "multipleAccounts", default, skip_serializing_if = "Option::is_none")]
    pub multiple_accounts: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsRouteDetailApplication {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsRouteDetailServedByItemSource {
    #[serde(rename = "environment")]
    Environment,
    #[serde(rename = "service")]
    Service,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlPepsRouteDetailServedByItemProtocol {
    #[serde(rename = "http")]
    Http,
    #[serde(rename = "https")]
    Https,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsRouteDetailServedByItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<XacmlPepsRouteDetailServedByItemSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<XacmlPepsRouteDetailServedByItemProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub state: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub reason: Option<Option<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsRouteDetailAuthorizationPolicy {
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
pub enum XacmlPepsRouteDetailAuthorizationDefaultSource {
    #[serde(rename = "publicBaseUrl")]
    PublicBaseUrl,
    #[serde(rename = "listener")]
    Listener,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsRouteDetailAuthorizationApplicationUrl {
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
pub struct XacmlPepsRouteDetailAuthorization {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<XacmlPepsRouteDetailAuthorizationPolicy>,
    #[serde(rename = "defaultResource", default, skip_serializing_if = "Option::is_none")]
    pub default_resource: Option<String>,
    #[serde(rename = "defaultSource", default, skip_serializing_if = "Option::is_none")]
    pub default_source: Option<XacmlPepsRouteDetailAuthorizationDefaultSource>,
    #[serde(rename = "applicationUrl", default, skip_serializing_if = "Option::is_none")]
    pub application_url: Option<XacmlPepsRouteDetailAuthorizationApplicationUrl>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsRouteDetail {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub route: Option<Option<XacmlPepsRouteDetailRoute>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub usable: Option<Option<bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub why: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<XacmlPepsRouteDetailApplication>,
    #[serde(rename = "servedBy", default, skip_serializing_if = "Option::is_none")]
    pub served_by: Option<Vec<XacmlPepsRouteDetailServedByItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<XacmlPepsRouteDetailAuthorization>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPepsProtocolEndpointsItem {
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
pub struct XacmlPeps {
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
    pub pep_authentication: Option<XacmlPepsPepAuthentication>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<XacmlPepsNotify>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peps: Option<Vec<XacmlPepsPepsItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elsewhere: Option<Vec<XacmlPepsElsewhereItem>>,
    #[serde(rename = "listenerCertificates", default, skip_serializing_if = "Option::is_none")]
    pub listener_certificates: Option<XacmlPepsListenerCertificates>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale: Option<i64>,
    #[serde(rename = "settingsCatalogue", default, skip_serializing_if = "Option::is_none")]
    pub settings_catalogue: Option<XacmlPepsSettingsCatalogue>,
    #[serde(rename = "listenersCatalogue", default, skip_serializing_if = "Option::is_none")]
    pub listeners_catalogue: Option<XacmlPepsListenersCatalogue>,
    #[serde(rename = "applicationChoices", default, skip_serializing_if = "Option::is_none")]
    pub application_choices: Option<Vec<XacmlPepsApplicationChoicesItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pep: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(rename = "routeDetail", default, skip_serializing_if = "Option::is_none")]
    pub route_detail: Option<XacmlPepsRouteDetail>,
    #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
    pub protocol_endpoints: Option<Vec<XacmlPepsProtocolEndpointsItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPoliciesPoliciesItem {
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

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPoliciesApplicationPoliciesItemPoliciesItem {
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
pub struct XacmlPoliciesApplicationPoliciesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforced: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policies: Option<Vec<XacmlPoliciesApplicationPoliciesItemPoliciesItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPoliciesTemplatesItemParametersItem {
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
pub struct XacmlPoliciesTemplatesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blurb: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters: Option<Vec<XacmlPoliciesTemplatesItemParametersItem>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPoliciesServiceOwnItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decides: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(rename = "builtIn", default, skip_serializing_if = "Option::is_none")]
    pub built_in: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setting: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub enabled: Option<Option<bool>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<String>,
    #[serde(rename = "readsRisk", default, skip_serializing_if = "Option::is_none")]
    pub reads_risk: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XacmlPoliciesProtocolEndpointsItem {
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
pub struct XacmlPolicies {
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
    pub policies: Option<Vec<XacmlPoliciesPoliciesItem>>,
    #[serde(rename = "applicationPolicies", default, skip_serializing_if = "Option::is_none")]
    pub application_policies: Option<Vec<XacmlPoliciesApplicationPoliciesItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub templates: Option<Vec<XacmlPoliciesTemplatesItem>>,
    #[serde(rename = "serviceOwn", default, skip_serializing_if = "Option::is_none")]
    pub service_own: Option<Vec<XacmlPoliciesServiceOwnItem>>,
    #[serde(rename = "protocolEndpoints", default, skip_serializing_if = "Option::is_none")]
    pub protocol_endpoints: Option<Vec<XacmlPoliciesProtocolEndpointsItem>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum XacmlServiceOwnPolicyKey {
    #[serde(rename = "issuance")]
    Issuance,
    #[serde(rename = "access")]
    Access,
}

/// One policy this service decides its OWN boundaries with. Built in and called
/// at decision time rather than stored, so it is not in the repository — a
/// repository entry of the same name overrides it.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct XacmlServiceOwnPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<XacmlServiceOwnPolicyKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The entry name an override must be given for the PEP to pick it up. It
    /// is what `setting` says, NOT the template id — those are the same word
    /// today and need not be.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The config.js key that names it: `xacml.issuancePolicy` or
    /// `xacml.accessPolicy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setting: Option<String>,
    /// The template the built-in document is built from, and the one an
    /// override should be created from so that the two start identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decides: Option<String>,
    /// Which gate asks it, and from how many sites.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<String>,
    /// Whether a repository entry of that name EXISTS. A separate fact from
    /// `builtIn`: "nobody wrote an override" and "somebody wrote one and
    /// disabled it" are opposite situations that `builtIn` alone cannot tell
    /// apart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<bool>,
    /// The entry's flag, or null when there is no entry.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub enabled: Option<Option<bool>>,
    /// Whether the BUILT-IN document is what is deciding. A fact about the
    /// decision, where `entry` is a fact about the directory.
    #[serde(rename = "builtIn", default, skip_serializing_if = "Option::is_none")]
    pub built_in: Option<bool>,
    /// Whether anything is being evaluated at all. False when an override
    /// exists and is disabled or will not load — neither policy falls back to
    /// the built-in one in that case, because a Disable button that quietly
    /// evaluated something else would be a lie.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    /// Why not, when `ok` is false. Empty otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// One sentence naming what is deciding right now, which is what the
    /// console prints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<String>,
    /// The members the schema does not name, which it allows.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}
