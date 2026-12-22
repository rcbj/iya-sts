// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// GENERATED from models/api/ (#1390, #444) by models/lib/rust_lib.mjs.
// Do not edit: change the model and run
// tests/tools/regenerate-model-docs.sh. tests/model_domain.js fails when
// this differs.

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithFieldsProfilesPqModes4SignatureAlgorithmsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weak: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithFieldsProfilesPqModes4EverySignatureAlgorithmItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weak: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithFieldsProfilesPqModes4KeyUsageBitsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithFieldsProfilesPqModes4ExtendedKeyUsagesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithFieldsProfilesPqModes4NetscapeTypesItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithFieldsProfilesPqModes4DnFieldsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithFieldsProfilesPqModes4 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profiles: Option<sts_model_console_components_1::WithIdLabelClassical3>,
    #[serde(rename = "pqModes", default, skip_serializing_if = "Option::is_none")]
    pub pq_modes: Option<sts_model_console_components_1::WithIdLabelClassical2>,
    #[serde(rename = "pqMode", default, skip_serializing_if = "Option::is_none")]
    pub pq_mode: Option<String>,
    #[serde(rename = "keyAlgorithms", default, skip_serializing_if = "Option::is_none")]
    pub key_algorithms: Option<sts_model_console_components_1::WithIdLabelFamily>,
    #[serde(rename = "alternativeKeyAlgorithms", default, skip_serializing_if = "Option::is_none")]
    pub alternative_key_algorithms: Option<sts_model_console_components_1::WithIdLabelFamily>,
    #[serde(rename = "signatureAlgorithms", default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithms: Option<Vec<WithFieldsProfilesPqModes4SignatureAlgorithmsItem>>,
    #[serde(rename = "everyKeyAlgorithm", default, skip_serializing_if = "Option::is_none")]
    pub every_key_algorithm: Option<sts_model_console_components_1::WithIdLabelFamily>,
    #[serde(rename = "everySignatureAlgorithm", default, skip_serializing_if = "Option::is_none")]
    pub every_signature_algorithm: Option<Vec<WithFieldsProfilesPqModes4EverySignatureAlgorithmItem>>,
    #[serde(rename = "signaturesByKey", default, skip_serializing_if = "Option::is_none")]
    pub signatures_by_key: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(rename = "signerLabel", default, skip_serializing_if = "Option::is_none")]
    pub signer_label: Option<String>,
    #[serde(rename = "keystoreFormats", default, skip_serializing_if = "Option::is_none")]
    pub keystore_formats: Option<Vec<String>>,
    #[serde(rename = "keyUsageBits", default, skip_serializing_if = "Option::is_none")]
    pub key_usage_bits: Option<Vec<WithFieldsProfilesPqModes4KeyUsageBitsItem>>,
    #[serde(rename = "extendedKeyUsages", default, skip_serializing_if = "Option::is_none")]
    pub extended_key_usages: Option<Vec<WithFieldsProfilesPqModes4ExtendedKeyUsagesItem>>,
    #[serde(rename = "netscapeTypes", default, skip_serializing_if = "Option::is_none")]
    pub netscape_types: Option<Vec<WithFieldsProfilesPqModes4NetscapeTypesItem>>,
    #[serde(rename = "accessMethods", default, skip_serializing_if = "Option::is_none")]
    pub access_methods: Option<Vec<String>>,
    #[serde(rename = "dnFields", default, skip_serializing_if = "Option::is_none")]
    pub dn_fields: Option<Vec<WithFieldsProfilesPqModes4DnFieldsItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuers: Option<crate::WithIdLabelSubject>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub objects: Option<sts_model_console_components_1::WithFieldsProfilesPqModes3>,
    #[serde(rename = "maxObjects", default, skip_serializing_if = "Option::is_none")]
    pub max_objects: Option<i64>,
    #[serde(rename = "slowFamilies", default, skip_serializing_if = "Option::is_none")]
    pub slow_families: Option<Vec<String>>,
    /// The certificate form, by field name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<serde_json::Map<String, serde_json::Value>>,
}

pub type WithIdFromTo2 = serde_json::Map<String, serde_json::Value>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdFromTo6AuthenticationsItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<f64>,
    #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none")]
    pub last_at: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdFromTo6 {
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocols: Option<Vec<String>>,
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
    pub acts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<i64>,
    #[serde(rename = "firstAt", default, skip_serializing_if = "Option::is_none")]
    pub first_at: Option<f64>,
    #[serde(rename = "lastAt", default, skip_serializing_if = "Option::is_none")]
    pub last_at: Option<f64>,
    #[serde(rename = "authorizedBy", default, skip_serializing_if = "Option::is_none")]
    pub authorized_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed: Option<crate::WithOkMessageErrors63>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub produced: Option<crate::WithOkMessageErrors63>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanism: Option<String>,
    #[serde(rename = "setOn", default, skip_serializing_if = "Option::is_none")]
    pub set_on: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<bool>,
    #[serde(rename = "consumedFold", default, skip_serializing_if = "Option::is_none")]
    pub consumed_fold: Option<crate::WithIdFromTo2>,
    #[serde(rename = "producedFold", default, skip_serializing_if = "Option::is_none")]
    pub produced_fold: Option<crate::WithIdFromTo2>,
    #[serde(rename = "permissionId", default, skip_serializing_if = "Option::is_none")]
    pub permission_id: Option<String>,
    #[serde(rename = "permissionName", default, skip_serializing_if = "Option::is_none")]
    pub permission_name: Option<String>,
    #[serde(rename = "baseUri", default, skip_serializing_if = "Option::is_none")]
    pub base_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentications: Option<Vec<WithIdFromTo6AuthenticationsItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    #[serde(rename = "audienceRegistered", default, skip_serializing_if = "Option::is_none")]
    pub audience_registered: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdKindRealmRealm {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "isDefault", default, skip_serializing_if = "Option::is_none")]
    pub is_default: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdKindRealmRoles {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intermediary: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdKindRealm {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realm: Option<WithIdKindRealmRealm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<WithIdKindRealmRoles>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<i64>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposes: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dangling: Option<i64>,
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
}

pub type WithIdLabelCa2 = Vec<crate::WithSeqOriginAt4>;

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

pub type WithIdentifierNameBaseUri = Vec<crate::WithNameDescriptionId>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdentifierNameBaseUri2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(rename = "baseUri", default, skip_serializing_if = "Option::is_none")]
    pub base_uri: Option<String>,
    #[serde(rename = "rawBaseUri", default, skip_serializing_if = "Option::is_none")]
    pub raw_base_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<crate::WithIdentifierNameBaseUri>,
    #[serde(rename = "grantsHeld", default, skip_serializing_if = "Option::is_none")]
    pub grants_held: Option<i64>,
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
pub struct WithNameDescriptionIdGrantedToItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithNameDescriptionId {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub id: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
    #[serde(rename = "grantedTo", default, skip_serializing_if = "Option::is_none")]
    pub granted_to: Option<Vec<WithNameDescriptionIdGrantedToItem>>,
}

pub type WithOkMessageErrors63 = Vec<crate::WithKindCountIdentifiers>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSeqOriginAt4Initial {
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
pub struct WithSeqOriginAt4Intermediary {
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
pub struct WithSeqOriginAt4Target {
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
pub struct WithSeqOriginAt4ConsumedItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSeqOriginAt4ProducedItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithSeqOriginAt4 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub origin: Option<Option<String>>,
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
    pub initial: Option<WithSeqOriginAt4Initial>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intermediary: Option<WithSeqOriginAt4Intermediary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<WithSeqOriginAt4Target>,
    #[serde(rename = "authorizedBy", default, skip_serializing_if = "Option::is_none")]
    pub authorized_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed: Option<Vec<WithSeqOriginAt4ConsumedItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub produced: Option<Vec<WithSeqOriginAt4ProducedItem>>,
    #[serde(rename = "sessionId", default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(rename = "chainKey", default, skip_serializing_if = "Option::is_none")]
    pub chain_key: Option<String>,
}
