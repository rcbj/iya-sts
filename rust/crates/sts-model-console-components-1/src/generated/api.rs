// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// GENERATED from models/api/ (#1390, #444) by models/lib/rust_lib.mjs.
// Do not edit: change the model and run
// tests/tools/regenerate-model-docs.sh. tests/model_domain.js fails when
// this differs.

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokeredUseValue {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentications: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users: Option<i64>,
    #[serde(rename = "lastUser", default, skip_serializing_if = "Option::is_none")]
    pub last_user: Option<String>,
    #[serde(rename = "lastSeen", default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
}

/// A field required for some choices only: the create refuses without it when
/// `field` holds one of `values` — `*` meaning any value at all, so two fields
/// that go together each name the other — and is otherwise indifferent.
/// `required` is false for such a field.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateFormFieldRequiredWhen {
    pub field: String,
    pub values: Vec<String>,
}

/// One field of a directory object's create (#1132): the name the create takes
/// it under and whether the create refuses without it. A field is required
/// exactly when the create refuses an empty or absent value; every other field
/// is optional.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateFormField {
    pub name: String,
    pub required: bool,
    /// A field required for some choices only: the create refuses without it
    /// when `field` holds one of `values` — `*` meaning any value at all, so
    /// two fields that go together each name the other — and is otherwise
    /// indifferent. `required` is false for such a field.
    #[serde(rename = "requiredWhen", default, skip_serializing_if = "Option::is_none")]
    pub required_when: Option<CreateFormFieldRequiredWhen>,
}

pub type FederationBoxLinks = serde_json::Map<String, serde_json::Value>;

pub type InsideOpenApiDocumentPathsComponents = serde_json::Value;

/// One certificate of the text handed in, as it reads.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectedCertificate {
    /// The PEM block, as it was found in the text.
    pub pem: String,
    pub subject: String,
    pub issuer: String,
    /// The serial number, lower-case hex.
    #[serde(rename = "serialHex")]
    pub serial_hex: String,
    #[serde(rename = "notBefore")]
    pub not_before: String,
    #[serde(rename = "notAfter")]
    pub not_after: String,
    /// Whether basicConstraints says it is a CA.
    pub ca: bool,
    #[serde(rename = "selfIssued")]
    pub self_issued: bool,
    /// The SHA-256 of the DER in the colon form `openssl x509 -fingerprint
    /// -sha256` prints.
    pub fingerprint256: String,
    /// The SHA-256 of the DER, lower-case hex: what `certificate-sha256` binds
    /// and `tls.trustedProxyCertificates` pins.
    pub sha256: String,
    /// The SHA-256 of its SubjectPublicKeyInfo, lower-case hex: what a
    /// certificate sign-in profile's `issuers` names a CA by, and what
    /// `spki-sha256` binds. Empty where the key could not be read.
    #[serde(rename = "spkiSha256")]
    pub spki_sha256: String,
    /// Its subjectKeyIdentifier, lower-case hex, or empty.
    pub ski: String,
    #[serde(rename = "keyUsage")]
    pub key_usage: Vec<String>,
    #[serde(rename = "extendedKeyUsage")]
    pub extended_key_usage: Vec<String>,
    /// Its `urn:uuid:` subjectAltNames: a FIPS 201 card UUID.
    #[serde(rename = "cardUuids")]
    pub card_uuids: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum InspectedCertificatesBindingsItemMethod {
    #[serde(rename = "spki-sha256")]
    SpkiSha256,
    #[serde(rename = "issuer-serial")]
    IssuerSerial,
    #[serde(rename = "issuer-ski")]
    IssuerSki,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectedCertificatesBindingsItem {
    pub method: InspectedCertificatesBindingsItemMethod,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectedCertificates {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificates: Option<Vec<crate::InspectedCertificate>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub issuer: Option<Option<crate::InspectedIssuer>>,
    /// With `bindings: true`, the values of `stsCertificateBinding` the first
    /// certificate is found by: `spki-sha256`, and `issuer-serial` and
    /// `issuer-ski` where its issuer was found. Empty otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bindings: Option<Vec<InspectedCertificatesBindingsItem>>,
}

/// `bundle` (handed in) or `truststore` (a client trust anchor).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum InspectedIssuerFrom {
    #[serde(rename = "bundle")]
    Bundle,
    #[serde(rename = "truststore")]
    Truststore,
}

/// The certificate that issued the first one, or null where none of the others
/// handed in and no client trust anchor verifies its signature.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectedIssuer {
    pub subject: String,
    #[serde(rename = "spkiSha256")]
    pub spki_sha256: String,
    /// `bundle` (handed in) or `truststore` (a client trust anchor).
    pub from: InspectedIssuerFrom,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaskedValueRevealed {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    /// Whether an audit row was written: false for the administrator's own
    /// entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audited: Option<bool>,
    /// Whether the entry is the caller's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own: Option<bool>,
}

pub type NodeSLookNodeId = serde_json::Map<String, serde_json::Value>;

/// A refusal or a failure. The sentence is for a person; no error code is ever
/// in it.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusalFailure {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithApplicationsGrantsLines2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applications: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dangling: Option<i64>,
    #[serde(rename = "selfGrants", default, skip_serializing_if = "Option::is_none")]
    pub self_grants: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unused: Option<i64>,
}

pub type WithAtFamilyKind2 = Vec<crate::WithKeyMembersCounts2>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithAtFamilyKind3 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(rename = "flowLabel", default, skip_serializing_if = "Option::is_none")]
    pub flow_label: Option<String>,
    #[serde(rename = "flowProtocol", default, skip_serializing_if = "Option::is_none")]
    pub flow_protocol: Option<String>,
    #[serde(rename = "flowSpec", default, skip_serializing_if = "Option::is_none")]
    pub flow_spec: Option<String>,
    #[serde(rename = "flowOidc", default, skip_serializing_if = "Option::is_none")]
    pub flow_oidc: Option<String>,
    #[serde(rename = "flowStated", default, skip_serializing_if = "Option::is_none")]
    pub flow_stated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub state: Option<Option<String>>,
    #[serde(rename = "sessionId", default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(rename = "expiresAtMs", default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithClientClientNamePermissionId3 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    #[serde(rename = "clientName", default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(rename = "permissionId", default, skip_serializing_if = "Option::is_none")]
    pub permission_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(rename = "resourceName", default, skip_serializing_if = "Option::is_none")]
    pub resource_name: Option<String>,
    #[serde(rename = "baseUri", default, skip_serializing_if = "Option::is_none")]
    pub base_uri: Option<String>,
    #[serde(rename = "permissionName", default, skip_serializing_if = "Option::is_none")]
    pub permission_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dangling: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<bool>,
}

pub type WithClustersDescriptionMemberOf = Vec<crate::WithKeyMembersGrants>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithClustersDescriptionMemberOf2Counts {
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
pub struct WithClustersDescriptionMemberOf2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clusters: Option<crate::WithClustersDescriptionMemberOf>,
    /// Each application, to its group's key.
    #[serde(rename = "memberOf", default, skip_serializing_if = "Option::is_none")]
    pub member_of: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counts: Option<WithClustersDescriptionMemberOf2Counts>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithDescriptionUsersDescription {
    /// Each name in the answer that is a known person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users: Option<serde_json::Map<String, serde_json::Value>>,
    /// Each name in the answer the registry holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apps: Option<serde_json::Map<String, serde_json::Value>>,
}

pub type WithFieldsProfilesPqModes3 = Vec<crate::WithIdCaProfile2>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdCaProfile2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub profile: Option<Option<String>>,
    #[serde(rename = "profileLabel", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub profile_label: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(rename = "issuerSubject", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub issuer_subject: Option<Option<String>>,
    #[serde(rename = "issuerId", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub issuer_id: Option<Option<String>>,
    #[serde(rename = "selfSigned", default, skip_serializing_if = "Option::is_none")]
    pub self_signed: Option<bool>,
    #[serde(rename = "serialHex", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub serial_hex: Option<Option<String>>,
    #[serde(rename = "keyAlg", default, skip_serializing_if = "Option::is_none")]
    pub key_alg: Option<String>,
    #[serde(rename = "keyAlgLabel", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub key_alg_label: Option<Option<String>>,
    #[serde(rename = "signatureAlg", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub signature_alg: Option<Option<String>>,
    #[serde(rename = "signatureAlgLabel", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub signature_alg_label: Option<Option<String>>,
    #[serde(rename = "pqMode", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub pq_mode: Option<Option<String>>,
    #[serde(rename = "altKeyAlg", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub alt_key_alg: Option<Option<String>>,
    #[serde(rename = "altSigned", default, skip_serializing_if = "Option::is_none")]
    pub alt_signed: Option<bool>,
    #[serde(rename = "notBefore", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_before: Option<Option<String>>,
    #[serde(rename = "notAfter", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub not_after: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub thumbprint: Option<Option<String>>,
    #[serde(rename = "createdAt", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub created_at: Option<Option<sts_model_base::unions::NumberOrString>>,
    #[serde(rename = "hasPrivateKey", default, skip_serializing_if = "Option::is_none")]
    pub has_private_key: Option<bool>,
    #[serde(rename = "hasCsr", default, skip_serializing_if = "Option::is_none")]
    pub has_csr: Option<bool>,
    #[serde(rename = "certificatePem", default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub certificate_pem: Option<Option<String>>,
    #[serde(rename = "csrPem", default, skip_serializing_if = "Option::is_none")]
    pub csr_pem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdLabelCa3 {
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
    pub path_len: Option<Option<f64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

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

pub type WithIdLabelClassical3 = Vec<crate::WithIdLabelCa3>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithIdLabelFamilyItemItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signs: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slow: Option<bool>,
    #[serde(rename = "tlsUsable", default, skip_serializing_if = "Option::is_none")]
    pub tls_usable: Option<bool>,
}

pub type WithIdLabelFamily = Vec<WithIdLabelFamilyItemItem>;

pub type WithKeyMembersCounts = Vec<crate::WithResourceResourceNameBaseUri2>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithKeyMembersCounts2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counts: Option<crate::WithApplicationsGrantsLines2>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithKeyMembersGrants {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<crate::WithPagePagesPerPage4>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<crate::WithKeyMembersCounts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counts: Option<crate::WithApplicationsGrantsLines2>,
}

pub type WithPagePagesPerPage4 = Vec<crate::WithClientClientNamePermissionId3>;

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithResourceResourceNameBaseUri2GrantedToItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithResourceResourceNameBaseUri2 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(rename = "resourceName", default, skip_serializing_if = "Option::is_none")]
    pub resource_name: Option<String>,
    #[serde(rename = "baseUri", default, skip_serializing_if = "Option::is_none")]
    pub base_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "sts_model_base::double_option")]
    pub id: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
    #[serde(rename = "grantedTo", default, skip_serializing_if = "Option::is_none")]
    pub granted_to: Option<Vec<WithResourceResourceNameBaseUri2GrantedToItem>>,
}
