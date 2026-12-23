// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The names this service's own enforcement points put in a request and
//! read out of an obligation: `xacml/xacml_templates.ts`'s attribute
//! tables, a module per table. A row that only re-exports a name of the
//! engine crate's vocabulary is not repeated here.
//!
//! `tests/pdp_vectors.rs` compares [`TABLES`] with Node's tables, so a name
//! that changes there fails here rather than making a condition test an
//! attribute nobody sends.

/// `ISSUANCE_ATTRIBUTE`: what an issuance or access request says of the subject and the object.
pub mod issuance {
    pub const SCOPE_GATED: &str = "urn:sts:xacml:scope-gated";
    pub const AUTHORIZING_ROLE: &str = "urn:sts:xacml:authorizing-role";
    pub const SCOPE_PROTECTED: &str = "urn:sts:xacml:scope-protected";
    pub const SCOPE_DECLARED: &str = "urn:sts:xacml:scope-declared";
    pub const SCOPE_IN_DEFAULTS: &str = "urn:sts:xacml:scope-in-defaults";
    pub const SCOPE_NAMES_PARTY: &str = "urn:sts:xacml:scope-names-party";
    pub const SCOPE_DEVICE_SSO: &str = "urn:sts:xacml:scope-device-sso";
    pub const CLIENT_HAS_DECLARATION: &str =
        "urn:sts:xacml:client-has-declaration";
    pub const CLIENT_NATIVE_SSO: &str = "urn:sts:xacml:client-native-sso";
    pub const SCOPE_DELEGATED: &str = "urn:sts:xacml:scope-delegated";
    pub const SCOPE_GRANTED: &str = "urn:sts:xacml:scope-granted";
    pub const SCOPE_APPLICATION_PERMISSION: &str =
        "urn:sts:xacml:scope-application-permission";
    pub const SCOPE_CONSENTED: &str = "urn:sts:xacml:scope-consented";
    pub const CONSENT_REQUIRED: &str = "urn:sts:xacml:consent-required";
    pub const SCOPE_IN_SUBJECT_TOKEN: &str =
        "urn:sts:xacml:scope-in-subject-token";
    pub const SUBJECT_TOKEN_HAS_SCOPE: &str =
        "urn:sts:xacml:subject-token-has-scope";
    pub const CLIENT_HAS_DETAIL_TYPES: &str =
        "urn:sts:xacml:client-has-detail-types";
    pub const DETAIL_TYPE_REGISTERED: &str =
        "urn:sts:xacml:detail-type-registered";
    pub const SERVER_HAS_DETAIL_TYPES: &str =
        "urn:sts:xacml:server-has-detail-types";
    pub const DETAIL_TYPE_PUBLISHED: &str =
        "urn:sts:xacml:detail-type-published";
    pub const TOKEN_ROLE: &str = "urn:sts:xacml:role-from-token";
    pub const AUTHENTICATED: &str = "urn:sts:xacml:authenticated";
    pub const OWNER: &str = "urn:sts:xacml:resource-owner";
    pub const REQUIRED_ROLE: &str = "urn:sts:xacml:required-role";
    pub const REQUIRED_ALL_ROLE: &str = "urn:sts:xacml:required-all-role";
    pub const OWNER_REQUIRED_ROLE: &str = "urn:sts:xacml:owner-required-role";
    pub const OBJECT_KIND: &str = "urn:sts:xacml:object-kind";
    pub const OBJECT_ID: &str = "urn:sts:xacml:object-id";
    pub const OBJECT_OWNER: &str = "urn:sts:xacml:object-owner";
    pub const OBJECT_PROTECTED: &str = "urn:sts:xacml:object-protected";
    pub const OBJECT_ATTRIBUTE: &str = "urn:sts:xacml:object-attribute";
    pub const SSH_PRINCIPAL: &str = "urn:sts:xacml:ssh-principal";
    pub const SSH_PRINCIPAL_KIND: &str = "urn:sts:xacml:ssh-principal-kind";
    pub const ADMIN_ACTION: &str = "urn:sts:xacml:admin-action";
    pub const OWNER_SUBJECT: &str = "urn:sts:xacml:owner-subject";
    pub const OWNER_IDENTITY: &str = "urn:sts:xacml:owner-identity";
    pub const REPORT_OBJECT_KIND: &str = "urn:sts:xacml:report-object-kind";
    pub const REPORT_SHARED_GROUP: &str = "urn:sts:xacml:report-shared-group";
    pub const REPORT_SOURCE: &str = "urn:sts:xacml:report-source";
    pub const REPORT_ADMIN_SOURCE: &str = "urn:sts:xacml:report-admin-source";
    pub const ACCESS_REQUEST_ID: &str =
        "urn:sts:xacml:authzen:access-request-id";
    pub const ACCESS_REQUEST_REQUESTER: &str =
        "urn:sts:xacml:authzen:request-requester";
    pub const ACCESS_REQUEST_SUBJECT: &str =
        "urn:sts:xacml:authzen:request-subject";
    pub const ACCESS_REQUEST_SUBJECT_TYPE: &str =
        "urn:sts:xacml:authzen:request-subject-type";
    pub const ACCESS_REQUEST_ACTION: &str =
        "urn:sts:xacml:authzen:request-action";
    pub const ACCESS_REQUEST_RESOURCE: &str =
        "urn:sts:xacml:authzen:request-resource";
    pub const ACCESS_REQUEST_RESOURCE_TYPE: &str =
        "urn:sts:xacml:authzen:request-resource-type";
    pub const ACCESS_REQUEST_APPLICATION: &str =
        "urn:sts:xacml:authzen:request-application";
    pub const APPROVER_ELIGIBLE: &str =
        "urn:sts:xacml:authzen:approver-eligible";
    pub const APPROVER_IDENTITY: &str =
        "urn:sts:xacml:authzen:approver-identity";
    pub const APPROVER_DOOR: &str = "urn:sts:xacml:authzen:approver-door";
}

/// `SCOPE_ATTRIBUTE`: the scope question and its obligation.
pub mod scope {
    pub const ACTION: &str = "issue-scope";
    pub const DETAIL_ACTION: &str = "issue-authorization-detail";
    pub const OBLIGATION: &str = "urn:sts:xacml:obligation:scope";
    pub const VERDICT: &str = "urn:sts:xacml:scope-verdict";
    pub const CODE: &str = "urn:sts:xacml:scope-code";
    pub const VERDICTS: [&str; 4] = ["keep", "drop", "refuse", "consent"];
}

/// `TRANSFER_ATTRIBUTE`: the transfer question and its obligation.
pub mod transfer {
    pub const HOLD_ACTION: &str = "hold-session";
    pub const SERVE_ACTION: &str = "serve-request";
    pub const RELEASE_ACTION: &str = "release-attributes";
    pub const OBLIGATION: &str = "urn:sts:xacml:obligation:transfer";
    pub const VERDICT: &str = "urn:sts:xacml:transfer-verdict";
    pub const VERDICTS: [&str; 6] =
        ["hold", "relay", "serve", "refuse", "release", "withhold"];
}

/// `GNAP_RIGHT_ATTRIBUTE`: the question about one GNAP access right.
pub mod gnap_right {
    pub const ACTION: &str = "issue-gnap-right";
    pub const OBLIGATION: &str = "urn:sts:xacml:obligation:gnap-right";
    pub const VERDICT: &str = "urn:sts:xacml:gnap-right-verdict";
    pub const CODE: &str = "urn:sts:xacml:gnap-right-code";
    pub const DROP_ACTION: &str = "urn:sts:xacml:gnap-right-drop-action";
    pub const DROP_LOCATION: &str = "urn:sts:xacml:gnap-right-drop-location";
    pub const DROP_DATATYPE: &str = "urn:sts:xacml:gnap-right-drop-datatype";
    pub const DROP_PRIVILEGE: &str = "urn:sts:xacml:gnap-right-drop-privilege";
    pub const MAX_LIFETIME: &str = "urn:sts:xacml:gnap-right-max-lifetime";
    pub const INTERACTION: &str = "urn:sts:xacml:gnap-right-interaction";
    pub const REQUIRED_ACR: &str = "urn:sts:xacml:gnap-right-acr";
    /// The least demanding first.
    pub const INTERACTIONS: [&str; 3] = ["none", "skippable", "always"];
    /// The least severe first.
    pub const VERDICTS: [&str; 3] = ["keep", "narrow", "refuse"];
}

/// `PASSKEY_ATTRIBUTE`: the passkey question and its obligation.
pub mod passkey {
    pub const REGISTER_ACTION: &str = "register-passkey";
    pub const USE_ACTION: &str = "use-passkey";
    pub const RECOVER_ACTION: &str = "recover-account";
    pub const OBLIGATION: &str = "urn:sts:xacml:obligation:passkey";
    pub const VERDICT: &str = "urn:sts:xacml:passkey-verdict";
    pub const CODE: &str = "urn:sts:xacml:passkey-code";
    pub const REASON: &str = "urn:sts:xacml:passkey-reason";
    pub const VERDICTS: [&str; 2] = ["allow", "refuse"];
    pub const GROUPS: [&str; 11] = [
        "backup-eligible",
        "pin-length",
        "serial",
        "attestation",
        "algorithm",
        "attestation-algorithm",
        "profile-algorithm",
        "enrolment",
        "recovery",
        "upgrade",
        "cred-protect",
    ];
    pub use sts_xacml::builder::vocabulary::{
        PASSKEY_CRED_PROTECT as CRED_PROTECT,
        PASSKEY_CRED_PROTECT_REPORTED as CRED_PROTECT_REPORTED,
    };
}

/// `EXCHANGE_ATTRIBUTE`: the token exchange question and its obligations.
pub mod exchange {
    pub const CHOOSE_ACTION: &str = "choose-exchange-semantics";
    pub const EXCHANGE_ACTION: &str = "exchange-token";
    pub const MAY_ACT_ACTION: &str = "assign-may-act";
    pub const CHOOSE_OBLIGATION: &str =
        "urn:sts:xacml:obligation:exchange-semantics";
    pub const MAY_ACT_OBLIGATION: &str = "urn:sts:xacml:obligation:may-act";
    pub const MAY_ACT_PARTY: &str = "urn:sts:xacml:exchange-may-act-party";
    pub const OBLIGATION: &str = "urn:sts:xacml:obligation:exchange";
    pub const VERDICT: &str = "urn:sts:xacml:exchange-verdict";
    pub const REFUSAL: &str = "urn:sts:xacml:exchange-refusal";
    pub const ENFORCED: &str = "urn:sts:xacml:exchange-enforced";
    pub const CHOSEN: &str = "urn:sts:xacml:exchange-chosen-semantics";
    pub const ISSUED_SEMANTICS: &str =
        "urn:sts:xacml:exchange-issued-semantics";
    pub const AUDIENCE: &str = "urn:sts:xacml:exchange-audience";
    pub const TRUST_REFUSALS: [&str; 5] = [
        "trust-disabled",
        "trust-direction",
        "self-realm",
        "classic-across-realms",
        "tgt-delegation",
    ];
    pub const VERDICTS: [&str; 2] = ["allow", "refuse"];
    pub const SEMANTICS_VALUES: [&str; 2] = ["delegation", "impersonation"];
}

/// `AUTHN_ATTRIBUTE`: how the person signed in, and what a policy asks of it.
pub mod authn {
    pub const AMR: &str = "urn:sts:xacml:amr";
    pub const ACR: &str = "urn:sts:xacml:acr";
    pub const CREDENTIAL_KIND: &str = "urn:sts:xacml:credential-kind";
    pub const OBLIGATION: &str = "urn:sts:xacml:obligation:authentication";
    pub const MECHANISM: &str = "urn:sts:xacml:authn-mechanism";
    pub const ALLOWED_MECHANISM: &str = "urn:sts:xacml:allowed-authn-mechanism";
    pub const MECHANISM_OBLIGATION: &str =
        "urn:sts:xacml:obligation:authn-mechanism";
    pub const MFA_MECHANISM: &str = "urn:sts:xacml:mfa-mechanism";
    pub const ALLOWED_MFA_MECHANISM: &str =
        "urn:sts:xacml:allowed-mfa-mechanism";
    pub const MFA_MECHANISM_OBLIGATION: &str =
        "urn:sts:xacml:obligation:mfa-mechanism";
    pub const CATEGORY: &str = "urn:sts:xacml:authn-category";
    pub const PROVIDER: &str = "urn:sts:xacml:authn-provider";
    pub const EMAIL_VERIFIED: &str = "urn:sts:xacml:email-verified";
    pub const PHISHING_RESISTANCE: &str = "urn:sts:xacml:phishing-resistance";
    pub const REFUSAL: &str = "urn:sts:xacml:authentication-refusal";
    pub const DEVICE_BOUND_SESSION: &str = "urn:sts:xacml:device-bound-session";
    pub const DEVICE_BOUND_REQUIRED: &str =
        "urn:sts:xacml:device-bound-required";
}

/// `DEVICE_ATTRIBUTE`: the device a sign-in came from.
pub mod device {
    pub const RECOGNIZED: &str = "urn:sts:xacml:device-recognized";
    pub const ID: &str = "urn:sts:xacml:device-id";
    pub const VIA: &str = "urn:sts:xacml:device-via";
    pub const OWNER_MATCHES: &str = "urn:sts:xacml:device-owner-matches";
    pub const OWNER_KIND: &str = "urn:sts:xacml:device-owner-kind";
    pub const COMPLIANCE: &str = "urn:sts:xacml:device-compliance";
    pub const ATTESTATION: &str = "urn:sts:xacml:device-attestation";
    pub const STATUS: &str = "urn:sts:xacml:device-status";
    pub const RISK_LEVEL: &str = "urn:sts:xacml:device-risk-level";
    pub const REQUIREMENT: &str = "urn:sts:xacml:device-requirement";
    pub const ADMIN_SURFACE: &str = "urn:sts:xacml:device-admin-surface";
    pub const OBLIGATION: &str = "urn:sts:xacml:obligation:device";
    pub const REFUSAL: &str = "urn:sts:xacml:device-refusal";
}

/// `HARDWARE_TOKEN_ATTRIBUTE`: the attested security key.
pub mod hardware_token {
    pub const ATTESTED: &str = "urn:sts:xacml:hardware-token-attested";
    pub const KEY: &str = "urn:sts:xacml:hardware-token-key";
    pub const VENDOR: &str = "urn:sts:xacml:hardware-token-vendor";
    pub const MODEL: &str = "urn:sts:xacml:hardware-token-model";
    pub const EVIDENCE: &str = "urn:sts:xacml:hardware-token-evidence";
    pub const SMART_CARD: &str = "urn:sts:xacml:hardware-token-smart-card";
    pub const HOLDER_MATCHES: &str =
        "urn:sts:xacml:hardware-token-holder-matches";
    pub const STATUS: &str = "urn:sts:xacml:hardware-token-status";
    pub const PIN_POLICY: &str = "urn:sts:xacml:hardware-token-pin-policy";
    pub const TOUCH_POLICY: &str = "urn:sts:xacml:hardware-token-touch-policy";
    pub const FIRMWARE: &str = "urn:sts:xacml:hardware-token-firmware";
    pub const FORM_FACTOR: &str = "urn:sts:xacml:hardware-token-form-factor";
    pub const FIPS: &str = "urn:sts:xacml:hardware-token-fips";
}

/// `PROTOCOL_ATTRIBUTE`: the protocol families an application declares.
pub mod protocol {
    pub const DECLARED: &str = "urn:sts:xacml:application-declared-protocol";
    pub const FAMILY: &str = "urn:sts:xacml:protocol-family";
    pub const OBLIGATION: &str = "urn:sts:xacml:obligation:protocol";
}

/// `RISK_ATTRIBUTE`: the risk facts and obligations.
pub mod risk {
    pub const LEVEL: &str = "urn:sts:xacml:risk-level";
    pub const SCORE: &str = "urn:sts:xacml:risk-score";
    pub const TLS_ONLY: &str = "urn:sts:xacml:risk-tls-only";
    pub const SIGNAL: &str = "urn:sts:xacml:risk-signal";
    pub const SATISFIED: &str = "urn:sts:xacml:risk-satisfied";
    pub const OBLIGATION: &str = "urn:sts:xacml:obligation:risk";
    pub const ACTION: &str = "urn:sts:xacml:risk-action";
    pub const FACTOR: &str = "urn:sts:xacml:risk-step-up-factor";
    pub const HELD: &str = "urn:sts:xacml:risk-held";
    pub const ALARM_OBLIGATION: &str = "urn:sts:xacml:obligation:risk-alarm";
    pub const POLICY: &str = "urn:sts:xacml:risk-policy";
    pub const REFUSE_UNANSWERABLE: &str = "refuse-unanswerable";
    pub const PREVIOUS_LEVEL: &str = "urn:sts:xacml:risk-previous-level";
}

/// `RISK_RESPONSE`: the reactions a rise in risk asks about.
pub mod risk_response {
    pub const ANNOUNCE: &str = "risk-announce";
    pub const END_SESSIONS: &str = "risk-end-sessions";
    pub const CREDENTIAL_COMPROMISE: &str = "risk-credential-compromise";
    pub const DISABLE: &str = "risk-disable";
    /// Every reaction, in the order Node asks about them.
    pub const ALL: [&str; 4] =
        [ANNOUNCE, END_SESSIONS, CREDENTIAL_COMPROMISE, DISABLE];
}

/// `SIGNAL_ATTRIBUTE`: what a received signal is described with.
pub mod signal {
    pub const EVENT: &str = "urn:sts:xacml:signal-event";
    pub const FAMILY: &str = "urn:sts:xacml:signal-family";
    pub const SURFACE: &str = "urn:sts:xacml:signal-surface";
    pub const LEVEL: &str = "urn:sts:xacml:signal-current-level";
    pub const KIND: &str = "urn:sts:xacml:signal-relationship-kind";
}

/// `SIGNAL_RESPONSE`: the reactions a received signal asks about.
pub mod signal_response {
    pub const END_SESSIONS: &str = "signal-end-sessions";
    pub const END_PARTNER_SESSIONS: &str = "signal-end-partner-sessions";
    pub const BLOCK_RELATIONSHIP: &str = "signal-block-relationship";
    pub const UNBLOCK_RELATIONSHIP: &str = "signal-unblock-relationship";
    pub const END_PERSON_SESSIONS: &str = "signal-end-person-sessions";
    pub const DISABLE_ACCOUNT: &str = "signal-disable-account";
    pub const ENABLE_ACCOUNT: &str = "signal-enable-account";
    pub const SET_DEVICE_COMPLIANCE: &str = "signal-set-device-compliance";
    pub const REVOKE_GRANTS: &str = "signal-revoke-grants";
    /// Every reaction, in the order Node asks about them.
    pub const ALL: [&str; 9] = [
        END_SESSIONS,
        END_PARTNER_SESSIONS,
        BLOCK_RELATIONSHIP,
        UNBLOCK_RELATIONSHIP,
        END_PERSON_SESSIONS,
        DISABLE_ACCOUNT,
        ENABLE_ACCOUNT,
        SET_DEVICE_COMPLIANCE,
        REVOKE_GRANTS,
    ];
}

/// Every row above, as `(table, member, value)`, for the comparison.
pub const TABLES: &[(&str, &str, &str)] = &[
    ("GNAP_RIGHT_ATTRIBUTE", "ACTION", gnap_right::ACTION),
    ("GNAP_RIGHT_ATTRIBUTE", "OBLIGATION", gnap_right::OBLIGATION),
    ("GNAP_RIGHT_ATTRIBUTE", "VERDICT", gnap_right::VERDICT),
    ("GNAP_RIGHT_ATTRIBUTE", "CODE", gnap_right::CODE),
    (
        "GNAP_RIGHT_ATTRIBUTE",
        "DROP_ACTION",
        gnap_right::DROP_ACTION,
    ),
    (
        "GNAP_RIGHT_ATTRIBUTE",
        "DROP_LOCATION",
        gnap_right::DROP_LOCATION,
    ),
    (
        "GNAP_RIGHT_ATTRIBUTE",
        "DROP_DATATYPE",
        gnap_right::DROP_DATATYPE,
    ),
    (
        "GNAP_RIGHT_ATTRIBUTE",
        "DROP_PRIVILEGE",
        gnap_right::DROP_PRIVILEGE,
    ),
    (
        "GNAP_RIGHT_ATTRIBUTE",
        "MAX_LIFETIME",
        gnap_right::MAX_LIFETIME,
    ),
    (
        "GNAP_RIGHT_ATTRIBUTE",
        "INTERACTION",
        gnap_right::INTERACTION,
    ),
    (
        "GNAP_RIGHT_ATTRIBUTE",
        "REQUIRED_ACR",
        gnap_right::REQUIRED_ACR,
    ),
    ("ISSUANCE_ATTRIBUTE", "SCOPE_GATED", issuance::SCOPE_GATED),
    (
        "ISSUANCE_ATTRIBUTE",
        "AUTHORIZING_ROLE",
        issuance::AUTHORIZING_ROLE,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "SCOPE_PROTECTED",
        issuance::SCOPE_PROTECTED,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "SCOPE_DECLARED",
        issuance::SCOPE_DECLARED,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "SCOPE_IN_DEFAULTS",
        issuance::SCOPE_IN_DEFAULTS,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "SCOPE_NAMES_PARTY",
        issuance::SCOPE_NAMES_PARTY,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "SCOPE_DEVICE_SSO",
        issuance::SCOPE_DEVICE_SSO,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "CLIENT_HAS_DECLARATION",
        issuance::CLIENT_HAS_DECLARATION,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "CLIENT_NATIVE_SSO",
        issuance::CLIENT_NATIVE_SSO,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "SCOPE_DELEGATED",
        issuance::SCOPE_DELEGATED,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "SCOPE_GRANTED",
        issuance::SCOPE_GRANTED,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "SCOPE_APPLICATION_PERMISSION",
        issuance::SCOPE_APPLICATION_PERMISSION,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "SCOPE_CONSENTED",
        issuance::SCOPE_CONSENTED,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "CONSENT_REQUIRED",
        issuance::CONSENT_REQUIRED,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "SCOPE_IN_SUBJECT_TOKEN",
        issuance::SCOPE_IN_SUBJECT_TOKEN,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "SUBJECT_TOKEN_HAS_SCOPE",
        issuance::SUBJECT_TOKEN_HAS_SCOPE,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "CLIENT_HAS_DETAIL_TYPES",
        issuance::CLIENT_HAS_DETAIL_TYPES,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "DETAIL_TYPE_REGISTERED",
        issuance::DETAIL_TYPE_REGISTERED,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "SERVER_HAS_DETAIL_TYPES",
        issuance::SERVER_HAS_DETAIL_TYPES,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "DETAIL_TYPE_PUBLISHED",
        issuance::DETAIL_TYPE_PUBLISHED,
    ),
    ("ISSUANCE_ATTRIBUTE", "TOKEN_ROLE", issuance::TOKEN_ROLE),
    (
        "ISSUANCE_ATTRIBUTE",
        "AUTHENTICATED",
        issuance::AUTHENTICATED,
    ),
    ("ISSUANCE_ATTRIBUTE", "OWNER", issuance::OWNER),
    (
        "ISSUANCE_ATTRIBUTE",
        "REQUIRED_ROLE",
        issuance::REQUIRED_ROLE,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "REQUIRED_ALL_ROLE",
        issuance::REQUIRED_ALL_ROLE,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "OWNER_REQUIRED_ROLE",
        issuance::OWNER_REQUIRED_ROLE,
    ),
    ("ISSUANCE_ATTRIBUTE", "OBJECT_KIND", issuance::OBJECT_KIND),
    ("ISSUANCE_ATTRIBUTE", "OBJECT_ID", issuance::OBJECT_ID),
    ("ISSUANCE_ATTRIBUTE", "OBJECT_OWNER", issuance::OBJECT_OWNER),
    (
        "ISSUANCE_ATTRIBUTE",
        "OBJECT_PROTECTED",
        issuance::OBJECT_PROTECTED,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "OBJECT_ATTRIBUTE",
        issuance::OBJECT_ATTRIBUTE,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "SSH_PRINCIPAL",
        issuance::SSH_PRINCIPAL,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "SSH_PRINCIPAL_KIND",
        issuance::SSH_PRINCIPAL_KIND,
    ),
    ("ISSUANCE_ATTRIBUTE", "ADMIN_ACTION", issuance::ADMIN_ACTION),
    (
        "ISSUANCE_ATTRIBUTE",
        "OWNER_SUBJECT",
        issuance::OWNER_SUBJECT,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "OWNER_IDENTITY",
        issuance::OWNER_IDENTITY,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "REPORT_OBJECT_KIND",
        issuance::REPORT_OBJECT_KIND,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "REPORT_SHARED_GROUP",
        issuance::REPORT_SHARED_GROUP,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "REPORT_SOURCE",
        issuance::REPORT_SOURCE,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "REPORT_ADMIN_SOURCE",
        issuance::REPORT_ADMIN_SOURCE,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "ACCESS_REQUEST_ID",
        issuance::ACCESS_REQUEST_ID,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "ACCESS_REQUEST_REQUESTER",
        issuance::ACCESS_REQUEST_REQUESTER,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "ACCESS_REQUEST_SUBJECT",
        issuance::ACCESS_REQUEST_SUBJECT,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "ACCESS_REQUEST_SUBJECT_TYPE",
        issuance::ACCESS_REQUEST_SUBJECT_TYPE,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "ACCESS_REQUEST_ACTION",
        issuance::ACCESS_REQUEST_ACTION,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "ACCESS_REQUEST_RESOURCE",
        issuance::ACCESS_REQUEST_RESOURCE,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "ACCESS_REQUEST_RESOURCE_TYPE",
        issuance::ACCESS_REQUEST_RESOURCE_TYPE,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "ACCESS_REQUEST_APPLICATION",
        issuance::ACCESS_REQUEST_APPLICATION,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "APPROVER_ELIGIBLE",
        issuance::APPROVER_ELIGIBLE,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "APPROVER_IDENTITY",
        issuance::APPROVER_IDENTITY,
    ),
    (
        "ISSUANCE_ATTRIBUTE",
        "APPROVER_DOOR",
        issuance::APPROVER_DOOR,
    ),
    ("SCOPE_ATTRIBUTE", "ACTION", scope::ACTION),
    ("SCOPE_ATTRIBUTE", "DETAIL_ACTION", scope::DETAIL_ACTION),
    ("SCOPE_ATTRIBUTE", "OBLIGATION", scope::OBLIGATION),
    ("SCOPE_ATTRIBUTE", "VERDICT", scope::VERDICT),
    ("SCOPE_ATTRIBUTE", "CODE", scope::CODE),
    ("TRANSFER_ATTRIBUTE", "HOLD_ACTION", transfer::HOLD_ACTION),
    ("TRANSFER_ATTRIBUTE", "SERVE_ACTION", transfer::SERVE_ACTION),
    (
        "TRANSFER_ATTRIBUTE",
        "RELEASE_ACTION",
        transfer::RELEASE_ACTION,
    ),
    ("TRANSFER_ATTRIBUTE", "OBLIGATION", transfer::OBLIGATION),
    ("TRANSFER_ATTRIBUTE", "VERDICT", transfer::VERDICT),
    (
        "PASSKEY_ATTRIBUTE",
        "REGISTER_ACTION",
        passkey::REGISTER_ACTION,
    ),
    ("PASSKEY_ATTRIBUTE", "USE_ACTION", passkey::USE_ACTION),
    (
        "PASSKEY_ATTRIBUTE",
        "RECOVER_ACTION",
        passkey::RECOVER_ACTION,
    ),
    ("PASSKEY_ATTRIBUTE", "OBLIGATION", passkey::OBLIGATION),
    ("PASSKEY_ATTRIBUTE", "VERDICT", passkey::VERDICT),
    ("PASSKEY_ATTRIBUTE", "CODE", passkey::CODE),
    ("PASSKEY_ATTRIBUTE", "REASON", passkey::REASON),
    (
        "EXCHANGE_ATTRIBUTE",
        "CHOOSE_ACTION",
        exchange::CHOOSE_ACTION,
    ),
    (
        "EXCHANGE_ATTRIBUTE",
        "EXCHANGE_ACTION",
        exchange::EXCHANGE_ACTION,
    ),
    (
        "EXCHANGE_ATTRIBUTE",
        "MAY_ACT_ACTION",
        exchange::MAY_ACT_ACTION,
    ),
    (
        "EXCHANGE_ATTRIBUTE",
        "CHOOSE_OBLIGATION",
        exchange::CHOOSE_OBLIGATION,
    ),
    (
        "EXCHANGE_ATTRIBUTE",
        "MAY_ACT_OBLIGATION",
        exchange::MAY_ACT_OBLIGATION,
    ),
    (
        "EXCHANGE_ATTRIBUTE",
        "MAY_ACT_PARTY",
        exchange::MAY_ACT_PARTY,
    ),
    ("EXCHANGE_ATTRIBUTE", "OBLIGATION", exchange::OBLIGATION),
    ("EXCHANGE_ATTRIBUTE", "VERDICT", exchange::VERDICT),
    ("EXCHANGE_ATTRIBUTE", "REFUSAL", exchange::REFUSAL),
    ("EXCHANGE_ATTRIBUTE", "ENFORCED", exchange::ENFORCED),
    ("EXCHANGE_ATTRIBUTE", "CHOSEN", exchange::CHOSEN),
    (
        "EXCHANGE_ATTRIBUTE",
        "ISSUED_SEMANTICS",
        exchange::ISSUED_SEMANTICS,
    ),
    ("EXCHANGE_ATTRIBUTE", "AUDIENCE", exchange::AUDIENCE),
    ("AUTHN_ATTRIBUTE", "AMR", authn::AMR),
    ("AUTHN_ATTRIBUTE", "ACR", authn::ACR),
    ("AUTHN_ATTRIBUTE", "CREDENTIAL_KIND", authn::CREDENTIAL_KIND),
    ("AUTHN_ATTRIBUTE", "OBLIGATION", authn::OBLIGATION),
    ("AUTHN_ATTRIBUTE", "MECHANISM", authn::MECHANISM),
    (
        "AUTHN_ATTRIBUTE",
        "ALLOWED_MECHANISM",
        authn::ALLOWED_MECHANISM,
    ),
    (
        "AUTHN_ATTRIBUTE",
        "MECHANISM_OBLIGATION",
        authn::MECHANISM_OBLIGATION,
    ),
    ("AUTHN_ATTRIBUTE", "MFA_MECHANISM", authn::MFA_MECHANISM),
    (
        "AUTHN_ATTRIBUTE",
        "ALLOWED_MFA_MECHANISM",
        authn::ALLOWED_MFA_MECHANISM,
    ),
    (
        "AUTHN_ATTRIBUTE",
        "MFA_MECHANISM_OBLIGATION",
        authn::MFA_MECHANISM_OBLIGATION,
    ),
    ("AUTHN_ATTRIBUTE", "CATEGORY", authn::CATEGORY),
    ("AUTHN_ATTRIBUTE", "PROVIDER", authn::PROVIDER),
    ("AUTHN_ATTRIBUTE", "EMAIL_VERIFIED", authn::EMAIL_VERIFIED),
    (
        "AUTHN_ATTRIBUTE",
        "PHISHING_RESISTANCE",
        authn::PHISHING_RESISTANCE,
    ),
    ("AUTHN_ATTRIBUTE", "REFUSAL", authn::REFUSAL),
    (
        "AUTHN_ATTRIBUTE",
        "DEVICE_BOUND_SESSION",
        authn::DEVICE_BOUND_SESSION,
    ),
    (
        "AUTHN_ATTRIBUTE",
        "DEVICE_BOUND_REQUIRED",
        authn::DEVICE_BOUND_REQUIRED,
    ),
    ("DEVICE_ATTRIBUTE", "RECOGNIZED", device::RECOGNIZED),
    ("DEVICE_ATTRIBUTE", "ID", device::ID),
    ("DEVICE_ATTRIBUTE", "VIA", device::VIA),
    ("DEVICE_ATTRIBUTE", "OWNER_MATCHES", device::OWNER_MATCHES),
    ("DEVICE_ATTRIBUTE", "OWNER_KIND", device::OWNER_KIND),
    ("DEVICE_ATTRIBUTE", "COMPLIANCE", device::COMPLIANCE),
    ("DEVICE_ATTRIBUTE", "ATTESTATION", device::ATTESTATION),
    ("DEVICE_ATTRIBUTE", "STATUS", device::STATUS),
    ("DEVICE_ATTRIBUTE", "RISK_LEVEL", device::RISK_LEVEL),
    ("DEVICE_ATTRIBUTE", "REQUIREMENT", device::REQUIREMENT),
    ("DEVICE_ATTRIBUTE", "ADMIN_SURFACE", device::ADMIN_SURFACE),
    ("DEVICE_ATTRIBUTE", "OBLIGATION", device::OBLIGATION),
    ("DEVICE_ATTRIBUTE", "REFUSAL", device::REFUSAL),
    (
        "HARDWARE_TOKEN_ATTRIBUTE",
        "ATTESTED",
        hardware_token::ATTESTED,
    ),
    ("HARDWARE_TOKEN_ATTRIBUTE", "KEY", hardware_token::KEY),
    ("HARDWARE_TOKEN_ATTRIBUTE", "VENDOR", hardware_token::VENDOR),
    ("HARDWARE_TOKEN_ATTRIBUTE", "MODEL", hardware_token::MODEL),
    (
        "HARDWARE_TOKEN_ATTRIBUTE",
        "EVIDENCE",
        hardware_token::EVIDENCE,
    ),
    (
        "HARDWARE_TOKEN_ATTRIBUTE",
        "SMART_CARD",
        hardware_token::SMART_CARD,
    ),
    (
        "HARDWARE_TOKEN_ATTRIBUTE",
        "HOLDER_MATCHES",
        hardware_token::HOLDER_MATCHES,
    ),
    ("HARDWARE_TOKEN_ATTRIBUTE", "STATUS", hardware_token::STATUS),
    (
        "HARDWARE_TOKEN_ATTRIBUTE",
        "PIN_POLICY",
        hardware_token::PIN_POLICY,
    ),
    (
        "HARDWARE_TOKEN_ATTRIBUTE",
        "TOUCH_POLICY",
        hardware_token::TOUCH_POLICY,
    ),
    (
        "HARDWARE_TOKEN_ATTRIBUTE",
        "FIRMWARE",
        hardware_token::FIRMWARE,
    ),
    (
        "HARDWARE_TOKEN_ATTRIBUTE",
        "FORM_FACTOR",
        hardware_token::FORM_FACTOR,
    ),
    ("HARDWARE_TOKEN_ATTRIBUTE", "FIPS", hardware_token::FIPS),
    ("PROTOCOL_ATTRIBUTE", "DECLARED", protocol::DECLARED),
    ("PROTOCOL_ATTRIBUTE", "FAMILY", protocol::FAMILY),
    ("PROTOCOL_ATTRIBUTE", "OBLIGATION", protocol::OBLIGATION),
    ("RISK_ATTRIBUTE", "LEVEL", risk::LEVEL),
    ("RISK_ATTRIBUTE", "SCORE", risk::SCORE),
    ("RISK_ATTRIBUTE", "TLS_ONLY", risk::TLS_ONLY),
    ("RISK_ATTRIBUTE", "SIGNAL", risk::SIGNAL),
    ("RISK_ATTRIBUTE", "SATISFIED", risk::SATISFIED),
    ("RISK_ATTRIBUTE", "OBLIGATION", risk::OBLIGATION),
    ("RISK_ATTRIBUTE", "ACTION", risk::ACTION),
    ("RISK_ATTRIBUTE", "FACTOR", risk::FACTOR),
    ("RISK_ATTRIBUTE", "HELD", risk::HELD),
    ("RISK_ATTRIBUTE", "ALARM_OBLIGATION", risk::ALARM_OBLIGATION),
    ("RISK_ATTRIBUTE", "POLICY", risk::POLICY),
    (
        "RISK_ATTRIBUTE",
        "REFUSE_UNANSWERABLE",
        risk::REFUSE_UNANSWERABLE,
    ),
    ("RISK_ATTRIBUTE", "PREVIOUS_LEVEL", risk::PREVIOUS_LEVEL),
    ("RISK_RESPONSE", "ANNOUNCE", risk_response::ANNOUNCE),
    ("RISK_RESPONSE", "END_SESSIONS", risk_response::END_SESSIONS),
    (
        "RISK_RESPONSE",
        "CREDENTIAL_COMPROMISE",
        risk_response::CREDENTIAL_COMPROMISE,
    ),
    ("RISK_RESPONSE", "DISABLE", risk_response::DISABLE),
    ("SIGNAL_ATTRIBUTE", "EVENT", signal::EVENT),
    ("SIGNAL_ATTRIBUTE", "FAMILY", signal::FAMILY),
    ("SIGNAL_ATTRIBUTE", "SURFACE", signal::SURFACE),
    ("SIGNAL_ATTRIBUTE", "LEVEL", signal::LEVEL),
    ("SIGNAL_ATTRIBUTE", "KIND", signal::KIND),
    (
        "SIGNAL_RESPONSE",
        "END_SESSIONS",
        signal_response::END_SESSIONS,
    ),
    (
        "SIGNAL_RESPONSE",
        "END_PARTNER_SESSIONS",
        signal_response::END_PARTNER_SESSIONS,
    ),
    (
        "SIGNAL_RESPONSE",
        "BLOCK_RELATIONSHIP",
        signal_response::BLOCK_RELATIONSHIP,
    ),
    (
        "SIGNAL_RESPONSE",
        "UNBLOCK_RELATIONSHIP",
        signal_response::UNBLOCK_RELATIONSHIP,
    ),
    (
        "SIGNAL_RESPONSE",
        "END_PERSON_SESSIONS",
        signal_response::END_PERSON_SESSIONS,
    ),
    (
        "SIGNAL_RESPONSE",
        "DISABLE_ACCOUNT",
        signal_response::DISABLE_ACCOUNT,
    ),
    (
        "SIGNAL_RESPONSE",
        "ENABLE_ACCOUNT",
        signal_response::ENABLE_ACCOUNT,
    ),
    (
        "SIGNAL_RESPONSE",
        "SET_DEVICE_COMPLIANCE",
        signal_response::SET_DEVICE_COMPLIANCE,
    ),
    (
        "SIGNAL_RESPONSE",
        "REVOKE_GRANTS",
        signal_response::REVOKE_GRANTS,
    ),
];
