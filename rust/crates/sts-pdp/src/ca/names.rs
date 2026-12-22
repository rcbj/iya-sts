// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The attributes conditional access gives the engine and reads back, and
//! its fixed numbers (`conditional-access/properties.ts`).

pub const ATTR_KIND: &str = "urn:sts:ca:subject:kind";
pub const ATTR_GROUP: &str = "urn:sts:ca:subject:group";
pub const ATTR_ROLE: &str = "urn:sts:ca:subject:role";
pub const ATTR_ATTRIBUTE: &str = "urn:sts:ca:subject:attribute";
pub const ATTR_APPLICATION: &str = "urn:sts:ca:application:id";
pub const ATTR_CLASSIFICATION: &str = "urn:sts:ca:application:classification";
pub const ATTR_SENSITIVITY: &str = "urn:sts:ca:application:sensitivity";
pub const ATTR_RESOURCE: &str = "urn:sts:ca:resource:id";
pub const ATTR_AUDIENCE: &str = "urn:sts:ca:audience";
pub const ATTR_SCOPE: &str = "urn:sts:ca:scope";
pub const ATTR_PROTOCOL: &str = "urn:sts:ca:protocol";
pub const ATTR_FLOW: &str = "urn:sts:ca:flow";
pub const ATTR_OPERATION: &str = "urn:sts:ca:operation";
pub const ATTR_INTERACTIVE: &str = "urn:sts:ca:interactive";
pub const ATTR_RISK_SCORE: &str = "urn:sts:ca:risk:score";
pub const ATTR_RISK_LEVEL: &str = "urn:sts:ca:risk:level";
pub const ATTR_RISK_USER: &str = "urn:sts:ca:risk:user";
pub const ATTR_RISK_INDICATOR: &str = "urn:sts:ca:risk:indicator";
pub const ATTR_RISK_CRITICAL: &str = "urn:sts:ca:risk:indicator:critical";
pub const ATTR_AMR: &str = "urn:sts:ca:amr";
pub const ATTR_ACR: &str = "urn:sts:ca:acr";
pub const ATTR_MFA_PERFORMED: &str = "urn:sts:ca:mfa:performed";
pub const ATTR_MFA_ORIGIN: &str = "urn:sts:ca:mfa:origin";
pub const ATTR_FRESHNESS: &str = "urn:sts:ca:freshness";
pub const ATTR_NETWORK_NAME: &str = "urn:sts:ca:network:name";
pub const ATTR_NETWORK_COUNTRY: &str = "urn:sts:ca:network:country";
pub const ATTR_DEVICE_REGISTERED: &str = "urn:sts:ca:device:registered";
pub const ATTR_DEVICE_COMPLIANT: &str = "urn:sts:ca:device:compliant";
pub const ATTR_DEVICE_PLATFORM: &str = "urn:sts:ca:device:platform";
pub const ATTR_FEDERATED: &str = "urn:sts:ca:federation:federated";
pub const ATTR_IDP: &str = "urn:sts:ca:federation:idp";
pub const ATTR_DELEGATED: &str = "urn:sts:ca:delegation:delegated";
pub const ATTR_ACTOR: &str = "urn:sts:ca:delegation:actor";
pub const ATTR_SESSION_AGE: &str = "urn:sts:ca:session:age";
pub const ATTR_SIGNAL: &str = "urn:sts:ca:signal:type";
pub const ATTR_TIME_MINUTES: &str = "urn:sts:ca:time:minutes:";
pub const ATTR_TIME_DOW: &str = "urn:sts:ca:time:dow:";
pub const ATTR_TIME_DATE: &str = "urn:sts:ca:time:date:";
pub const ATTR_AVAILABILITY: &str = "urn:sts:ca:availability:";
pub const ATTR_TIME_AVAILABLE: &str = "urn:sts:ca:time:available:";
pub const ATTR_CAN_STEP_UP: &str = "urn:sts:ca:can-step-up";
pub const ATTR_SIGNAL_STORE: &str = "urn:sts:ca:signal:store";
pub const OBLIGATION: &str = "urn:sts:ca:obligation";
pub const ADVICE: &str = "urn:sts:ca:advice";
pub const ATTR_OUTCOME: &str = "urn:sts:ca:outcome:action";
pub const ATTR_CODE: &str = "urn:sts:ca:outcome:code";
pub const ATTR_FACTOR: &str = "urn:sts:ca:outcome:factor";
pub const ATTR_OUTCOME_ACR: &str = "urn:sts:ca:outcome:acr";
pub const ATTR_MAX_LIFE: &str = "urn:sts:ca:outcome:max-lifetime-seconds";
pub const ATTR_MAX_AGE: &str = "urn:sts:ca:outcome:max-age-seconds";
pub const ATTR_SCOPES: &str = "urn:sts:ca:outcome:scope";
pub const ATTR_SCOPES_PRESENT: &str = "urn:sts:ca:outcome:scopes-present";
pub const ATTR_MODE: &str = "urn:sts:ca:outcome:mode";

/// Decisions kept per realm, and for how long.
pub const HISTORY_CAP: usize = 200;
pub const HISTORY_RETENTION_DAYS: i64 = 30;
/// How often [`super::service::CaService::sweep`] is due.
pub const SWEEP_EVERY_MS: u64 = 300_000;
/// How long a lifted cap's marker is kept, so a late copy of the cap does
/// not bring it back.
pub const CLEARED_KEPT_MS: i64 = 86_400_000;
/// Compiled documents kept, by revision.
pub const COMPILED_CAP: usize = 512;
pub const EXPORT_VERSION: f64 = 1.0;
/// Signal types kept for a person.
pub const SIGNAL_CAP: usize = 32;
/// The cell operation a signal about another cell's person goes by.
pub const SIGNAL_OP: &str = "conditional-access-signal";
/// The issuances a person at a browser waits for, where stepping up can be
/// asked of them.
pub const BROWSER_KINDS: [&str; 4] = [
    "start-session",
    "issue-authorization-code",
    "issue-saml-assertion",
    "issue-wsfed-token",
];
