// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// ---------------------------------------------------------------------------
// THE FIXED BOUNDS OF CONDITIONAL ACCESS (#1396).
//
// One leaf class, static fields, requiring nothing. A require of it moves
// no route and closes no cycle (rules 1 and 3e). It has no function, so
// it has no Entering/Leaving pair: one would be a debug line nothing calls.
//
// A field here is not a setting (`conditionalAccess.enabled` is a row of
// `common/config.js`) and not an error code (those stay
// `common/error_codes.js`). The attribute identifiers are here because the
// compiler and the context builder must spell them the same way: a policy
// that names one and a request that supplies the other is a comparison
// that never matches and fails open.
// ---------------------------------------------------------------------------

/**
 * The fixed bounds of conditional access. Not settings, and not error
 * codes.
 */
class ConditionalAccessProperties {
  // How many decision rows one realm keeps. The cap is applied at the
  // insert. Nothing sweeps them.
  static readonly HISTORY_CAP = 200;

  // The export document's version. A later one is refused rather than
  // guessed.
  static readonly EXPORT_VERSION = 1;

  // Minutes in a day. A window whose start and end are the same minute
  // covers every one of them.
  static readonly MINUTES_IN_DAY = 1440;

  // Signal types remembered for one subject. A bound at the insert, not
  // a sweep.
  static readonly SIGNAL_CAP = 32;

  // Issuance kinds a browser can be sent back through for a step-up.
  // The same four `common/issuance_gate.js` calls browser kinds. Copied
  // rather than required: this file stays a leaf, and the gate is a leaf
  // the Kerberos modules load.
  static readonly BROWSER_KINDS = [
    'start-session', 'issue-authorization-code',
    'issue-saml-assertion', 'issue-wsfed-token'
  ];

  // XACML categories the request uses. Spelt here so a compiler and a
  // context cannot drift onto the 3.0 subject category, which matches
  // nothing this PDP files under the 1.0 subject category.
  static readonly SUBJECT_CATEGORY =
    'urn:oasis:names:tc:xacml:1.0:subject-category:access-subject';

  static readonly RESOURCE_CATEGORY =
    'urn:oasis:names:tc:xacml:3.0:attribute-category:resource';

  static readonly ACTION_CATEGORY =
    'urn:oasis:names:tc:xacml:3.0:attribute-category:action';

  static readonly ENVIRONMENT_CATEGORY =
    'urn:oasis:names:tc:xacml:3.0:attribute-category:environment';

  static readonly SUBJECT_ID =
    'urn:oasis:names:tc:xacml:1.0:subject:subject-id';

  static readonly RESOURCE_ID =
    'urn:oasis:names:tc:xacml:1.0:resource:resource-id';

  static readonly ACTION_ID =
    'urn:oasis:names:tc:xacml:1.0:action:action-id';

  static readonly TYPE_STRING =
    'http://www.w3.org/2001/XMLSchema#string';

  static readonly TYPE_BOOLEAN =
    'http://www.w3.org/2001/XMLSchema#boolean';

  static readonly TYPE_INTEGER =
    'http://www.w3.org/2001/XMLSchema#integer';

  static readonly TYPE_DOUBLE =
    'http://www.w3.org/2001/XMLSchema#double';

  static readonly FUNCTION_1 =
    'urn:oasis:names:tc:xacml:1.0:function:';

  static readonly FUNCTION_3 =
    'urn:oasis:names:tc:xacml:3.0:function:';

  static readonly FIRST_APPLICABLE =
    'urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:' +
    'first-applicable';

  // The set of enforcing documents. deny-overrides stops at the first
  // Deny, which is the priority order the documents are already in.
  static readonly DENY_OVERRIDES =
    'urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:' +
    'deny-overrides';

  static readonly MISSING_ATTRIBUTE =
    'urn:oasis:names:tc:xacml:1.0:status:missing-attribute';

  // The PDP's own clock. A policy date is compared to this, and the
  // lexical form the PDP supplies carries a timezone.
  static readonly CURRENT_DATE =
    'urn:oasis:names:tc:xacml:1.0:environment:current-date';

  static readonly TYPE_DATE =
    'http://www.w3.org/2001/XMLSchema#date';

  // The attribute vocabulary. A zone's clock is three attributes whose
  // id ends in the zone with `/` written as `_`, so the compiler and
  // the context name the same attribute.
  static readonly ATTR_KIND = 'urn:sts:ca:subject:kind';

  static readonly ATTR_GROUP = 'urn:sts:ca:subject:group';

  static readonly ATTR_ROLE = 'urn:sts:ca:subject:role';

  static readonly ATTR_ATTRIBUTE = 'urn:sts:ca:subject:attribute';

  static readonly ATTR_APPLICATION = 'urn:sts:ca:application:id';

  static readonly ATTR_CLASSIFICATION =
    'urn:sts:ca:application:classification';

  static readonly ATTR_SENSITIVITY =
    'urn:sts:ca:application:sensitivity';

  static readonly ATTR_RESOURCE = 'urn:sts:ca:resource:id';

  static readonly ATTR_AUDIENCE = 'urn:sts:ca:audience';

  static readonly ATTR_SCOPE = 'urn:sts:ca:scope';

  static readonly ATTR_PROTOCOL = 'urn:sts:ca:protocol';

  static readonly ATTR_FLOW = 'urn:sts:ca:flow';

  static readonly ATTR_OPERATION = 'urn:sts:ca:operation';

  static readonly ATTR_INTERACTIVE = 'urn:sts:ca:interactive';

  static readonly ATTR_RISK_SCORE = 'urn:sts:ca:risk:score';

  static readonly ATTR_RISK_LEVEL = 'urn:sts:ca:risk:level';

  static readonly ATTR_RISK_USER = 'urn:sts:ca:risk:user';

  static readonly ATTR_RISK_INDICATOR = 'urn:sts:ca:risk:indicator';

  static readonly ATTR_RISK_CRITICAL =
    'urn:sts:ca:risk:indicator:critical';

  static readonly ATTR_AMR = 'urn:sts:ca:amr';

  static readonly ATTR_ACR = 'urn:sts:ca:acr';

  static readonly ATTR_MFA_PERFORMED = 'urn:sts:ca:mfa:performed';

  static readonly ATTR_MFA_ORIGIN = 'urn:sts:ca:mfa:origin';

  static readonly ATTR_FRESHNESS = 'urn:sts:ca:freshness';

  static readonly ATTR_NETWORK_NAME = 'urn:sts:ca:network:name';

  static readonly ATTR_NETWORK_COUNTRY = 'urn:sts:ca:network:country';

  static readonly ATTR_DEVICE_REGISTERED =
    'urn:sts:ca:device:registered';

  static readonly ATTR_DEVICE_COMPLIANT =
    'urn:sts:ca:device:compliant';

  static readonly ATTR_DEVICE_PLATFORM = 'urn:sts:ca:device:platform';

  static readonly ATTR_FEDERATED = 'urn:sts:ca:federation:federated';

  static readonly ATTR_IDP = 'urn:sts:ca:federation:idp';

  static readonly ATTR_DELEGATED = 'urn:sts:ca:delegation:delegated';

  static readonly ATTR_ACTOR = 'urn:sts:ca:delegation:actor';

  static readonly ATTR_SESSION_AGE = 'urn:sts:ca:session:age';

  static readonly ATTR_SIGNAL = 'urn:sts:ca:signal:type';

  static readonly ATTR_TIME_MINUTES = 'urn:sts:ca:time:minutes:';

  static readonly ATTR_TIME_DOW = 'urn:sts:ca:time:dow:';

  static readonly ATTR_TIME_DATE = 'urn:sts:ca:time:date:';

  // Present for every condition type, including a missing one. The
  // value attribute is omitted when the signal is missing; this one
  // is how the policy tells missing from false without a throw.
  static readonly ATTR_AVAILABILITY = 'urn:sts:ca:availability:';

  static readonly ATTR_TIME_AVAILABLE = 'urn:sts:ca:time:available:';

  static readonly ATTR_CAN_STEP_UP = 'urn:sts:ca:can-step-up';

  static readonly ATTR_SIGNAL_STORE = 'urn:sts:ca:signal:store';

  static readonly OBLIGATION = 'urn:sts:ca:obligation';

  static readonly ADVICE = 'urn:sts:ca:advice';

  static readonly ATTR_OUTCOME = 'urn:sts:ca:outcome:action';

  static readonly ATTR_CODE = 'urn:sts:ca:outcome:code';

  static readonly ATTR_FACTOR = 'urn:sts:ca:outcome:factor';

  // Not ATTR_ACR. That one is the request's authentication context.
  // An obligation that reused it would be read back as the request.
  static readonly ATTR_OUTCOME_ACR = 'urn:sts:ca:outcome:acr';

  static readonly ATTR_MAX_LIFE =
    'urn:sts:ca:outcome:max-lifetime-seconds';

  static readonly ATTR_MAX_AGE = 'urn:sts:ca:outcome:max-age-seconds';

  static readonly ATTR_SCOPES = 'urn:sts:ca:outcome:scope';

  // An empty scope list is a real cap. No assignment would look the
  // same, so a matched restriction says the list was present.
  static readonly ATTR_SCOPES_PRESENT =
    'urn:sts:ca:outcome:scopes-present';

  static readonly ATTR_MODE = 'urn:sts:ca:outcome:mode';
}

export = ConditionalAccessProperties;
