// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of authn/. One leaf
// class, static fields, requiring nothing, so a require of it
// moves no route and closes no cycle. It has no function, so
// it has no Entering/Leaving pair: one would be a debug line
// nothing calls.
//
// A field is a number the source used to spell at the use. It
// is not a setting (those stay rows of common/config.js) and
// not an error code (those stay common/error_codes.js).
// 0, 1, -1 and a numeric radix stay at the use. The module that
// published a name keeps publishing it, assigned from here.
//

class AuthnProperties {
  // authn/account_sets.ts
  static readonly TICKET_TTL_MS = 2 * 60 * 1000;
  // authn/account_sets.ts
  static readonly MERGE_MEMORY = 40;
  // authn/account_sets.ts
  static readonly SWEEP_SLICE_MS = 25;
  // authn/account_sets.ts
  static readonly SWEEP_RUN_BUDGET_MS = 1000;
  // authn/account_sets.ts
  static readonly SWEEP_BATCH_SETS = 64;
  // authn/account_sets.ts
  static readonly SWEEP_RUN_WALL_MS = 20 * 1000;
  // authn/authn.ts
  static readonly SESSION_TTL_MS = 60 * 60 * 1000;
  // authn/authn.ts
  static readonly AUTHN_TTL_MS = 10 * 60 * 1000;
  // authn/authn.ts
  static readonly MFA_TTL_MS = 5 * 60 * 1000;
  // authn/authn.ts
  static readonly SESSION_SWEEP_SLICE = 500;
  // authn/authn.ts
  static readonly SESSION_END_CLAIM_TTL_MS = 60 * 60 * 1000;
  // authn/authn.ts
  static readonly SESSION_END_CLAIM_ATTEMPTS = 3;
  // authn/authn.ts
  static readonly SESSION_END_CLAIM_RETRY_MS = 250;
  // authn/authn.ts
  static readonly MAX_SESSION_EVENTS = 20;
  // authn/authn.ts
  static readonly ACCOUNT_SESSION_READS_AT_ONCE = 4;
  // authn/device_bound_sessions.ts
  static readonly CHALLENGE_GRACE_S = 120;
  // authn/email_factor.ts
  static readonly WAIT_REFRESH_S = 4;
  // authn/email_factor.ts
  static readonly CLAIM_SKEW_MS = 60 * 1000;
  // authn/session_window.ts
  static readonly NEGATIVE_CAP = 1024;
  // authn/session_window.ts
  static readonly NEGATIVE_MS = 60000;
  // authn/session_window.ts
  static readonly PAGE = 200;
  // authn/session_window.ts
  static readonly COUNT_FRESH_MS = 10000;
  // authn/session_window.ts
  static readonly COUNT_MARGIN_MIN = 1000;
  // authn/session_window.ts
  static readonly COUNT_MARGIN_SHARE = 0.01;
  // authn/webauthn.js
  static readonly MAX_DEPTH = 24;
  // authn/webauthn.js
  static readonly COSE_KTY_AKP = 7;
  // authn/webauthn.js
  static readonly MAX_CREDENTIAL_ID_BYTES = 1023;
  // authn/webauthn_attestation.ts
  static readonly KM_PURPOSE_SIGN = 2;
  // authn/webauthn_attestation.ts
  static readonly SAFETYNET_WINDOW_MS = 60 * 1000;
  // authn/webauthn_ceremonies.ts
  static readonly MAX_DURATION_MS = 24 * 60 * 60 * 1000;

  /**
   * How long before a moved session whose risk could not be read is
   * assessed again.
   */
  static readonly DRIFT_RETRY_MS = 30000;
}
export = AuthnProperties;
