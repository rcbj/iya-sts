// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.js
//
// The fixed numeric bounds of companion/. One leaf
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

class CompanionProperties {
  // companion/companion.js and others
  static MAX_SESSIONS = 2000;
  // companion/companion.js and others
  static SESSION_TTL_MS = 60 * 60 * 1000;
  // companion/demo_kerberos.js
  static MAX_TOKEN_BYTES = 64 * 1024;
  // companion/demo_oid4vc.js
  static KEPT = 5;
  // companion/payroll.js
  static MAX_PENDING = 5;
  // companion/payroll.js
  static PENDING_TTL_MS = 10 * 60 * 1000;
  // companion/payroll.js
  static CLOCK_SKEW_S = 60;
  // companion/pep_app.js
  static SLOW_MAX_MS = 30000;
  // companion/pep_app.js
  static BODY_MAX_BYTES = 8 * 1024 * 1024;
  // companion/pep_app.js
  static HITS_CAP = 2000;
  // companion/pep_app_identity.js
  static JWKS_TTL_MS = 60 * 1000;
  // companion/pep_app_identity.js
  static FETCH_MAX_BYTES = 1024 * 1024;
  // companion/pep_app_identity.js
  static FETCH_TIMEOUT_MS = 10000;
  // companion/agent_lab.js
  static LABS = 16;
  // companion/agent_lab.js
  static LAB_CALLS = 500;
  // companion/agent_lab.js
  static LAB_NAMES = 32;
  // companion/agent_runner.js
  static LAB_RUNS = 200;
  // companion/agent_runner.js
  static LAB_RUN_TTL_MS = 10 * 60 * 1000;
  // companion/agent_tool.js
  static LAB_SPENT = 2000;
  // companion/agent_lab_service.js
  static ASSERTION_LIFE_S = 60;
  // companion/agent_key.js: how long a proof is good, either way
  static PROOF_LIFE_S = 60;
  // companion/agent_issuers.js: how long a person's sign-in is good
  static SIGN_IN_LIFE_S = 60 * 60;
  // companion/agent_issuers.js: codes and tokens of a sign-in
  static LAB_CODES = 100;
  // companion/agent_arrivals.js
  static LAB_ARRIVALS = 1000;
  // companion/agent_assistant.js: turns of the model in one task
  static LAB_TURNS = 8;
  // companion/agent_assistant.js: what it answers of a call's body
  static LAB_CALL_CHARACTERS = 4000;
  // companion/agent_assistant.js: a gateway in front of a gateway takes its
  // time over a first connection
  static AGENT_TIMEOUT_MS = 60 * 1000;
  // companion/agent_services.js
  static LAB_RECORDS = 1000;
  // companion/agent_signals.js
  static LAB_STOPS = 1000;
  // companion/social_idps.js
  static MAP_CAP = 2000;
}
module.exports = CompanionProperties;
