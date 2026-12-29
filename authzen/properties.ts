// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of authzen/. One leaf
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

class AuthzenProperties {
  // authzen/authzen_access_request.ts
  static readonly MAX_MINE = 50;
  // authzen/authzen_access_request.ts
  static readonly MAX_URL = 2048;
  // authzen/authzen_access_request.ts
  static readonly CATALOG_PAGE = 20;
  // authzen/authzen_access_request.ts
  static readonly CATALOG_PAGE_MAX = 50;
  // authzen/authzen_access_request.ts
  static readonly RETENTION_S = 86400;
  // authzen/authzen_access_request.ts
  static readonly SKEW_S = 30;
  // authzen/authzen_access_request.ts
  static readonly MAX_ID = 128;
  // authzen/authzen_access_request.ts
  static readonly MAX_TEXT = 1024;
  // authzen/authzen_access_request.ts
  static readonly MAX_LIST = 32;
  // authzen/authzen_access_request.ts
  static readonly MAX_MAILED = 50;
  // authzen/authzen_access_request.ts and others
  static readonly MAX_CALLBACKS = 8;
  // authzen/authzen_access_request.ts
  static readonly JOB_EVERY_MS = 60000;
  // authzen/authzen_access_request.ts
  static readonly BACKOFF_CAP_S = 86400;
  // authzen/authzen_access_request.ts
  static readonly INFLIGHT_MIN_S = 120;
  // authzen/authzen_admin.ts
  static readonly MAX_REQUESTS = 200;
  // authzen/authzen_admin.ts
  static readonly MAX_MEMBERS = 200;
  // authzen/authzen_admin.ts
  static readonly MAX_SCOPE = 64;
  // authzen/authzen_admin.ts
  static readonly MAX_PEP_GRANT = 200;
  // authzen/authzen_caller.ts
  static readonly EDGE_MAX_MEMBERS = 500;
  // authzen/authzen_caller.ts
  static readonly EDGE_MAX_CERTIFICATES = 64;
  // authzen/authzen_model.ts
  static readonly MAX_QUOTED = 64;
  // authzen_access_request.ts: how long past the task's last possible
  // moment its one decision claim outlives it (#1590), seconds.
  static readonly DECISION_CLAIM_SLACK_S = 3600;
  // authzen_access_request.ts: the longest an actor assertion may live,
  // exp - iat, seconds, and its longest compact form, characters (#2022).
  static readonly ASSERTION_MAX_LIFETIME_S = 600;
  static readonly ASSERTION_MAX_CHARS = 16384;
  // authzen_access_request.ts: how long after a request finished the job
  // still sends its Shared Signals event (#2022), seconds.
  static readonly SIGNAL_WINDOW_S = 3600;
  // ext_authz_rules.ts: the longest path pattern, characters and segments,
  // and the most rules one application has (#3257).
  static readonly EXT_AUTHZ_MAX_PATTERN = 512;
  static readonly EXT_AUTHZ_MAX_SEGMENTS = 33;
  static readonly EXT_AUTHZ_MAX_RULES = 200;
  // ext_authz_request.ts: the longest path and the deepest body.
  static readonly EXT_AUTHZ_MAX_PATH = 4096;
  static readonly EXT_AUTHZ_MAX_DEPTH = 64;
  // ext_authz_token.ts: how long past its last use a claim is held, seconds.
  static readonly EXT_AUTHZ_CLAIM_SLACK_S = 60;
  // The claims that make an approved call once: the service's, which uses the
  // approval up (authzen.ts), and that of a gateway asking by external
  // authorization (ext_authz.ts, authzen.ts), which does not.
  static readonly APPROVED_CALL_SCOPE = 'authzen-approved-call';
  static readonly GATEWAY_CALL_SCOPE = 'ext-authz-approved-call';
}
export = AuthzenProperties;
