// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of portal/. One leaf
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

class PortalProperties {
  // portal/account_overview.ts
  static readonly SCAN_LIMIT = 1000;
  // portal/portal_claim_sources.ts
  static readonly BINDING_MAX_AGE_S = 600;
  // portal/portal_consents.ts and others
  static readonly PER_PAGE = 20;
  // portal/portal_agent_delegations.ts: how many of a person's delegations
  // may be active or suspended at once, granted on the portal.
  static readonly DELEGATIONS_MAX = 100;
  // portal/portal_delegate.ts
  static readonly SEARCH_MIN = 3;
  // portal/portal_device.ts
  static readonly WRONG_CODE_LIMIT = 5;
  // portal/portal_device.ts
  static readonly WRONG_CODE_WINDOW_MS = 10 * 60 * 1000;
  // portal/portal_device.ts
  static readonly WRONG_CODE_SESSIONS = 10000;
  // portal/portal_device.ts, portal/portal_ciba.ts: the Retry-After of an
  // answer the shared store could not be asked about (STS-OAUTH-1033)
  static readonly ANSWER_RETRY_AFTER_S = 5;
  // portal/portal_mail.ts
  static readonly SENT_PER_PAGE = 20;
  // portal/portal_sign_ins.ts
  static readonly DAYS = 30;
  // portal/portal_agent_supervision.ts: how often, and how long apart, an
  // act asks for its turn while another one on the same thing runs.
  static readonly TURN_TRIES = 10;
  static readonly TURN_WAIT_MS = 200;
}
export = PortalProperties;
