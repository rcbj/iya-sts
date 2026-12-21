// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of federation/. One leaf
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

class FederationProperties {
  // federation/fapi_client.ts
  static readonly ASSERTION_LIFETIME_S = 60;
  // federation/federation.js
  static readonly PATTERN_MAX = 256;
  // federation/federation.js
  static readonly PATTERN_INPUT_MAX = 1024;
  // federation/federation.js
  static readonly UNMAPPED_CAP = 50;
  // federation/federation.js
  static readonly UNMAPPED_REFRESH_MS = 60 * 60 * 1000;
  // federation/federation_links.ts
  static readonly LINK_MAX = 2048;
  // federation/federation_sp.ts
  static readonly STEAM_NONCE_KEEP_MS = 24 * 60 * 60 * 1000;
  // federation/federation_sp.ts
  static readonly PROFILE_OPENED_MAX = 1024 * 1024;
  // federation/federation_sp.ts
  static readonly PROFILE_MAX_ATTEMPTS = 5;
  // federation/federation_sp.ts
  static readonly PROFILE_VALUE_MAX = 256;
  // federation/federation_sp.ts
  static readonly NOTIFICATION_MAX_AGE_S = 86400;
  // federation/federation_sp.ts
  static readonly MAX_LIVE_FLOW_COOKIES = 8;
  // federation/federation_sp.ts
  static readonly FLOW_COOKIE_TIME_WIDTH = 9;
  // federation/federation_sp.ts
  static readonly REFRESH_CLAIM_MS = 5 * 60 * 1000;
  // federation/federation_sp.ts
  static readonly FRESH_SIGN_IN_SKEW_S = 60;
  // federation/federation_sp.ts (#2737)
  static readonly REGISTRATION_CLAIM_MS = 60 * 1000;
  // federation/federation_sp.ts (#2737)
  static readonly REGISTRATION_WAIT_MS = 10 * 1000;
  // federation/federation_sp.ts (#2737)
  static readonly REGISTRATION_POLL_MS = 250;
}
export = FederationProperties;
