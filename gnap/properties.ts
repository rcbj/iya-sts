// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of gnap/. One leaf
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

class GnapProperties {
  // gnap/gnap_store.ts
  static readonly ANSWER_WAIT_MS = 2000;
  // gnap/gnap_store.ts
  static readonly ANSWER_POLL_MS = 50;
  // gnap/gnap_store.ts, gnap/grant_merge.ts
  static readonly GRANT_HISTORY = 40;
  // gnap/gnap_access.ts
  static readonly MAX_POINTS = 1024;
  // gnap/gnap_access.ts
  static readonly MAX_ACTOR_CHAIN = 16;
  // gnap/gnap_cells.ts
  static readonly MOVED_GRACE_S = 600;
  // gnap/gnap_cells.ts
  static readonly MOVED_CAP = 5000;
  // gnap/gnap_http.ts
  static readonly MAX_RESPONSE_BYTES = 64 * 1024;
  // gnap/gnap_interact.ts
  static readonly LIMIT_VALUE_MAX = 256;
  // gnap/gnap_interact.ts
  static readonly LIMIT_VALUES_MAX = 64;
  // gnap/gnap_model.ts
  static readonly GAPS_KEPT = 100;
  // gnap/gnap_ownership.ts
  static readonly MAX_CACHED_OWNERS = 1024;
  // gnap/gnap_ownership.ts
  static readonly MAX_ANSWER_BYTES = 16384;
  // gnap/gnap_ownership.ts
  static readonly MAX_LOOKUPS_PER_PREFETCH = 16;
  // gnap/gnap_spend.ts
  static readonly PURGE_EVERY_MS = 3600000;
  // gnap/gnap_spend.ts
  static readonly DEFAULT_HOLD_S = 86400;
  // gnap/gnap_store.ts
  static readonly INSTANCE_ID_LENGTH = 24;
  // gnap/gnap_store.ts
  static readonly INSTANCE_TOUCH_S = 60;
  // gnap/gnap_store.ts
  static readonly CLAIM_SKEW_S = 60;
  // gnap/gnap_store.ts
  static readonly UNBOUNDED_LIFETIME_S = 24 * 60 * 60;
  // gnap/token_macaroon.ts
  static readonly FIELD_IDENTIFIER = 2;
  // gnap/token_macaroon.ts
  static readonly FIELD_VID = 4;
  // gnap/token_macaroon.ts
  static readonly FIELD_SIGNATURE = 6;
}
export = GnapProperties;
