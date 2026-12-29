// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of uma/. One leaf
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

class UmaProperties {
  // uma/uma.ts
  static readonly MAX_SCOPE_LENGTH = 256;
  // uma/uma.ts
  static readonly MAX_NAME_LENGTH = 512;
  // uma/uma.ts
  static readonly MAX_TYPE_LENGTH = 512;
  // uma/uma.ts
  static readonly MAX_DESCRIPTION_LENGTH = 4096;
  // uma/uma.ts
  static readonly MAX_ICON_URI_LENGTH = 2048;
  // uma/uma.ts
  static readonly MAX_PERMISSIONS = 100;
  // uma/uma.ts
  static readonly JOB_EVERY_MS = 10 * 60 * 1000;
  // uma/uma_claims.ts
  static readonly POLL_INTERVAL_S = 5;
  // uma/uma_claims.ts
  static readonly APPROVAL_S = 86400;
  // uma/uma_console.ts
  static readonly QUERY_MAX = 512;
  // uma/uma_store.ts
  static readonly CLAIM_SKEW_S = 120;
  // uma/uma_store.ts
  static readonly PRUNE_BUDGET = 64;
  // uma/uma_store.ts: the lock of one owner's document and requests
  static readonly OWNER_LOCK_MS = 30000;
  static readonly OWNER_LOCK_SAFETY_MS = 5000;
  static readonly OWNER_LOCK_WAIT_MS = 5000;
}
export = UmaProperties;
