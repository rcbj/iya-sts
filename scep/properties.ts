// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of scep/. One leaf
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

class ScepProperties {
  // scep/scep.ts
  static readonly TRANSACTION_TTL_MS = 24 * 3600 * 1000;
  // scep/scep.ts
  static readonly MAX_TRANSACTIONS = 1000;
  // scep/scep.ts
  static readonly TRANSACTION_CLAIM_TTL_MS = 2 * 60 * 1000;
  // scep/scep.ts
  static readonly TRANSACTION_WAIT_MS = 20 * 1000;
  // scep/scep.ts
  static readonly TRANSACTION_POLL_MS = 250;
  // scep/scep_cms.ts
  static readonly NONCE_BYTES = 16;
  // scep/scep_cms.ts
  static readonly MAX_TRANSACTION_ID = 128;
  // scep/scep_ra.ts
  static readonly RENEW_WITHIN_MS = 30 * 86400000;
}
export = ScepProperties;
