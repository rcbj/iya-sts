// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of acme/. One leaf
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

class AcmeProperties {
  // acme/acme.ts
  static readonly ORDERS_PER_PAGE = 100;
  // acme/acme.ts
  static readonly RENEWAL_RETRY_AFTER_S = 21600;
  // acme/acme.ts: how long one replaced account key stays claimed, far past
  // the moment every node holds the account's new key
  static readonly KEY_CHANGE_CLAIM_MS = 600000;
  // acme/acme.ts: the lock of the key an account opens with or changes to,
  // and how long a second request for that key waits for it
  static readonly NEW_KEY_LOCK_MS = 60000;
  static readonly NEW_KEY_LOCK_SAFETY_MS = 10000;
  static readonly NEW_KEY_WAIT_MS = 5000;
  // acme/acme_jws.ts
  static readonly MIN_RSA_BITS = 2048;
  // acme/acme_store.ts
  static readonly MAX_ORDERS_PER_ACCOUNT = 1000;
}
export = AcmeProperties;
