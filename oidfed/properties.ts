// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of oidfed/. One leaf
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

class OidfedProperties {
  // oidfed/entity_collection.ts
  static readonly MAX_PROBLEMS = 50;
  // oidfed/entity_collection.ts
  static readonly MAX_MARKS = 20;
  // oidfed/trust_chain.ts: the statements of one chain, the chains one
  // resolution collects, and the steps its walk takes to find them.
  static readonly MAX_CHAIN_STATEMENTS = 32;
  static readonly MAX_CHAINS = 64;
  static readonly MAX_WALK_STEPS = 1024;
  // oidfed/oidfed_registration.ts: the keys of one published JWK Set.
  static readonly MAX_JWKS_KEYS = 256;
  // oidfed/entity_statement.ts
  static readonly MAX_DATE_MS = 8.64e15;
  // oidfed/federation_keys.ts
  static readonly MINT_WAIT_MS = 15000;
  // oidfed/federation_keys.ts
  static readonly MINT_POLL_MS = 100;
  // oidfed/oidfed_registration.ts
  static readonly REMOVE_SLICE = 25;
  // oidfed/oidfed_registration.ts: how long a relying party whose chain did
  // not resolve is answered without resolving it again, and how many a realm
  // remembers.
  static readonly REFUSED_FOR_MS = 30000;
  static readonly MAX_REFUSED = 1000;
}
export = OidfedProperties;
