// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of scim/. One leaf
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

class ScimProperties {
  // scim/scim.ts
  static readonly SCIM_QUERY_MAX = 4096;
  // scim/scim.ts
  static readonly SCIM_FILTER_ESCAPES_MAX = 8;
  // scim/scim_filter.ts: the conditions of a filter written without its
  // groups, and how deep its groups may nest
  static readonly SCIM_FILTER_TERMS_MAX = 512;
  static readonly SCIM_FILTER_DEPTH_MAX = 32;
  // scim/scim_auth.ts
  static readonly MAX_COUNTS_PER_NONCE = 1024;
  // scim/scim_client.ts
  static readonly MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
  // scim/scim_client.ts
  static readonly DISCOVERY_TTL_MS = 10 * 60 * 1000;
  // scim/scim_client.ts
  static readonly MAX_PAGES = 10000;
  // scim/scim_client.ts
  static readonly FOREIGN_PROBE_MS = 120000;
  // scim/scim_client.ts
  static readonly CHANGE_SOURCES_MAX = 64;
}
export = ScimProperties;
