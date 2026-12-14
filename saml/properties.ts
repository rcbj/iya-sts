// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of saml/. One leaf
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

class SamlProperties {
  // saml/saml11_sso.ts
  static readonly ARTIFACT_CLAIM_SKEW_MS = 60 * 1000;
  // saml/saml2_sso.ts
  static readonly CLAIM_SKEW_MS = 60 * 1000;
  // saml/saml_cells.ts
  static readonly HANDLE_BYTES = 20;
  // saml/sp_metadata.ts
  static readonly MAX_CACHE_DURATION_MS = 1000 * 365 * 24 * 3600 * 1000;
  // saml/sp_metadata.ts
  static readonly MDQ_REFUSALS_MAX = 500;
}
export = SamlProperties;
