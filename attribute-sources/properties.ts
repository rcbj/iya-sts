// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of attribute-sources/. One leaf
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

class AttributeSourcesProperties {
  // attribute-sources/attribute_sources.ts
  static readonly MAX_CA_TEXT = 65536;
  // attribute-sources/attribute_sources.ts
  static readonly CACHE_MS = 30000;
  // attribute-sources/attribute_sources.ts
  static readonly CACHE_MAX = 2000;
}
export = AttributeSourcesProperties;
