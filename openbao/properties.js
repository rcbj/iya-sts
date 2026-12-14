// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.js
//
// The fixed numeric bounds of openbao/. One leaf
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

class OpenbaoProperties {
  // openbao/generate-seal.js
  static SERVER_UID = 100;
  // openbao/generate-seal.js
  static SERVER_GID = 1000;
  // openbao/seed.js
  static GENERATED_SECRET_BYTES = 48;
}
module.exports = OpenbaoProperties;
