// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of debugger/. One leaf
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

class DebuggerProperties {
  // debugger/debugger_api_process.ts
  static readonly STABLE_AFTER_MS = 60 * 1000;
  // debugger/debugger_api_process.ts
  static readonly MAX_BACKOFF_MS = 60 * 1000;
  // debugger/debugger_api_process.ts
  static readonly FIRST_BACKOFF_MS = 1000;
  // debugger/debugger_api_process.ts
  static readonly STOP_GRACE_MS = 5000;
  // debugger/debugger_server.ts
  static readonly ANCHOR_CHECK_MS = 5000;
  // debugger/debugger_server.ts
  static readonly SUBSTITUTED_CACHE_MAX = 400;
}
export = DebuggerProperties;
