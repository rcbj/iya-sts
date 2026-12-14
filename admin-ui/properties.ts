// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of admin-ui/. One leaf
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

class AdminUiProperties {
  // admin-ui/cells_admin.ts
  static readonly PEOPLE_PAGE = 50;
  // admin-ui/node_health_admin.ts
  static readonly ASK_WORKERS_MS = 1000;
  // admin-ui/node_health_admin.ts
  static readonly ASK_CHILDREN_MS = 500;
  // admin-ui/node_health_admin.ts
  static readonly ASK_GC_MS = 10000;
  // admin-ui/node_health_admin.ts
  static readonly ECS_TIMEOUT_MS = 1000;
  // admin-ui/node_health_admin.ts
  static readonly SAMPLE_MS = 500;
  // admin-ui/node_health_admin.ts
  static readonly MIN_WINDOW_US = 250 * 1000;
  // admin-ui/node_health_admin.ts
  static readonly MAX_WINDOW_US = 60 * 1000 * 1000;
  // admin-ui/pki_admin.ts
  static readonly PKI_MAX_PER_PAGE = 5;
  // admin-ui/pki_admin.ts
  static readonly SEARCH_MAX_LENGTH = 200;
  // admin-ui/risk_admin.ts
  static readonly FAILURES_PER_PAGE = 50;
  // admin-ui/risk_admin.ts
  static readonly SUBJECTS_PER_PAGE = 25;
  // admin-ui/risk_admin.ts
  static readonly FAILURE_WINDOW_MS = 7 * 86400000;
}
export = AdminUiProperties;
