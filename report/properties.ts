// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of report/. One leaf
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

class ReportProperties {
  // report/formats.ts
  static readonly PAGE_W = 612;
  // report/formats.ts
  static readonly PAGE_H = 792;
  // report/formats.ts
  static readonly MARGIN = 36;
  // report/formats.ts
  static readonly ROW_H = 14;
  // report/formats.ts
  static readonly LINES_PER_PAGE = 40;
  // report/formats.ts
  static readonly CELL_BYTES = 256;
  // report/formats.ts
  static readonly AVERAGE_ADVANCE = 0.5;
  // report/query.ts
  static readonly WHERE_DEPTH = 8;
  // report/query.ts
  static readonly STAMP_CAP = 40;
  // report/report_api.ts
  static readonly SCHEDULES_PER = 20;
  // report/report_api.ts
  static readonly SCHEDULES_PER_MAX = 100;
  // report/report_api.ts
  static readonly SCHEDULE_JOBS_SHOWN = 5;
  // report/report_api.ts
  static readonly SIGNALS_PER_PAGE = 20;
  // report/report_api.ts
  static readonly LIST_PER = 50;
  // report/report_api.ts
  static readonly LIST_PER_MAX = 200;
  // report/sources.ts
  static readonly PAGE = 150;
  // report/sources.ts
  static readonly STAMP_MS = 60000;
  // report/sources.ts
  static readonly INDEX_LOOKUP_CAP = 16;
  // report/sources.ts
  static readonly NEEDLE_MIN = 3;
  // report/sources.ts
  static readonly CANDIDATE_CAP = 1000;
  // report/sources.ts
  static readonly GROUP_MEMBERS_MAX = 50000;
  // report/sources.ts
  static readonly GROUP_PAGE = 5;
  // report/staging.ts
  static readonly PIECE_BYTES = 1024 * 1024;
  // report/staging.ts
  static readonly STALE_GRACE_MS = 15 * 60 * 1000;
}
export = ReportProperties;
