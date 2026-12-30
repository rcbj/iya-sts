// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of risk/. One leaf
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

class RiskProperties {
  // risk/agent_facts.ts: the assessments one agent keeps, the longest text of
  // one, how long a row may still be another request's to commit, and how long
  // one that no longer counts is kept; and how many compromised agents one
  // list names.
  static readonly AGENT_ASSESSMENTS_KEPT = 128;
  static readonly AGENT_TEXT_MAX = 256;
  static readonly AGENT_SETTLED_MS = 60 * 1000;
  static readonly AGENT_MARKS_LISTED = 200;
  static readonly AGENT_RETAIN_MS = 30 * 24 * 3600 * 1000;
  // risk/risk_datasets.ts
  static readonly BATCH_ROWS = 5000;
  // risk/risk_datasets.ts
  static readonly DELETE_BATCH = 20000;
  // risk/risk_datasets.ts
  static readonly MAX_CACHED_LOOKUPS = 10000;
  // risk/risk_datasets.ts
  static readonly MDS_ENTRY_SLICE = 100;
  // risk/risk_datasets.ts
  static readonly MDS_OVERDUE_EVERY_MS = 60 * 60 * 1000;
  // risk/risk_datasets.ts
  static readonly RETENTION_EVERY_MS = 60 * 60 * 1000;
  // risk/risk_datasets.ts
  static readonly VERSION_MAX = 200;
  // risk/risk_engine.ts
  static readonly HOUR_MS = 3600 * 1000;
  // risk/risk_engine.ts — reactions that are owed: how often the job looks
  // for them, and how many people it reads at a time.
  static readonly OWED_EVERY_MS = 5 * 60 * 1000;
  // risk/risk_engine.ts
  static readonly OWED_PAGE = 200;
  // risk/risk_engine.ts — how long a change is left to its first attempt.
  static readonly OWED_FIRST_ATTEMPT_MS = 10 * 1000;
  // risk/risk_engine.ts
  static readonly POPULATION_KEPT_FROM = 1000;
  // risk/risk_engine.ts
  static readonly DURATIONS_KEPT = 1000;
  // risk/risk_engine.ts
  static readonly MIN_ANSWERS_PER_SIGNAL = 20;
  // risk/risk_engine.ts
  static readonly MIN_ASSESSMENTS_FOR_THRESHOLDS = 100;
  // risk/risk_engine.ts — a TLS stack held until the sign-in succeeds
  // (#1389). How many pending values one process keeps, and how long a
  // stack already counted for one assessment stays marked so a second
  // settle of that assessment does not count it again.
  static readonly PENDING_TLS_KEPT = 10000;
  // risk/risk_engine.ts
  static readonly TLS_LEARNED_MS = 10 * 60 * 1000;
  // risk/risk_expand.ts
  static readonly RATIO_FLOOR_BYTES = 16 * 1024 * 1024;
  // risk/risk_failures.ts
  static readonly PURGE_BATCH = 20000;
  // risk/risk_install.ts
  static readonly DOWNLOAD_IDLE_MS = 60000;
  // risk/risk_install.ts
  static readonly MAX_DOWNLOAD_BYTES = 4 * 1024 * 1024 * 1024;
  // risk/risk_install.ts
  static readonly MAX_REDIRECTS = 3;
  // risk/risk_install.ts
  static readonly MAX_TERMS_PAGE_BYTES = 2 * 1024 * 1024;
  // risk/risk_store.ts
  static readonly MAX_MEMORY_ASSESSMENTS = 50000;
  // risk/risk_store.ts
  static readonly MAX_MEMORY_FAILURES = 50000;
  // risk/risk_upload.ts
  static readonly MAX_FIELDS = 32;
  // risk/risk_upload.ts
  static readonly MAX_FIELD_BYTES = 64 * 1024;
  // risk/risk_upload.ts
  static readonly MAX_PARTS = 40;

  /**
   * How long a standing the store could not give is held as unread.
   */
  static readonly UNREAD_STANDING_MS = 30000;
}
export = RiskProperties;
