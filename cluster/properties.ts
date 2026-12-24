// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of cluster/. One leaf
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

class ClusterProperties {
  // cluster/cluster.js
  static readonly CACHE_REPORT_MS = 30000;
  // cluster/cluster_barrier.js
  static readonly RETRY_AFTER_S = 5;
  // cluster/cluster_barrier.js: a pass through rule 1 this long or longer
  // is said at info (#2101); a pull is a few ms when nothing is behind.
  static readonly SLOW_PASS_MS = 250;
  // cluster/cluster_barrier.js: one info line per pass outcome per this
  // many ms, the rest counted (#2101).
  static readonly PASS_LINE_EVERY_MS = 1000;
  // cluster/cluster_claims.js
  static readonly PURGE_INTERVAL_MS = 60 * 1000;
  // cluster/cluster_claims.js
  static readonly MEMORY_SWEEP_EVERY = 256;
  // cluster/cluster_claims.js
  static readonly MAX_TTL_MS = 30 * 24 * 60 * 60 * 1000;
  // cluster/cluster_claims.js
  static readonly STORE_FAILURE_WINDOW_MS = 60 * 1000;
  // cluster/cluster_claims.js
  static readonly ORIGIN_LAPSE_GRACE_MS = 90 * 1000;
  // cluster/cluster_counters.js
  static readonly NEXT_ATTEMPTS = 256;
  // cluster/cluster_counters.js
  static readonly WINDOW_PURGE_INTERVAL_MS = 60 * 1000;
  // cluster/cluster_secrets.ts
  static readonly ACTIVATION_LEAD_MS = 10 * 60 * 1000;
  // cluster/cluster_secrets.ts
  static readonly REFRESH_MS = 15 * 1000;
  // cluster/cluster_secrets.ts
  static readonly ROTATE_EVERY_MS = 60 * 1000;
  // cluster/node_snapshots.ts
  static readonly INTERVAL_MS = 15000;
  // cluster/node_snapshots.ts
  static readonly PURGE_EVERY_MS = 60 * 60 * 1000;
  // cluster/scheduler.ts
  static readonly TICK_YIELD_EVERY = 50;
  // cluster/scheduler.ts
  static readonly DEFAULT_NICE = 10;
  // cluster/scheduler.ts
  static readonly MAX_NICE = 19;
  // cluster/scheduler.ts
  static readonly OVERDUE_FLOOR_MS = 60 * 1000;
  // cluster/scheduler.ts
  static readonly RUN_CHECK_MS = 5 * 1000;
  // cluster/scheduler.ts
  static readonly DELEGATED_GRANT_MS = 20 * 1000;
  // cluster/scheduler.ts
  static readonly QUIET_RECORD_MS = 60000;
  // cluster/scheduler.ts
  static readonly RUN_LOG_INFO_MS = 1000;
  // cluster/scheduler.ts
  static readonly HISTORY_PURGE_MS = 10 * 60 * 1000;
  // cluster/scheduler.ts
  static readonly HISTORY_BATCH = 2000;
  // cluster/scheduler.ts
  static readonly HISTORY_MAX_BATCHES = 25;
  // cluster/scheduler.ts
  static readonly ANSWERS_KEPT = 10;
  // cluster/scheduler.ts
  static readonly ANSWER_KEPT_MS = 60 * 60 * 1000;
  // cluster/scheduler.ts
  static readonly EXPIRY_SLACK_MS = 2 * 60 * 60 * 1000;
  // cluster/scheduler.ts
  static readonly PIN_AHEAD_MS = 60 * 60 * 1000;
  // cluster/scheduler.ts
  static readonly PIN_FOR_MS = 24 * 60 * 60 * 1000;
  // cluster/scheduler.ts
  static readonly NEWEST_PER_REALM = 20;
  // cluster/scheduler.ts
  static readonly NEWEST_WINDOW = 200;
  // cluster/scheduler.ts
  static readonly JOB_SLOTS_PER_REALM = 20;
  // cluster/scheduler.ts
  static readonly MAX_CLOCK_SKEW_MS = 5000;
  // cluster/scheduler.ts
  static readonly MIN_DEFAULT_RUNS = 2;
}
export = ClusterProperties;
