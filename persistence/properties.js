// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.js
//
// The fixed numeric bounds of persistence/. One leaf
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

class PersistenceProperties {
  // persistence/audit_store.js
  static MAX_PENDING = 20000;
  // persistence/bulk_import.js
  static DEFAULT_BATCH = 5000;
  // persistence/bulk_import.js
  static MAX_BATCH = 50000;
  // persistence/bulk_import.js
  static LIVE_WINDOW_MS = 60 * 1000;
  // persistence/bulk_import.js
  static EXAMPLES = 20;
  // persistence/bulk_import.js
  static MIN_SCHEMA = 17;
  // persistence/cluster_portable.js and others
  static RACE_RETRIES = 3;
  // persistence/cluster_portable.js and others
  static TRANSACTION_RETRIES = 8;
  // persistence/directory_portable.js
  static DN_KEY_LIMIT = 352;
  // persistence/directory_portable.js
  static REALM_LIMIT = 64;
  // persistence/directory_portable.js
  static ENTRIES_PER_STATEMENT = 500;
  // persistence/directory_portable.js
  static KEY_ROWS_PER_STATEMENT = 1000;
  // persistence/directory_portable.js
  static COUNT_ROWS_PER_STATEMENT = 200;
  // persistence/directory_queries.js
  static RDN_COUNT_CAP = 100000;
  // persistence/directory_queries.js
  static MAX_PAGE = 1000;
  // persistence/directory_queries_mariadb.js
  static KEY_LIMIT = 344;
  // persistence/directory_queries_mariadb.js
  static PARENTS_PER_STATEMENT = 200;
  // persistence/granting_index_backfill.js
  static EVERY_MS = 2 * 60 * 1000;
  // persistence/granting_index_backfill.js
  static BUDGET_MS = 45 * 1000;
  // persistence/granting_index_backfill.js
  static SKIP_LINES = 10;
  // persistence/minted_portable.js
  static KEYS_PER_STATEMENT = 500;
  // persistence/minted_queries.js
  static PAGE_LIMIT = 500;
  // persistence/minted_queries.js
  static NEWEST_LIMIT = 1000;
  // persistence/minted_queries.js
  static BY_INDEX_LIMIT = 10000;
  // persistence/online_indexes.js
  static BUILD_LOCK_CLASS = 876;
  // persistence/online_indexes.js
  static MARIADB_WAIT_SECONDS = 5;
  // persistence/persistence.js
  static RETRY_FIRST_MS = 1000;
  // persistence/persistence.js
  static RETRY_MAX_MS = 30000;
  // persistence/persistence.js
  static GUARDS_MAX = 10000;
  // persistence/persistence.js
  static PASSWORD_REREAD_MIN_MS = 30 * 1000;
  // persistence/persistence.js
  static PASSWORD_RECOVERY_MIN_MS = 5 * 1000;
  // persistence/persistence.js
  static ORIGIN_TTL_MS = 30 * 1000;
  // persistence/persistence.js
  static ORIGIN_RENEW_MS = 10 * 1000;
  // persistence/persistence.js
  static LAG_REPORT_MS = 10 * 1000;
  // persistence/persistence.js
  static LAG_WARN_MS = 5 * 1000;
  // persistence/persistence.js
  static OWN_FLUSH_STUCK_FACTOR = 4;
  // persistence/persistence.js
  static OWN_FLUSH_HARD_FACTOR = 10;
  // persistence/persistence.js
  static REALMS_REREADS = 4;
  // persistence/persistence_ldif.js
  static WRAP_AT = 76;
  // persistence/persistence_minted.js
  static MAX_MINTED_IN_FLIGHT = 2;
  // persistence/persistence_minted.js
  static POISON_DROP_HISTORY = 20;
  // persistence/persistence_minted.js
  static UNHELD_RECHECK_MS = 2000;
  // persistence/persistence_minted.js
  static UNHELD_READS = 5;
  // persistence/persistence_minted.js
  static UNHELD_READ_PAUSE_MS = 200;
  // persistence/persistence_minted.js
  static UNHELD_TRACKED_MAX = 1000;
  // persistence/persistence_minted.js
  static ENDED_KEYS_MAX = 20000;
  // persistence/persistence_minted.js
  static COMMITTED_LOOKUPS_MAX = 100000;
  // persistence/persistence_minted.js
  static BACKFILL_EVERY_MS = 5 * 60 * 1000;
  // persistence/persistence_minted.js
  static BACKFILL_BATCH = 1000;
  // persistence/persistence_minted.js
  static BACKFILL_PAUSE_MS = 10;
  // persistence/persistence_minted.js
  static BACKFILL_HEAP_SHARE = 0.85;
  // persistence/persistence_minted.js
  static ESTIMATE_EXACT_BELOW = 20000;
  // persistence/persistence_minted.js
  static OPENED_NAMES_MAX = 20000;
  // persistence/persistence_minted.js
  static TOMBSTONE_SWEEP_MS = 10 * 60 * 1000;
  // persistence/persistence_minted.js
  static TOMBSTONE_BATCH = 5000;
  // persistence/persistence_minted.js
  static TOMBSTONE_MAX_BATCHES = 20;
  // persistence/persistence_minted.js
  static EXPIRY_PURGE_MS = 5 * 60 * 1000;
  // persistence/persistence_minted.js
  static EXPIRY_PURGE_BATCH = 5000;
  // persistence/persistence_minted.js
  static EXPIRY_PURGE_MAX_BATCHES = 20;
  // persistence/persistence_minted.js
  static ORPHAN_GRACE_MS = 60 * 60 * 1000;
  // persistence/persistence_minted.js
  static RESTORE_SLICE_MS = 50;
  // persistence/persistence_minted.js
  static SESSION_INDEX_BATCH = 500;
  // persistence/persistence_minted.js
  static SESSION_SKIP_LINES = 10;
  // persistence/remote_intents.js (#1590)
  static REMOTE_INTENT_LEASE_MS = 5 * 60 * 1000;
  // persistence/remote_intents.js
  static REMOTE_INTENT_MARGIN_MS = 60 * 1000;
  // persistence/remote_intents.js
  static REMOTE_INTENT_EVERY_MS = 60 * 1000;
  // persistence/remote_intents.js
  static REMOTE_INTENT_ATTEMPTS = 8;
  // persistence/remote_intents.js
  static REMOTE_INTENT_BACKOFF_MS = 60 * 1000;
  // persistence/remote_intents.js
  static REMOTE_INTENT_BACKOFF_MAX_MS = 60 * 60 * 1000;
  // persistence/persistence_postgres.js
  static POOL_FLOOR = 4;
  // persistence/persistence_postgres.js and others
  static CONNECT_TIMEOUT_MS = 5000;
  // persistence/persistence_postgres.js and others
  static IDLE_TIMEOUT_MS = 30000;
  // persistence/persistence_postgres.js and others
  static CHANGE_ROWS_PER_STATEMENT = 5000;
  // persistence/persistence_postgres.js and others
  static SCHEMA_VERSION = 35;
  // persistence/persistence_postgres.js: a COMMIT whose answer was lost is
  // asked about this many times (#1590 P5), this far apart
  static COMMIT_RESOLVE_TRIES = 5;
  // persistence/persistence_postgres.js
  static COMMIT_RESOLVE_PAUSE_MS = 200;
  // persistence/persistence_postgres.js: a transaction number is a random
  // epoch drawn at start (this many) times the epoch's size, plus a count
  // (#1590 P5); the product stays below 2^53
  static TXN_EPOCHS = 1048576;
  // persistence/persistence_replication.js: the shortest change-log
  // retention a trim honours, above the read-back of a COMMIT whose answer
  // was lost (#1590 P5), which looks for that transaction's row in the log
  static CHANGE_LOG_RETENTION_FLOOR_MS = 60000;
  static TXN_EPOCH_SIZE = 4294967296;
  // persistence/persistence_postgres.js
  static SEALED_FLUSH_RETRIES = 5;
  // persistence/persistence_postgres.js
  static SEALED_FLUSH_RETRY_PAUSE_MS = 200;
  // persistence/persistence_postgres.js
  static JOIN_LOCK = 460046;
  // persistence/persistence_postgres.js
  static DEAD_NODE_RETENTION_MS = 24 * 60 * 60 * 1000;
  // persistence/persistence_postgres.js and others
  static COUNT_SHARDS = 16;
  // persistence/persistence_postgres.js
  static ORIGIN_RETAIN_MS = 24 * 60 * 60 * 1000;
  // persistence/risk_portable.js
  static RETRIES = 8;
  // persistence/risk_portable.js
  static FIDO_STATEMENT_BYTES = 4 * 1024 * 1024;
  // persistence/sql_dialect.js
  static POLL_WITHOUT_NUDGE_MS = 1000;
  // persistence/store_metrics.js
  static WINDOW = 256;
  // persistence/write_scope.js
  static KEPT_MS = 120000;
  // persistence/write_scope.js
  static MAX_DROPS = 10000;
  // persistence/write_scope.js
  static MAX_IDS = 100000;
  // persistence/write_scope.js
  static MAX_FRAMES = 100000;
  // persistence/persistence_replication.js
  static BEHIND_MS = 60000;
  // persistence/write_scope.js
  static MAX_OWNERS = 200000;
  // persistence/write_scope.js
  static MAX_DEGRADED = 10000;
  // persistence/write_scope.js
  static OVERFLOW_LOG_MS = 60000;
  // persistence/persistence_replication.js
  static CHANGE_NUMBERS_PER_READ = 5000;
  // persistence/persistence_replication.js
  static CHANGE_GAP_PROOF_AGE_MS = 2 * 60 * 1000;
  // persistence/persistence_replication.js
  static CHANGE_GAP_PROOF_EVERY_MS = 15 * 1000;
  // persistence/persistence_replication.js
  static CHANGE_GAPS_PER_PROOF = 1000;
  // persistence/persistence_replication.js
  static CHANGE_MISSING_MAX = 100000;
  // persistence/persistence_replication.js
  static CHANGE_WIDE_RUNS_MAX = 100;
  // persistence/persistence_postgres.js
  static CHANGE_GAPS_PER_STATEMENT = 100;
  // persistence/persistence_postgres.js
  static CHANGE_GAP_START_SPAN = 200000;
}
module.exports = PersistenceProperties;
