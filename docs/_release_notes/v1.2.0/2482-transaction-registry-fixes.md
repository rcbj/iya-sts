---
title: "Transaction registry: upgraded stores, a cap per realm, and calls that never finish"
kind: fixed
issue: 2482
pr: 2489
---

Five defects in the transaction registry (#2447) are fixed.

- **An upgraded store gets the table.** `postgres/upgrade-1.1.0.sql` and
  `mariadb/upgrade-1.1.0.sql` now create `sts_transactions` and its
  indexes. The MariaDB script used to grant on the table without creating
  it, and stopped there. A store built by `schema.sql`, or one whose
  database role lets the service create tables, needs nothing.
- **A create no longer counts the whole table.** It counts only its own
  realm's live rows, through an index, and stops at the cap.
- **`transactions.maxLive` applies to each realm, and counts only live
  rows.** A live row is issued and unexpired, or redeemed and still
  running. Until now one installation-wide count also included every
  completed row from the last 24 hours, so a busy realm, or one day of
  traffic, refused new identifiers everywhere. The setting keeps its name
  and value. `transactions.maxTombstones` no longer refuses a create. The
  daily tombstone sweep keeps the newest that many. `STS-TXN-0003` is
  retired.
- **A call that never finishes is settled.** When a response's connection
  closes before it finishes, its outcome is recorded as `UNKNOWN`
  (`STS-TXN-0026`) instead of staying `PENDING` for ever. A new scheduler
  job, `transactions.retire-pending`, records `UNKNOWN` for any redemption
  still pending after `transactions.pendingRetireS` (new, 900 seconds).
- **An unknown identifier has its own audit action**,
  `transaction.unknown`. It was recorded as `transaction.unavailable`, the
  action that means the registry is down.

See [Transaction replay protection](transactions.md).
