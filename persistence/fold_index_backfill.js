// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: persistence/fold_index_backfill.js
//
// ===========================================================================
// THE `usernamefold` AND `registrationpending` KEYS OF THE ENTRIES WRITTEN
// BEFORE #1395, ONCE.
//
// Self-registration (#1395) refuses a username that folds to a person's
// already in the realm (`RegistrationPolicy.usernameFold()`), and caps the
// registrations nobody has activated. A windowed process (a worker
// directory on postgres) cannot answer either from memory, so it asks the
// store through two derived `value_keys` keys (`directory_codec.js`):
// `usernamefold` and `registrationpending`. An entry carries them only once
// it is written by this build — and self-registration is new in 1.2.0, so on
// an upgraded deployment EVERY person predates it. Without this walk the
// lookalike refusal would be blind to exactly the people it is for until
// each happened to be written again.
//
// **IT IS `granting_index_backfill.js`'s WALK**, made by its `keyBackfill()`:
// the same page-at-a-time keyset over `sts_ldap_entries` in primary-key
// order, the same compare-and-set of `value_keys` (and MariaDB's `value` key
// rows) on the blob read, the same cursor and done mark in
// `sts_minted_index`, one mark per database and both tiers in a service
// deployed as cells, the same budget per run, and the same rule that the
// finished job is off in every process. That module argues each of them.
// What is this walk's own:
//
// * **THE CANDIDATES** are the rows whose clear `attr_names` hold `uid` or
//   `stsregistrationstatus` (`directory_codec.FOLD_BACKFILL_ATTRIBUTES`):
//   every person, and so most of the table. The walk recomputes a
//   candidate's whole `valueKeys` through `indexOf()`, and writes only a
//   row whose keys differ, so a row this build wrote costs a read.
// * **A HANDLE, A MARK AND A CURSOR OF ITS OWN** (`ldap.usernamefold`), so a
//   store that finished the granting walk walks this one once, and the
//   granting walk's mark — which a low-affinity `upn` binding waits on
//   (#2012) — is not reset by it.
// * **`registrationpending` IS IN IT TOO.** Only #1395 writes
//   `stsRegistrationStatus`, but a deployment of an earlier build of #1395
//   wrote it without the key, and such a row also holds a `uid`, so it is a
//   candidate whatever the list says; naming the attribute says why.
//
// UNTIL THE MARK IS SEEN, `personFoldTaken()` (`ldap/ldap_server.js`) says
// so in a debug line and still asks the store: a person not yet reached is
// missed, as before the walk, and nothing else changes.
//
// A LIBRARY: the job, registered by `install()` from
// `common/protocol_stack.ts` beside the granting walk's. The drivers'
// `indexFoldKeys()` and `foldKeysComplete()` run the walk and read the mark.
// ===========================================================================

const codec = require('./directory_codec');
const grantingBackfill = require('./granting_index_backfill');

// The job's id.
const JOB = 'persistence.username-fold-key-backfill';
// The rows of `sts_minted_index` this walk keeps: a handle no minted store
// declares, realm '' and keys with a `$`, which no keyed digest holds.
const HANDLE = 'ldap.usernamefold';
const MARK_KEY = '$index-complete-1$';
const CURSOR_KEY = '$cursor-1$';
// The walk's name in a log line, and the step's in a store error.
const LABEL = 'the username fold key backfill (#1395)';

const instance = grantingBackfill.keyBackfill({
  job: JOB,
  title: 'Username fold index backfill',
  describe: 'Gives every directory entry written before #1395 the ' +
            'usernamefold and registrationpending index keys, a page of ' +
            'the store at a time, so self-registration\'s lookalike ' +
            'refusal and its quota on unactivated registrations find ' +
            'such an entry in a process that does not hold it; marks the ' +
            'store complete once, and is off from then on.',
  owner: 'persistence/fold_index_backfill.js',
  label: LABEL,
  runMethod: 'indexFoldKeys',
  completeMethod: 'foldKeysComplete',
  doneReason: 'finished: every directory entry has its usernamefold keys',
  stoppedCode: 'STS-STORE-0202'
});

module.exports = {
  JOB: JOB,
  HANDLE: HANDLE,
  MARK_KEY: MARK_KEY,
  CURSOR_KEY: CURSOR_KEY,
  // The candidates: a row is opened only when its clear names hold one.
  ATTRIBUTES: codec.FOLD_BACKFILL_ATTRIBUTES,
  LABEL: LABEL,
  SKIPPED_CODE: 'STS-STORE-0203',
  offReason: instance.offReason,
  primeAsync: instance.primeAsync,
  keysComplete: instance.keysComplete,
  runOnce: instance.runOnce,
  install: instance.install,
  reset: instance.reset
};
