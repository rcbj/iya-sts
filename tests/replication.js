// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: replication.js
//
// ===========================================================================
// SEVERAL PROCESSES AGAINST ONE STORE, AND THE FOUR WAYS THAT GOES WRONG
// SILENTLY.
//
// Until 2026-09-06 this service said, in `persistence/CLAUDE.md` and in
// `persistence.js`'s header, that **persistence is not coordination**: two
// processes each held their own copy and neither saw the other's writes. This
// is the test for the phase that closed it.
//
// ---------------------------------------------------------------------------
// WHY IN PROCESS, WHICH IS THE QUESTION tests/CLAUDE.md ASKS FIRST.
//
// Every failure below is invisible from outside and three of them are
// invisible from inside too, for a while:
//
//   * **APPLYING YOUR OWN WRITES.** A process that does not skip its own rows
//     re-applies its own work, journals it again, and writes it back — and
//     with two processes that is an exchange that never ends. Both services
//     answer correctly the whole time; what shows is a database doing
//     thousands of writes a second while nothing is happening.
//   * **APPLYING OUT OF ORDER.** Two writes to one key applied in the wrong
//     order means the loser of a race wins on the reader. Nothing errors. The
//     wrong value is a perfectly good value.
//   * **ADVANCING PAST A FAILURE.** A high-water mark moved before the apply
//     succeeded skips changes for ever. The gap is permanent and there is
//     nothing anywhere that names it.
//   * **ONE BAD ROW WEDGING THE PAGE.** The opposite mistake: a single row
//     that will not apply stops every later change, and the process silently
//     stops converging while reporting that it is coordinating.
//
// None of those can be asked of a running service over HTTP, and reproducing
// them against a real database would mean two containers and a race. Here they
// are a stub driver and a list.
// ===========================================================================

// Deleted rather than set, for the reason config_realm_layer.js gives.
delete process.env.CONFIG_FILE;

const realms = require('../common/realms');
const replication = require('../persistence/persistence_replication');

const errorCodes = require('../common/error_codes');

// This file's own logger, for the Entering/Leaving lines and the handled
// exceptions the code style asks for. Its level is LOG_LEVEL, which is also
// what the harness's assertion logger reads.
const log = require('bunyan').createLogger({ name: 'replication',
  level: process.env.LOG_LEVEL || 'info' });

// ---------------------------------------------------------------------------
// A DRIVER THAT IS A CHANGE LOG AND NOTHING ELSE. `changesSince()` does what
// the real one does and what everything here depends on: it hands over EVERY
// row after the mark, this process's own included, and it pages.
// ---------------------------------------------------------------------------
function fakeDriver(me) {
  log.debug("Entering fakeDriver().");
  const rows = [];
  let seq = 0;
  log.debug("Leaving fakeDriver().");
  return {
    rows: rows,
    origin: function () {
      log.debug("Entering origin().");
      log.debug("Leaving origin().");
      return me;
    },
    // A row from somebody else, as `recordChanges()` would have written it.
    write: function (origin, kind, realm, key) {
      log.debug("Entering write().");
      seq++;
      rows.push({ seq: seq, origin: origin, kind: kind,
                  realm: realm || '', key: key || '' });
      log.debug("Leaving write().");
      return seq;
    },
    latestChangeSeq: function () {
      log.debug("Entering latestChangeSeq().");
      log.debug("Leaving latestChangeSeq().");
      return Promise.resolve(seq);
    },
    // -----------------------------------------------------------------------
    // **IT DOES NOT FILTER BY ORIGIN, DELIBERATELY**, and the first version of
    // this file did. A stub that filtered would make the "a process skips its
    // own rows" assertions below a test OF THE STUB — green whatever
    // `persistence_replication.js` did. Handing over everything is what makes
    // them a test of the module's own skip. The real driver filtered in SQL
    // (`origin <> $2`) when this was written; since 2026-09-08 it does not
    // either, because the filter hid holes in the sequence
    // (`persistence/persistence_postgres.js`, `changesSince()`), so the
    // module's skip is now the ONLY place that protection lives.
    // -----------------------------------------------------------------------
    changesSince: function (after, limit) {
      log.debug("Entering changesSince().");
      log.debug("Leaving changesSince().");
      return Promise.resolve(rows.filter(function (row) {
        return row.seq > after;
      }).slice(0, limit));
    },
    // No `watchChanges`: the nudge is deliberately absent here, because the
    // whole claim under test is that the POLL is the contract and everything
    // below has to hold without a notification ever arriving.
    changeCeiling: function () {
      log.debug("Entering changeCeiling().");
      log.debug("Leaving changeCeiling().");
      return Promise.resolve(seq);
    }
  };
}

// ---------------------------------------------------------------------------
// `persistence.coordinate` IS RESTART-ONLY, so it is varied through the
// ENVIRONMENT and not through `setOverride()` — which refuses a restart-only
// row, correctly, and would leave every assertion below running against the
// default. That is `tests/keystore.js`'s reasoning beside its own three
// variables, and `config.js` reads `process.env` per call, so this takes
// effect immediately.
//
// It was `setOverride()` in the first version and the last two assertions in
// this file failed because of it — which is the useful half: the refusal is
// SILENT to a caller that does not check, so a test written this way passes
// wherever the default happens to be the value it wanted.
// ---------------------------------------------------------------------------
function coordinate(on) {
  log.debug("Entering coordinate().");
  if (on === null) {
    delete process.env.STS_PERSISTENCE_COORDINATE;
    log.debug("Leaving coordinate().");
    return;
  }
  process.env.STS_PERSISTENCE_COORDINATE = on ? 'true' : 'false';
  log.debug("Leaving coordinate().");
}

async function run(t) {
  log.debug("Entering run().");
  coordinate(true);

  // -------------------------------------------------------------------------
  // 1. A PROCESS DOES NOT APPLY ITS OWN WRITES.
  // -------------------------------------------------------------------------
  t.log.info('=== a process skips its own rows ===');
  replication.reset();
  const driver = fakeDriver('me');
  const applied = [];
  driver.write('me', 'directory', '', 'cn=mine');
  driver.write('them', 'directory', '', 'cn=theirs');

  await replication.start(driver, {
    directory: function (change) {
      log.debug("Entering directory().");
      applied.push(change.key);
      log.debug("Leaving directory().");
    }
  });
  await replication.pull();

  t.equal(applied.join(','), '',
          'NOTHING WAS APPLIED YET — the high-water mark is taken at ' +
          'start(), so a process that has just restored the whole store ' +
          'treats everything already committed as seen rather than replaying ' +
          'the entire history of the deployment on the way up');

  driver.write('me', 'directory', '', 'cn=mine-again');
  driver.write('them', 'directory', '', 'cn=theirs-again');
  await replication.pull();

  t.equal(applied.join(','), 'cn=theirs-again',
          'ANOTHER PROCESS\'S WRITE IS APPLIED AND THIS PROCESS\'S IS NOT. ' +
          'Without the second half, two processes exchange one row for ever: ' +
          'each applies its own write, journals it, flushes it, and wakes ' +
          'the other');

  // -------------------------------------------------------------------------
  // 2. IN COMMIT ORDER.
  // -------------------------------------------------------------------------
  t.log.info('=== in the order they were committed ===');
  replication.reset();
  const ordered = fakeDriver('me');
  const order = [];
  await replication.start(ordered, {
    minted: function (change) {
      log.debug("Entering minted().");
      order.push(change.key);
      log.debug("Leaving minted().");
    }
  });
  ordered.write('them', 'minted', '', 'first');
  ordered.write('them', 'minted', '', 'second');
  ordered.write('them', 'minted', '', 'third');
  await replication.pull();
  t.equal(order.join(','), 'first,second,third',
          'changes arrive in `seq` order — which is COMMIT order, because ' +
          'seq is a bigserial assigned inside the transaction rather than a ' +
          'timestamp taken by whichever process happened to be writing');

  // -------------------------------------------------------------------------
  // 3. THE SAME KEY TWICE IN ONE PAGE IS READ ONCE.
  // -------------------------------------------------------------------------
  t.log.info('=== a key named twice is read once ===');
  replication.reset();
  const noisy = fakeDriver('me');
  let reads = 0;
  await replication.start(noisy, {
    directory: function () {
      log.debug("Entering directory().");
      reads++;
      log.debug("Leaving directory().");
    }
  });
  noisy.write('them', 'directory', '', 'cn=busy');
  noisy.write('them', 'directory', '', 'cn=busy');
  noisy.write('them', 'directory', '', 'cn=busy');
  await replication.pull();
  t.equal(reads, 1,
          'THE PAGE IS COALESCED. A pointer says "look at this key", so ten ' +
          'mentions of one key are one read of the latest state — and the ' +
          'LAST one is also the correct one');

  // -------------------------------------------------------------------------
  // 4. THE HIGH-WATER MARK DOES NOT ADVANCE PAST A FAILURE.
  // -------------------------------------------------------------------------
  t.log.info('=== a failed pull loses nothing ===');
  replication.reset();
  const flaky = fakeDriver('me');
  let attempts = 0;
  const got = [];
  await replication.start(flaky, {
    directory: function (change) {
      log.debug("Entering directory().");
      got.push(change.key);
      log.debug("Leaving directory().");
    }
  });
  flaky.write('them', 'directory', '', 'cn=one');
  const realChanges = flaky.changesSince;
  flaky.changesSince = function () {
    log.debug("Entering changesSince().");
    attempts++;
    log.debug("Leaving changesSince().");
    return Promise.reject(new Error('the database went away'));
  };
  await replication.pull();
  // The read was really tried (#2744): a pull that skipped the store would
  // also apply nothing, and the check below would prove nothing about a
  // failure.
  t.check(attempts >= 1, 'the pull asked the store for its changes',
          'changesSince() was called ' + attempts + ' time(s)');
  t.equal(got.length, 0, 'a pull that could not read applied nothing');
  t.check(replication.status().lastError.indexOf('went away') >= 0,
          'and the failure is REPORTED rather than swallowed — a process ' +
          'that is behind and says it is coordinating is worse than one that ' +
          'admits it',
          replication.status().lastError);

  flaky.changesSince = realChanges;
  await replication.pull();
  t.equal(got.join(','), 'cn=one',
          'AND THE SAME CHANGE IS APPLIED WHEN THE DATABASE COMES BACK. The ' +
          'mark was not advanced, so nothing was skipped — a gap here would ' +
          'be permanent and nothing anywhere would name it');

  // -------------------------------------------------------------------------
  // 5. ONE BAD ROW DOES NOT WEDGE THE PAGE.
  // -------------------------------------------------------------------------
  t.log.info('=== one bad row is not the whole page ===');
  replication.reset();
  const mixed = fakeDriver('me');
  const survived = [];
  await replication.start(mixed, {
    directory: function (change) {
      log.debug("Entering directory().");
      if (change.key === 'cn=poison') {
        throw new Error('this row cannot be applied here');
      }
      survived.push(change.key);
      log.debug("Leaving directory().");
    }
  });
  mixed.write('them', 'directory', '', 'cn=poison');
  mixed.write('them', 'directory', '', 'cn=fine');
  await replication.pull();
  t.equal(survived.join(','), 'cn=fine',
          'THE ROW AFTER THE BAD ONE IS STILL APPLIED. The opposite mistake ' +
          'to the one above, and just as silent: a row that can never be ' +
          'applied would otherwise stop this process at that seq for ever ' +
          'while it went on reporting that it was coordinating');

  // -------------------------------------------------------------------------
  // 5b. A ROW UNDER A DATA KEY THIS THREAD HAS NOT READ YET IS TRIED AGAIN
  // (2026-10-02; up to five more times, a pause between, since 2026-10-27),
  // after the data-key rows are read again — the ordinary cause is a realm
  // another process made a moment ago, whose key row may still be
  // committing. Only that code: any other failure is not retried, and a row
  // that never opens is tried six times and then reported like any other
  // bad row.
  // -------------------------------------------------------------------------
  t.log.info('=== a row under a data key not read yet is tried once more ===');
  replication.reset();
  const sealedRows = fakeDriver('me');
  const tries = {};
  await replication.start(sealedRows, {
    directory: function (change) {
      log.debug("Entering directory().");
      tries[change.key] = (tries[change.key] || 0) + 1;
      const unopened = change.key === 'cn=never' ||
        (change.key === 'cn=late' && tries[change.key] === 1);
      if (unopened) {
        throw errorCodes.mark(new Error('[STS-STORE-0072] does not open'),
                              'STS-STORE-0072');
      }
      if (change.key === 'cn=other') {
        throw new Error('this row cannot be applied here');
      }
      log.debug("Leaving directory().");
    }
  });
  sealedRows.write('them', 'directory', '', 'cn=late');
  sealedRows.write('them', 'directory', '', 'cn=never');
  sealedRows.write('them', 'directory', '', 'cn=other');
  await replication.pull();
  t.equal(tries['cn=late'], 2, '5b1. a row that does not open the first ' +
          'time is applied on the second, after the data keys are read again');
  t.equal(tries['cn=never'], 6, '5b2. a row that never opens is tried ' +
          'six times (the first, and five more after the keys are read ' +
          'again) and no more');
  t.equal(tries['cn=other'], 1, '5b3. any other failure is not retried');

  // -------------------------------------------------------------------------
  // 5c. A DIRECTORY ROW OF A REALM NOT DEFINED HERE WAITS FOR THE REALM
  // (2026-10-27): a realm's entries could reach the change log ahead of its
  // own row, and applied before the realm they were applied resident, then
  // forgotten, then DELETED from the store by the next flush's diff. A
  // page's realm rows go first, and a row of a realm still unknown is held
  // until the realm is defined here.
  // -------------------------------------------------------------------------
  t.log.info('=== a directory row of a realm not yet defined here waits ===');
  replication.reset();
  const early = fakeDriver('me');
  const appliedEarly = [];
  await replication.start(early, {
    directory: function (change) {
      log.debug("Entering directory().");
      appliedEarly.push(change.realm + '/' + change.key);
      log.debug("Leaving directory().");
    },
    realms: function (_change) {
      log.debug("Entering realms().");
      if (!realms.get('early-realm')) {
        realms.create({ id: 'early-realm', name: 'Early realm' });
      }
      log.debug("Leaving realms().");
    }
  });
  early.write('them', 'directory', 'early-realm', 'cn=first');
  await replication.pull();
  t.equal(appliedEarly.length, 0, '5c1. a row of a realm this process does ' +
          'not define is held, not applied');
  t.equal(replication.heldRealmIds().join(','), 'early-realm',
          '5c1b. and heldRealmIds() names the realm it waits for, which ' +
          'the realm load drops at once when the store does not list it');
  early.write('them', 'realms', '', 'early-realm');
  early.write('them', 'directory', 'early-realm', 'cn=second');
  await replication.pull();
  t.equal(appliedEarly.join(','), 'early-realm/cn=second,early-realm/cn=first',
          '5c2. the realm row of a page is applied first, the page\'s own ' +
          'row of that realm after it, and the held row last');
  realms.remove('early-realm');
  early.write('them', 'directory', 'early-realm', 'cn=third');
  await replication.pull();
  t.equal(replication.forgetDeferred('early-realm'), 1,
          '5c3. a realm removed here on another node\'s word drops its ' +
          'held rows, which arrived behind the removal');
  early.write('them', 'realms', '', 'early-realm');
  await replication.pull();
  t.equal(appliedEarly.length, 2, '5c4. and a dropped row is not applied ' +
          'when the realm is defined again');
  realms.remove('early-realm');

  // -------------------------------------------------------------------------
  // 6. AN UNKNOWN KIND IS SKIPPED RATHER THAN FATAL.
  // -------------------------------------------------------------------------
  t.log.info('=== an unknown kind during a rolling upgrade ===');
  replication.reset();
  const future = fakeDriver('me');
  let known = 0;
  await replication.start(future, { directory: function () {
    log.debug("Entering directory().");
    known++;
    log.debug("Leaving directory().");
  } });
  future.write('them', 'something-this-build-has-never-heard-of', '', 'x');
  future.write('them', 'directory', '', 'cn=known');
  await replication.pull();
  t.equal(known, 1,
          'A KIND THIS BUILD DOES NOT KNOW IS SKIPPED AND THE REST OF THE ' +
          'PAGE IS APPLIED — which is the ordinary case during a rolling ' +
          'upgrade, where an older process must not fall over because a ' +
          'newer one wrote something it has never seen');

  // -------------------------------------------------------------------------
  // 7. THE APPLY HAPPENS INSIDE THE RIGHT REALM.
  //
  // This is the single most likely bug in the whole feature. The realm is
  // AMBIENT in this service — `realms.map()` hands out the current realm's
  // partition — so an apply that ran outside a realm context would put realm
  // `acme`'s session into the default realm, silently, and the only symptom
  // would be somebody signed in to the wrong place.
  // -------------------------------------------------------------------------
  t.log.info('=== the apply runs inside the change\'s realm ===');
  realms.create({ id: 'repl-test', name: 'Replication test' });
  replication.reset();
  const realmed = fakeDriver('me');
  let sawRealm = null;
  await replication.start(realmed, {
    minted: function () {
      log.debug("Entering minted().");
      sawRealm = realms.currentId();
      log.debug("Leaving minted().");
    }
  });
  realmed.write('them', 'minted', 'repl-test', 'h\u0000k');
  await replication.pull();
  t.equal(sawRealm, 'repl-test',
          'AN APPLIER RUNS WITH THE CHANGE\'S REALM AMBIENT. Without this ' +
          'every replicated row lands in the default realm\'s partition, ' +
          'which is a wrong answer that looks exactly like a right one');

  // -------------------------------------------------------------------------
  // 8. TURNING IT OFF IS WHAT THIS SERVICE DID BEFORE.
  // -------------------------------------------------------------------------
  t.log.info('=== persistence.coordinate off ===');
  replication.reset();
  coordinate(false);
  const ignored = fakeDriver('me');
  let touched = 0;
  const off = await replication.start(ignored,
                                      { directory: function () {
                                        log.debug("Entering directory().");
                                        touched++;
                                        log.debug("Leaving directory().");
                                      } });
  ignored.write('them', 'directory', '', 'cn=nobody-is-listening');
  await replication.pull();
  t.equal(off.coordinating, false,
          'start() reports that it is not coordinating');
  t.equal(touched, 0,
          'AND NOTHING IS APPLIED — a process alone with its own copy, which ' +
          'is exactly what this service was before 2026-09-06 and is still a ' +
          'supported configuration rather than a degraded one');

  // -------------------------------------------------------------------------
  // 8b. A ROW COMMITTED BEHIND A HOLE IS NOT LEFT UNAPPLIED (2026-09-15).
  //
  // `syncNow()` gave up after two hundred pulls, and a pull that meets a hole
  // returned at once without applying anything past it — so the barrier gave
  // up in a few hundred milliseconds while the transaction behind the hole was
  // still open, and answered from a copy missing a row COMMITTED after it.
  // `sts_acme_enrollment` met it in `dispatch` mode as "There is no such
  // order".
  //
  // **REWRITTEN WHEN feature/46 WAS REBASED ONTO develop.** This section
  // arrived asserting the old reader: that the barrier waits for the hole to
  // fill and applies both rows IN ORDER before the reader is released. The
  // cluster work (#46) replaced that reader — it applies every visible row past
  // a hole at once and asks for the hole again on every pull
  // (`persistence_replication.js`, *PAST THE HOLES, AND BACK FOR THEM*), which
  // is safe because every applier reads the current row — so the failure this
  // section was written about cannot happen: the order row is applied the
  // moment it is visible, hole or no hole. What a reader is owed is every row
  // committed BEFORE it asked; a transaction that commits 400ms after is a
  // concurrent write, and it is applied by the next pull.
  // -------------------------------------------------------------------------
  t.log.info('=== a read barrier waits out a transaction still committing ===');
  // Section 8 turned coordination off; a barrier with none resolves at once.
  coordinate(true);
  replication.reset();
  const holey = fakeDriver('me');
  const seen = [];
  await replication.start(holey, {
    directory: function (change) {
      log.debug("Entering directory().");
      seen.push(change.key);
      log.debug("Leaving directory().");
    }
  });
  holey.write('them', 'directory', '', 'cn=committing');
  holey.write('them', 'directory', '', 'cn=behind-the-hole');
  const late = holey.rows.shift();
  const filled = new Promise(function (resolve) {
    setTimeout(function () {
      holey.rows.unshift(late);
      resolve();
    }, 400);
  });
  const barrierStarted = Date.now();
  const barrier = await replication.syncNow();
  await filled;
  t.check(barrier.caughtUp === true,
          'THE BARRIER CAUGHT UP WITH A HOLE STILL OPEN — it used to give up ' +
          'after two hundred millisecond pulls and answer from a copy missing ' +
          'the row behind the hole',
          JSON.stringify(barrier) + ' after ' +
          (Date.now() - barrierStarted) + 'ms');
  t.check(seen.indexOf('cn=behind-the-hole') >= 0,
          'AND THE ROW COMMITTED BEHIND THE HOLE WAS APPLIED BEFORE THE READER ' +
          'WAS RELEASED — the order row of the ACME failure',
          seen.join(','));
  await replication.pull();
  t.check(seen.indexOf('cn=committing') >= 0,
          'and the row that committed later is applied by the next pull, not ' +
          'skipped', seen.join(','));

  // -------------------------------------------------------------------------
  // 8c. A SLOW PULL DOES NOT HOLD A READER PAST THE DEADLINE (2026-10-07).
  //
  // The barrier waited for a pull in flight to finish and read its deadline
  // only afterwards, so a pull applying a burst of rows held every reader for
  // as long as it ran. In the `cluster` mode a Kerberos AS-REQ waited 20s on
  // one and its client gave up at 10s (`sts_kerberos_rc4`). An applier that
  // takes longer than the deadline stands in for that pull here.
  // -------------------------------------------------------------------------
  t.log.info('=== a slow pull does not hold a reader past the deadline ===');
  replication.reset();
  const slow = fakeDriver('me');
  let slowApplied = false;
  await replication.start(slow, {
    directory: function () {
      log.debug("Entering directory().");
      log.debug("Leaving directory().");
      return new Promise(function (resolve) {
        setTimeout(function () {
          slowApplied = true;
          resolve();
        }, 7000);
      });
    }
  });
  slow.write('them', 'directory', '', 'cn=slow');
  const inFlight = replication.pull();
  const slowStarted = Date.now();
  const slowBarrier = await replication.syncNow();
  const slowTook = Date.now() - slowStarted;
  t.check(slowBarrier.caughtUp === false && slowTook < 5500,
          'THE BARRIER GAVE UP AT ITS DEADLINE WHILE THE PULL WAS STILL ' +
          'RUNNING — it used to wait the whole pull out',
          JSON.stringify(slowBarrier) + ' after ' + slowTook + 'ms');
  t.check(slowApplied === false,
          'and the pull was still running when the reader was released',
          'applied=' + slowApplied);
  await inFlight;
  t.check(slowApplied === true, 'and the pull finished afterwards');

  // -------------------------------------------------------------------------
  // 9. THE ldif STORE CANNOT COORDINATE AND SAYS SO.
  // -------------------------------------------------------------------------
  t.log.info('=== a driver that cannot coordinate ===');
  t.equal(replication.supports({ open: function () {} }), false,
          'a driver with no change log is refused — the ldif store writes ' +
          'whole files and a change log needs a transaction and a sequence');

  // Leave the process as it was found: run.js runs every file in one process.
  coordinate(null);
  replication.reset();
  realms.remove('repl-test');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'replication',
  describe: 'several processes against one store: order, skipping your own, ' +
            'and the failures that are silent',
  run: run
};
