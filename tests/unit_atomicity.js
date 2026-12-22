// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: unit_atomicity.js
//
// ===========================================================================
// ONE BUSINESS OPERATION IS ONE UNIT OF WORK (ASVS 5.0.0 2.3.3, #1590 P1).
//
// A. THE UNITS, against `persistence/write_scope.js` alone, with a store of
//    this file's own (kind `u`), written the way a facade writes: the image,
//    the mutation, the note. The concurrency the design names ships here:
//      A1  two interleaved units on disjoint keys both commit, and nothing
//          is held after;
//      A2  a unit that writes a key another open unit owns depends on it,
//          and its commit waits until that one has committed;
//      A3  a write that would close a cycle dooms the operation begun
//          last (503), which is rolled back, whichever write closed it;
//          the other commits;
//      A4  a unit rolled back takes every unit that wrote on top of it with
//          it, in one pass: the shared key and the dependant's own key go
//          back, and the dependant's wait answers its doom;
//      A5  writer 0 (a job) writing an open unit's key: the unit's abort
//          leaves the job's value (pinned, counted) and puts the rest back;
//      A6  a rollback across an `await`: both writes, either side of it,
//          go back;
//      A7  a wait past `persistence.unitDependencyWaitMs` dooms the waiter;
//      A8  savepoints: an inner abort undoes only the inner writes; an
//          inner commit is merged, and the outer abort then undoes both;
//      A9  `afterCommit()` runs after a commit, never after an abort, and
//          at once with no unit;
//      A10 a write after its unit ended is writer 0's and counted;
//      A10b a write after a SAVEPOINT ended (a promise job's consequence)
//          is the open operation's: kept or undone with it, and undone
//          when the savepoint was rolled back (#2934);
//      A11 a key a save committed while its unit was open keeps its frame:
//          the abort still puts it back, and tells the applier the restore
//          is owed to the store; a commit then frees it;
//      A12 `persistence.atomicUnits` off: `unit()` is the function alone.
//
// B. THE GENERIC FAULT INJECTOR, in a CHILD process running the whole stack
//    on the ldif store (the store modules are one per process, and the
//    directory's before-images come from the store's shadow, which the
//    memory mode does not keep). The test wraps `writeScope.wrote` so that
//    the N-th write made inside the request's unit throws, and drives real
//    multi-step operations for N = 1..k: a SCIM create, a service-account
//    create and a person's `update-fields`. Every N whose answer is a
//    failure (5xx) must leave a full snapshot unchanged: every persisted
//    store's partition of the realm (but the audit log and the call
//    metrics, which are independent of the unit by design), the directory's
//    entries, the realm's settings and the process-wide ones. No flag in
//    the product code: the wrap is this file's.
//
//    Not here, and why: `POST /admin-api/realms/create` builds a realm's
//    key set and certificate authority, whose rows are not in the unit
//    until #1590 P3, and a new realm's existence has no before-image yet;
//    `pki/build` is P3's too.
//
// C. WHAT A 5XX KEEPS, in the same child (full run 48854639083): a route
//    of the test's own behind the barrier. C1 a 500 rolls back; C2 a 500
//    marked a refusal (`noteRefusal()`, WS-Trust's SOAP Sender faults)
//    commits; C3 a 502 rolls back while a write made `independent()` (a
//    relationship's lastError) stays; C4 a 4xx commits. From full run
//    48882837985: C5 a handler that runs the barrier again (the
//    certificate sign-in) stays in its request's one unit; C6 one
//    principal's two requests at once both commit, because an accepted
//    credential's record is written outside the unit; C7 the internal SSF
//    poll beside an operation emitting to its stream both commit, because
//    the stream's counts and log are.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'unit_atomicity',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// A store of this file's own, and the facade's three steps.
function makeStore(scope) {
  log.debug("Entering makeStore().");
  const store = new Map();
  const journalled = [];
  scope.setApplier('u', function (id, image, nextOwner, journal) {
    if (image === undefined) {
      store.delete(id);
    } else {
      store.set(id, image);
    }
    if (journal) {
      journalled.push(id);
    }
  });
  const put = function (key, value) {
    scope.remember('u', key, store.has(key) ? store.get(key) : undefined);
    store.set(key, value);
    scope.wrote('u', key);
  };
  log.debug("Leaving makeStore().");
  return { store: store, put: put, journalled: journalled };
}

function nextTurn() {
  log.debug("Entering nextTurn().");
  log.debug("Leaving nextTurn().");
  return new Promise(function (resolve) {
    setImmediate(resolve);
  });
}

async function theUnits(t) {
  log.debug("Entering theUnits().");
  const scope = require('../persistence/write_scope');
  const config = require('../common/config');
  const s = makeStore(scope);

  // A1. Disjoint keys.
  const a1 = scope.begin('A1 first', null);
  const b1 = scope.begin('A1 second', null);
  scope.run(a1, function () {
    s.put('a1', 'A');
  });
  scope.run(b1, function () {
    s.put('b1', 'B');
  });
  scope.run(a1, function () {
    s.put('a1-2', 'A');
  });
  t.check(!scope.waiting(a1) && !scope.waiting(b1),
          'A1. two units on disjoint keys depend on nothing');
  const a1End = scope.end(a1, 'commit');
  const b1End = scope.end(b1, 'commit');
  t.check(a1End.state === 'committed' && b1End.state === 'committed' &&
          s.store.get('a1') === 'A' && s.store.get('b1') === 'B',
          'A1. both commit and keep what they wrote',
          JSON.stringify([a1End, b1End]));
  // The frames stay for the save that has not happened here: release them
  // as a save that read everything would.
  ['a1', 'a1-2', 'b1'].forEach(function (key) {
    scope.releaseKey('u', key, scope.takePosition() + 1);
  });
  t.check(['a1', 'a1-2', 'b1'].every(function (key) {
    return scope.owner('u', key) === 0;
  }) && a1.state === 'committed' && b1.state === 'committed',
          'A1. nothing is held once their saves are released',
          JSON.stringify(scope.stats()));

  // A2. One key: the later unit waits for the earlier one.
  s.store.set('k2', 'orig');
  const a2 = scope.begin('A2 first', null);
  const b2 = scope.begin('A2 second', null);
  scope.run(a2, function () {
    s.put('k2', 'A');
  });
  scope.run(b2, function () {
    s.put('k2', 'B');
  });
  t.check(scope.waiting(b2) && !scope.waiting(a2),
          'A2. the second writer of a key depends on the first');
  let b2Ready = 'pending';
  const b2Wait = scope.ready(b2, 5000).then(function (doom) {
    b2Ready = doom;
  });
  await nextTurn();
  t.check(b2Ready === 'pending',
          'A2. and its commit waits while the first is open');
  scope.end(a2, 'commit');
  await b2Wait;
  t.check(b2Ready === null,
          'A2. the first commits, and the wait answers that it may commit',
          JSON.stringify(b2Ready));
  scope.end(b2, 'commit');
  t.check(s.store.get('k2') === 'B', 'A2. the second\'s value stands');

  // A3. A cycle closed by the unit begun last: that unit is doomed.
  s.store.set('c1', 'orig1');
  s.store.set('c2', 'orig2');
  const a3 = scope.begin('A3 first', null);
  const b3 = scope.begin('A3 second', null);
  scope.run(a3, function () {
    s.put('c1', 'A');
  });
  scope.run(b3, function () {
    s.put('c2', 'B');
  });
  scope.run(a3, function () {
    s.put('c2', 'A on B');
  });
  scope.run(b3, function () {
    s.put('c1', 'B on A');
  });
  const b3Doom = scope.refusal(b3);
  t.check(!!b3Doom && b3Doom.code === 'STS-STORE-0195' && b3Doom.refuse,
          'A3. the write that would close a cycle dooms its writer, ' +
          'refused 503 (STS-STORE-0195)', JSON.stringify(b3Doom));
  t.check(!scope.refusal(a3), 'A3. the other unit is not doomed');
  const b3End = scope.end(b3, 'commit');
  t.check(b3End.state === 'rolledBack' &&
          s.store.get('c1') === 'A' && s.store.get('c2') === 'A on B',
          'A3. the doomed unit\'s commit is a rollback of its own writes, ' +
          'and the other\'s stand', JSON.stringify([b3End,
            s.store.get('c1'), s.store.get('c2')]));
  const a3End = scope.end(a3, 'commit');
  t.check(a3End.state === 'committed',
          'A3. the other unit commits', JSON.stringify(a3End));

  // A3b. The same cycle closed by the unit begun FIRST (two presentations
  // of one authorization code): the one begun last is still the one
  // doomed, and the first one's write stands.
  s.store.set('e1', 'orig1');
  s.store.set('e2', 'orig2');
  const first = scope.begin('A3b first', null);
  const later = scope.begin('A3b later', null);
  scope.run(first, function () {
    s.put('e1', 'first');
  });
  scope.run(later, function () {
    s.put('e1', 'later on first');
    s.put('e2', 'later');
  });
  scope.run(first, function () {
    s.put('e2', 'first on later');
  });
  const laterDoom = scope.refusal(later);
  t.check(!!laterDoom && laterDoom.code === 'STS-STORE-0195' &&
          !scope.refusal(first) && !scope.waiting(first),
          'A3b. the first unit closing the cycle dooms the one begun last, ' +
          'and does not wait for it', JSON.stringify(laterDoom));
  const laterEnd = scope.end(later, 'commit');
  t.check(laterEnd.state === 'rolledBack' &&
          s.store.get('e1') === 'first' &&
          s.store.get('e2') === 'first on later',
          'A3b. the later unit is rolled back and the first one\'s writes ' +
          'stand', JSON.stringify([s.store.get('e1'), s.store.get('e2')]));
  t.check(scope.end(first, 'commit').state === 'committed',
          'A3b. the first unit commits');

  // A4. A cascade: rolling back the first takes the second with it.
  s.store.set('d1', 'orig');
  s.store.delete('d2');
  const a4 = scope.begin('A4 first', null);
  const b4 = scope.begin('A4 second', null);
  scope.run(a4, function () {
    s.put('d1', 'A');
  });
  scope.run(b4, function () {
    s.put('d1', 'B read A');
    s.put('d2', 'B own');
  });
  let b4Ready = 'pending';
  const b4Wait = scope.ready(b4, 5000).then(function (doom) {
    b4Ready = doom;
  });
  await nextTurn();
  scope.end(a4, 'abort', 'a test failure');
  await b4Wait;
  t.check(s.store.get('d1') === 'orig' && !s.store.has('d2'),
          'A4. the first\'s abort puts back the shared key and the ' +
          'dependant\'s own key in one pass',
          JSON.stringify([s.store.get('d1'), s.store.get('d2')]));
  t.check(!!b4Ready && b4Ready.code === 'STS-STORE-0194' && b4Ready.refuse,
          'A4. the dependant\'s wait answers its doom, 503 (STS-STORE-0194)',
          JSON.stringify(b4Ready));
  const b4End = scope.end(b4, 'commit');
  t.check(b4End.state === 'rolledBack' && s.store.get('d1') === 'orig',
          'A4. and its end is a rollback', JSON.stringify(b4End));

  // A5. Writer 0 on an open unit's key.
  s.store.set('p1', 'orig');
  s.store.set('p2', 'orig');
  const pinnedBefore = scope.unitStats().pinned;
  const a5 = scope.begin('A5', null);
  scope.run(a5, function () {
    s.put('p1', 'A');
    s.put('p2', 'A');
  });
  s.put('p1', 'job read A');
  scope.end(a5, 'abort', 'a test failure');
  t.check(s.store.get('p1') === 'job read A' && s.store.get('p2') === 'orig',
          'A5. the job\'s write stands and the unit\'s other key goes back',
          JSON.stringify([s.store.get('p1'), s.store.get('p2')]));
  t.check(scope.unitStats().pinned === pinnedBefore + 1,
          'A5. the pinned key is counted (STS-STORE-0197)',
          JSON.stringify(scope.unitStats()));

  // A6. Across an await.
  s.store.set('w1', 'orig');
  s.store.delete('w2');
  let threw = false;
  try {
    await scope.unit('A6', async function () {
      s.put('w1', 'before the await');
      await nextTurn();
      s.put('w2', 'after the await');
      throw new Error('a step after the await failed');
    });
  } catch (e) {
    log.debug("Caught in theUnits(): " + ((e && e.message) || e));
    threw = /after the await/.test(String(e && e.message));
  }
  t.check(threw && s.store.get('w1') === 'orig' && !s.store.has('w2'),
          'A6. a unit that fails after an await puts back the writes made ' +
          'on both sides of it',
          JSON.stringify([threw, s.store.get('w1'), s.store.get('w2')]));

  // A7. A wait past its bound.
  const a7 = scope.begin('A7 first', null);
  const b7 = scope.begin('A7 second', null);
  scope.run(a7, function () {
    s.put('t1', 'A');
  });
  scope.run(b7, function () {
    s.put('t1', 'B');
  });
  // The bound's timer is unref'd (a wait holds no process up); this one
  // keeps the test's own process alive across it.
  const keep = setTimeout(function () {
    log.debug("A7's keep-alive ran out.");
  }, 5000);
  const b7Doom = await scope.ready(b7, 20);
  clearTimeout(keep);
  t.check(!!b7Doom && b7Doom.code === 'STS-STORE-0196' && b7Doom.refuse,
          'A7. a wait past the bound dooms the waiter, 503 (STS-STORE-0196)',
          JSON.stringify(b7Doom));
  scope.end(b7, 'commit');
  scope.end(a7, 'commit');
  t.check(s.store.get('t1') === 'A',
          'A7. the waiter is rolled back to the first unit\'s value',
          s.store.get('t1'));

  // A8. Savepoints.
  s.store.set('s1', 'orig');
  s.store.set('s2', 'orig');
  s.store.set('s3', 'orig');
  const outer = scope.begin('A8', null);
  scope.run(outer, function () {
    s.put('s1', 'outer');
    try {
      scope.unit('A8 inner refused', function () {
        s.put('s2', 'inner refused');
        throw new Error('the inner step refused');
      });
    } catch (e) {
      log.debug("Caught in theUnits(): " + ((e && e.message) || e));
    }
    scope.unit('A8 inner kept', function () {
      s.put('s3', 'inner kept');
      s.put('s1', 'outer then inner');
    });
  });
  t.check(s.store.get('s1') === 'outer then inner' &&
          s.store.get('s2') === 'orig' && s.store.get('s3') === 'inner kept',
          'A8. an inner abort undoes only the inner writes, an inner ' +
          'commit keeps them', JSON.stringify(Array.from(s.store.entries())
            .filter(function (pair) {
              return pair[0].charAt(0) === 's';
            })));
  scope.end(outer, 'abort', 'a test failure');
  t.check(s.store.get('s1') === 'orig' && s.store.get('s3') === 'orig',
          'A8. the outer abort then undoes the merged inner writes too, to ' +
          'the value before both',
          JSON.stringify([s.store.get('s1'), s.store.get('s3')]));

  // A8b. A savepoint the STORE rolls back fails (#2737): its write closes a
  // cycle, which dooms the savepoint rather than its operation, and the
  // operation is told — it threw nothing until then, its writes undone and
  // the operation's others committed.
  s.store.set('x1', 'orig1');
  s.store.set('x2', 'orig2');
  const ax = scope.begin('A8b first', null);
  const bx = scope.begin('A8b second', null);
  scope.run(ax, function () {
    s.put('x1', 'A');
  });
  scope.run(bx, function () {
    s.put('x2', 'B');
  });
  scope.run(ax, function () {
    s.put('x2', 'A on B');
  });
  let savepointErr = null;
  scope.run(bx, function () {
    try {
      scope.unit('A8b savepoint', function () {
        s.put('x1', 'B on A, in a savepoint');
      });
    } catch (e) {
      log.debug("Caught in theUnits(): " + ((e && e.message) || e));
      savepointErr = e;
    }
  });
  t.check(!!savepointErr && savepointErr.unitRefused === true &&
          savepointErr.code === 'STS-STORE-0195' &&
          s.store.get('x1') === 'A',
          'A8b. a savepoint whose write closed a cycle throws the refusal ' +
          '(STS-STORE-0195) rather than answering, and its write is undone',
          JSON.stringify({ code: savepointErr && savepointErr.code,
                           x1: s.store.get('x1') }));
  scope.end(bx, 'abort', 'the savepoint failed');
  scope.end(ax, 'commit');

  // A9. After commit.
  const ran = [];
  const a9 = scope.begin('A9 commits', null);
  scope.run(a9, function () {
    scope.afterCommit(function () {
      ran.push('committed');
    });
  });
  const b9 = scope.begin('A9 aborts', null);
  scope.run(b9, function () {
    scope.afterCommit(function () {
      ran.push('aborted');
    });
  });
  t.check(ran.length === 0, 'A9. nothing runs while the units are open');
  scope.end(a9, 'commit');
  scope.end(b9, 'abort', 'a test failure');
  scope.afterCommit(function () {
    ran.push('no unit');
  });
  t.check(JSON.stringify(ran) === JSON.stringify(['committed', 'no unit']),
          'A9. the committed unit\'s effect ran, the aborted one\'s never ' +
          'did, and one with no unit ran at once', JSON.stringify(ran));

  // A10. A write after the end.
  const afterBefore = scope.unitStats().writesAfterEnd;
  const a10 = scope.begin('A10', null);
  scope.end(a10, 'commit');
  const framesBefore = scope.stats().frames;
  scope.run(a10, function () {
    s.put('late', 'after the end');
  });
  t.check(scope.unitStats().writesAfterEnd === afterBefore + 1 &&
          scope.stats().frames === framesBefore &&
          scope.owner('u', 'late') === 0,
          'A10. a write after its unit ended is no operation\'s, keeps no ' +
          'frame, and is counted (STS-STORE-0193)',
          JSON.stringify(scope.unitStats()));

  // A10b. A write after a SAVEPOINT ended (#2934): a consequence run in a
  // promise job, after the savepoint's function returned. It belongs to the
  // operation still open around it, and is undone with the savepoint when
  // that was rolled back.
  s.store.set('L1', 'orig');
  s.store.set('L2', 'orig');
  s.store.set('L3', 'orig');
  const a10b = scope.begin('A10b outer', null);
  let keptInner = null;
  let undoneInner = null;
  scope.run(a10b, function () {
    keptInner = scope.begin('A10b kept', a10b);
    scope.end(keptInner, 'commit');
    undoneInner = scope.begin('A10b undone', a10b);
    scope.end(undoneInner, 'abort', 'the savepoint failed');
  });
  scope.run(keptInner, function () {
    s.put('L1', 'after a committed savepoint');
  });
  scope.run(undoneInner, function () {
    s.put('L2', 'after a rolled-back savepoint');
  });
  const lateUndoneAt = s.store.get('L2');
  // The review of #2937: the doomed savepoint is not one of the
  // operation's own (`outside()` refused on children), and a late job after
  // a committed savepoint is IN the operation for `insideUnit()` and
  // `compensate()` as its writes are.
  const lateSeen = { children: a10b.children.size };
  scope.run(keptInner, function () {
    lateSeen.inside = scope.insideUnit('A10b test send') !== '';
    lateSeen.compensated = scope.compensate(function () {
      lateSeen.ran = true;
    });
  });
  await new Promise(function (resolve) {
    setImmediate(resolve);
  });
  t.check(lateUndoneAt === 'after a rolled-back savepoint' &&
          s.store.get('L2') === 'orig' &&
          s.store.get('L1') === 'after a committed savepoint',
          'A10b. a write after a rolled-back savepoint is undone in the ' +
          'next turn; one after a committed savepoint stands with its ' +
          'operation', JSON.stringify([s.store.get('L1'), lateUndoneAt,
                                       s.store.get('L2')]));
  scope.run(undoneInner, function () {
    s.put('L3', 'later still');
  });
  scope.end(a10b, 'abort', 'a test failure');
  t.check(lateSeen.children === 0 && lateSeen.inside === true &&
          lateSeen.compensated === true && lateSeen.ran === true,
          'A10b. the doomed savepoint is not counted as one of the ' +
          'operation\'s savepoints, and a late job after a committed one ' +
          'is inside the operation for insideUnit() and compensate() (its ' +
          'compensation ran at the rollback)', JSON.stringify(lateSeen));
  t.check(s.store.get('L1') === 'orig' && s.store.get('L3') === 'orig',
          'A10b. the operation\'s rollback undoes the write after its ' +
          'committed savepoint, and the operation\'s end undoes what ' +
          'followed a rolled-back one before it is decided (no longer no ' +
          'operation\'s)', JSON.stringify([s.store.get('L1'),
                                            s.store.get('L3')]));

  // A11. A key a save committed while the unit was open.
  s.store.set('v1', 'orig');
  const a11 = scope.begin('A11', null);
  scope.run(a11, function () {
    s.put('v1', 'A');
  });
  scope.releaseKey('u', 'v1', scope.takePosition() + 1);
  s.journalled.length = 0;
  scope.end(a11, 'abort', 'a test failure');
  t.check(s.store.get('v1') === 'orig' &&
          s.journalled.indexOf('v1') >= 0,
          'A11. an abort puts back a key a save already committed, and ' +
          'tells the applier the restore is owed to the store',
          JSON.stringify([s.store.get('v1'), s.journalled]));
  const b11 = scope.begin('A11 commit', null);
  scope.run(b11, function () {
    s.put('v2', 'B');
  });
  scope.releaseKey('u', 'v2', scope.takePosition() + 1);
  const heldOpen = scope.stats().frames;
  scope.end(b11, 'commit');
  t.check(scope.stats().frames === heldOpen - 1 &&
          scope.owner('u', 'v2') === 0,
          'A11. a commit frees the frame its save had committed',
          JSON.stringify(scope.stats()));

  // A12. The switch.
  config.setOverride('persistence.atomicUnits', false);
  let inside = 'unset';
  try {
    inside = scope.unit('A12', function () {
      return scope.current();
    });
  } finally {
    config.clearOverride('persistence.atomicUnits');
  }
  t.check(inside === null,
          'A12. with persistence.atomicUnits off, unit() opens nothing',
          String(inside));
  const mine = [a1, b1, a2, b2, a3, b3, first, later, a4, b4, a5, a7, b7,
                outer, a9, b9, a10, a11, b11];
  t.check(mine.every(function (u) {
    return u.state !== 'open';
  }), 'every unit of A has ended', JSON.stringify(mine.map(function (u) {
    return u.name + ':' + u.state;
  })));
  scope.setApplier('u', null);
  log.debug("Leaving theUnits().");
}

// ---------------------------------------------------------------------------
// B. THE FAULT INJECTOR, in a child of its own.
// ---------------------------------------------------------------------------
function childMain() {
  /* eslint-disable no-console */
  const ROOT_DIR = process.env.UA_ROOT;
  const OUT = process.env.UA_OUT;
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function call(port, method, urlPath, headers, body) {
    return new Promise(function (resolve) {
      const data = body === undefined ? null
        : Buffer.from(JSON.stringify(body));
      const head = Object.assign({ accept: 'application/json' }, headers);
      if (data) {
        head['content-type'] = 'application/json';
        head['content-length'] = String(data.length);
      }
      const req = http.request({ host: '127.0.0.1', port: port,
                                 method: method, path: urlPath,
                                 headers: head }, function (res) {
        let raw = '';
        res.on('data', function (d) { raw += d; });
        res.on('end', function () {
          let json = null;
          try {
            json = JSON.parse(raw);
          } catch (e) {
            // Not JSON: the raw body is on the result, and this child has
            // no logger; the parse error is carried beside it.
            json = { notJson: String((e && e.message) || e) };
          }
          resolve({ status: res.statusCode, raw: raw, json: json });
        });
      });
      req.on('error', function (e) {
        resolve({ status: 0, raw: String(e && e.message), json: null });
      });
      if (data) {
        req.write(data);
      }
      req.end();
    });
  }
  const settle = function () {
    return new Promise(function (r) { setTimeout(r, 30); });
  };

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const config = require(ROOT_DIR + '/common/config');
    const realms = require(ROOT_DIR + '/common/realms');
    const persistence = require(ROOT_DIR + '/persistence/persistence');
    const writeScope = require(ROOT_DIR + '/persistence/write_scope');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const HttpStatus = require(ROOT_DIR + '/common/http_status');
    await persistence.start();
    config.setOverride('adminApi.authRequired', false);

    // EVERYTHING THE REALM HOLDS, as one comparable text. The audit ring
    // and its counters, and the call metrics, are written outside the unit
    // on purpose (the attempt is a fact); a store whose rows carry the
    // instant they were read is a cache of the clock.
    const INDEPENDENT = /^(audit\.|admin_stats\.calls|admin_stats\.callTotals|xacml_monitor|request_budget|protocol_repeats|risk\.|rate\.|ratelimit)/;
    const CALL_COUNTERS = ['callTotal', 'callPathsDropped', 'healthProbes'];
    const snapshot = function () {
      return realms.run(realms.DEFAULT_REALM, function () {
        const out = {};
        realms.handles().forEach(function (row) {
          if (INDEPENDENT.test(row.handle) ||
              typeof row.dump !== 'function') {
            return;
          }
          try {
            // The call counters share a row with the realm's others; the
            // call is a fact and is never rolled back.
            // In key order: a row put back is re-inserted at the end of
            // its Map, which is the same contents.
            const rows = row.dump('default');
            const text = function (one) {
              return JSON.stringify(one, function (key, value) {
                return CALL_COUNTERS.indexOf(key) >= 0 ? undefined : value;
              });
            };
            out['m:' + row.handle] = Array.isArray(rows)
              ? JSON.stringify(rows.map(text).sort()) : text(rows);
          } catch (e) {
            out['m:' + row.handle] = 'unreadable: ' + (e && e.message);
          }
        });
        // Every entry of the realm (#1590 P2: this read a function the
        // directory never had, and compared an empty list).
        const entries = [];
        ldap.entries.realmMap('default').forEach(function (entry, key) {
          entries.push([key, entry]);
        });
        out.directory = JSON.stringify(entries.map(function (one) {
          return JSON.stringify(one);
        }).sort());
        const realm = realms.get('default');
        out.realm = JSON.stringify(realm && realm.overrides);
        out.settings = JSON.stringify(config.persistableOverrides());
        return out;
      });
    };
    const differences = function (a, b) {
      const keys = new Set(Object.keys(a).concat(Object.keys(b)));
      return Array.from(keys).filter(function (key) {
        return a[key] !== b[key];
      });
    };

    // THE INJECTOR: the N-th write inside a unit made by the operation
    // under test throws. Counting starts when `armed` is set, and only
    // writes inside a unit count, so the barrier's own and a job's do not.
    let armed = false;
    let count = 0;
    let failAt = 0;
    const wrote = writeScope.wrote;
    writeScope.wrote = function (_kind, _id) {
      const out = wrote.apply(writeScope, arguments);
      if (armed && writeScope.current()) {
        count += 1;
        if (count === failAt) {
          throw new Error('the injected fault at write ' + count);
        }
      }
      return out;
    };

    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const scim = { authorization: 'Basic ' +
      Buffer.from('ua-scim-caller:anything').toString('base64') };
    ldap.createUser('ua-scim-caller', { invent: false });
    ldap.createUser('ua-owner', { invent: false });
    ldap.createUser('ua-person', { invent: false });

    // THE CALLER'S OWN SIGN-IN IS NOT THE OPERATION'S. A SCIM credential is
    // accepted through `authn.startSession()` (a session touched, its CAEP
    // signal queued, the caller noted), which happens on every call, read
    // or write, whether the operation then stands or not. A read that
    // writes nothing else names those stores; they are left out of the SCIM
    // comparison, and listed in its detail so a reader sees what was.
    const control = async function () {
      await call(port, 'GET', '/scim/v2/Users?count=1', scim);
      await settle();
      const before = snapshot();
      const afterEnd = writeScope.unitStats().writesAfterEnd;
      await call(port, 'GET', '/scim/v2/Users?count=1', scim);
      await settle();
      return { keys: differences(before, snapshot()),
               afterEnd: writeScope.unitStats().writesAfterEnd - afterEnd };
    };
    const scimSignIn = await control();

    const OPERATIONS = [
      { name: 'a SCIM create', signIn: scimSignIn,
        send: function (n) {
          return call(port, 'POST', '/scim/v2/Users', scim, {
            schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'],
            userName: 'ua-scim-' + n });
        } },
      { name: 'a service-account create',
        send: function (n) {
          return call(port, 'POST', '/admin-api/users/create', {}, {
            username: 'ua-svc-' + n, invent: false, credential: 'none',
            serviceAccount: true, owners: ['ua-owner'] });
        } },
      { name: 'a person\'s update-fields',
        send: function (n) {
          return call(port, 'POST', '/admin-api/users/update-fields', {}, {
            user: 'ua-person', fields: { title: 'title ' + n,
              mobile: ['+1 555 01' + String(n).padStart(2, '0')] } });
        } }
    ];
    for (const op of OPERATIONS) {
      // The writes a clean run makes, which bounds N.
      armed = true;
      count = 0;
      failAt = 0;
      const clean = await op.send(0);
      armed = false;
      const k = count;
      await settle();
      note(clean.status >= HttpStatus.OK &&
           clean.status < HttpStatus.MULTIPLE_CHOICES && k > 0,
           'B. ' + op.name + ' succeeds unfaulted, making ' + k +
           ' write(s) in its unit', clean.status + ' ' +
           clean.raw.slice(0, 300));
      let failures = 0;
      const unequal = [];
      const statuses = [];
      for (let n = 1; n <= k; n += 1) {
        const before = snapshot();
        armed = true;
        count = 0;
        failAt = n;
        const answer = await op.send(n);
        armed = false;
        failAt = 0;
        await settle();
        statuses.push(n + ':' + answer.status);
        if (answer.status < HttpStatus.INTERNAL_SERVER_ERROR) {
          // The operation caught the fault and answered as it chose; what
          // it wrote is its own business outcome.
          continue;
        }
        failures += 1;
        const diff = differences(before, snapshot()).filter(function (key) {
          return !(op.signIn && op.signIn.keys.indexOf(key) >= 0);
        });
        if (diff.length) {
          unequal.push('N=' + n + ': ' + diff.join(', '));
        }
      }
      note(failures > 0,
           'B. ' + op.name + ': at least one injected fault fails it',
           failures + ' of ' + k + ' (' + statuses.join(' ') + ')');
      note(unequal.length === 0,
           'B. ' + op.name + ': every run the fault failed left the ' +
           'realm exactly as it was' + (op.signIn
             ? ' (but for the caller\'s sign-in: ' +
               (op.signIn.keys.join(', ') || 'nothing') + ')' : ''),
           unequal.join('; ').slice(0, 1500));
    }
    writeScope.wrote = wrote;

    // C. WHAT A 5XX KEEPS (full run 48854639083): a route of this child's
    // own behind the barrier, writing a store of its own.
    const kept = new Map();
    writeScope.setApplier('uac', function (id, image) {
      if (image === undefined) {
        kept.delete(id);
      } else {
        kept.set(id, image);
      }
    });
    const put = function (key, value) {
      writeScope.remember('uac', key, kept.has(key) ? kept.get(key)
        : undefined);
      kept.set(key, value);
      writeScope.wrote('uac', key);
    };
    const barrier = require(ROOT_DIR + '/cluster/cluster_barrier');
    app.post('/ua-test/answer', function (req, res) {
      const q = req.query || {};
      put(String(q.key), 'written');
      if (q.outside) {
        writeScope.independent(function () {
          put(String(q.key) + '-why', 'recorded');
        });
      }
      if (q.refusal) {
        barrier.noteRefusal(res, 'a test refusal');
      }
      res.status(Number(q.status)).json({ answered: Number(q.status) });
    });
    const answer = async function (query) {
      const got = await call(port, 'POST', '/ua-test/answer?' + query, {},
                             {});
      await settle();
      return got;
    };
    let got = await answer('key=c1&status=500');
    note(got.status === HttpStatus.INTERNAL_SERVER_ERROR && !kept.has('c1'),
         'C1. a 500 rolls back what its operation wrote',
         got.status + ' ' + JSON.stringify(Array.from(kept.entries())));
    got = await answer('key=c2&status=500&refusal=1');
    note(got.status === HttpStatus.INTERNAL_SERVER_ERROR &&
         kept.get('c2') === 'written',
         'C2. a 500 marked a refusal (a SOAP Sender fault) commits, as a ' +
         '4xx does — the delegation act a WS-Trust refusal records',
         got.status + ' ' + JSON.stringify(Array.from(kept.entries())));
    got = await answer('key=c3&status=502&outside=1');
    note(got.status === HttpStatus.BAD_GATEWAY && !kept.has('c3') &&
         kept.get('c3-why') === 'recorded',
         'C3. a 502 rolls back, and what was written outside its unit ' +
         '(a federation relationship\'s lastError) stays',
         got.status + ' ' + JSON.stringify(Array.from(kept.entries())));
    got = await answer('key=c4&status=400');
    note(got.status === HttpStatus.BAD_REQUEST && kept.get('c4') === 'written',
         'C4. a 4xx commits',
         got.status + ' ' + JSON.stringify(Array.from(kept.entries())));

    // C5. THE BARRIER RUN AGAIN BY A HANDLER (full run 48882837985):
    // `tls_server.js`'s certificate sign-in calls the middleware itself. A
    // second unit of the same request wrote the key the first one owned
    // and waited for it, which waited for its answer: 503 after
    // unitDependencyWaitMs. Shortened here so a regression costs a second.
    config.setOverride('persistence.unitDependencyWaitMs', '1000');
    app.post('/ua-test/again', function (req, res) {
      put('c5', 'outer');
      barrier.middleware()(req, res, function () {
        put('c5', 'inner');
        res.status(HttpStatus.OK).json({ answered: 200 });
      });
    });
    const begunBefore = writeScope.unitStats().begun;
    got = await call(port, 'POST', '/ua-test/again', {}, {});
    await settle();
    const begun = writeScope.unitStats().begun - begunBefore;
    note(got.status === HttpStatus.OK &&
         kept.get('c5') === 'inner' && begun === 1,
         'C5. a handler that runs the barrier again stays in its ' +
         'request\'s one unit — the certificate sign-in (STS-STORE-0196)',
         got.status + ' ' + kept.get('c5') + ', units begun ' + begun);

    // C6. ONE PRINCIPAL'S TWO REQUESTS AT ONCE (full run 48882837985):
    // each records an accepted credential, waits, writes its own key and
    // records again, so the two interleave around the writes
    // `recordAuthentication()` makes. While those were the operation's,
    // the second request's record wrote on top of the first's and the
    // first's then on top of the second's: a cycle, one of them 503
    // (STS-STORE-0195) — the console's GET /admin-api/me beside GET
    // /admin-api/console, a SCIM client's GET beside its PUT.
    const adminStats = require(ROOT_DIR + '/common/admin_stats');
    app.post('/ua-test/auth', function (req, res) {
      const q = req.query || {};
      const who = String(q.who);
      adminStats.recordAuthentication({ presented: who,
                                        protocol: 'unit atomicity',
                                        method: 'test' });
      setTimeout(function () {
        put(String(q.key), 'written');
        adminStats.recordAuthentication({ presented: who,
                                          protocol: 'unit atomicity',
                                          method: 'test' });
        res.status(HttpStatus.OK).json({ answered: 200 });
      }, Number(q.wait) || 0);
    });
    const both = async function (first, second) {
      const answers = await Promise.all([
        call(port, 'POST', '/ua-test/auth?' + first, {}, {}),
        call(port, 'POST', '/ua-test/auth?' + second, {}, {})
      ]);
      await settle();
      return answers;
    };
    const statuses = function (pair) {
      return pair.map(function (p) { return p.status; }).join(',');
    };
    let pair = await both('who=ua-carol&key=c6a&wait=80',
                          'who=ua-carol&key=c6b&wait=10');
    note(pair[0].status === HttpStatus.OK && pair[1].status === HttpStatus.OK &&
         kept.get('c6a') === 'written' && kept.get('c6b') === 'written',
         'C6. one principal\'s two requests at once both commit: an ' +
         'accepted credential\'s record is no operation\'s',
         statuses(pair) + ' ' + kept.get('c6a') + ' ' + kept.get('c6b'));

    // C7. THE INTERNAL SSF POLL BESIDE AN OPERATION THAT EMITS (full run
    // 48882837985: POST /ssf/poll from 127.0.0.1 refused 0195 about 150
    // times a run). The emitter queues an event to a poll stream, waits,
    // and queues another; the poll, between them, delivers the first.
    // Both write the stream's record — its counts, its log — and while
    // those writes were the operations', the emitter's second wrote on
    // top of the poll's: a cycle, and the poll, begun last, was 503.
    const streams = require(ROOT_DIR + '/ssf/ssf_streams');
    const made = streams.createStream(
      { delivery: { method: 'urn:ietf:rfc:8936' } },
      { issuer: 'https://sts.test', principal: 'ua-receiver',
        audience: 'https://receiver.test/ua' });
    const streamId = made.ok ? made.stream.stream_id : '';
    let jtis = 0;
    const emit = function () {
      const record = streams.getStream(streamId);
      const jti = 'ua-set-' + (jtis += 1);
      streams.countEvent(record, 'https://ua.test/event');
      return streams.enqueue(record, { jti: jti, token: 'ua.' + jti,
        claims: { jti: jti }, queuedAt: new Date().toISOString(),
        deliveredAt: '', counted: false });
    };
    app.post('/ua-test/emit', function (req, res) {
      emit();
      setTimeout(function () {
        put('c7-emit', 'written');
        emit();
        res.status(HttpStatus.OK).json({ answered: 200 });
      }, 80);
    });
    app.post('/ua-test/poll', function (req, res) {
      setTimeout(function () {
        const out = streams.poll(streams.getStream(streamId),
                                 { maxEvents: 10 });
        put('c7-poll', 'written');
        res.status(HttpStatus.OK).json({ sets: Object.keys(out.sets || {}) });
      }, 20);
    });
    pair = await Promise.all([
      call(port, 'POST', '/ua-test/emit', {}, {}),
      call(port, 'POST', '/ua-test/poll', {}, {})
    ]);
    await settle();
    note(made.ok && pair[0].status === HttpStatus.OK &&
         pair[1].status === HttpStatus.OK &&
         kept.get('c7-emit') === 'written' &&
         kept.get('c7-poll') === 'written' &&
         (pair[1].json.sets || []).length === 1,
         'C7. the internal SSF poll beside an operation emitting to its ' +
         'stream: both commit, the first event delivered',
         JSON.stringify(made.errors || []) + ' ' + statuses(pair) + ' ' +
         JSON.stringify(pair[1].json));
    if (streamId) {
      streams.removeStream(streamId);
    }
    config.clearOverride('persistence.unitDependencyWaitMs');

    note(writeScope.unitStats().open === 0,
         'B. no unit is left open', JSON.stringify(writeScope.unitStats()));
    server.close();
    await persistence.stop();
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the child threw',
                    detail: String((e && e.stack) || e) });
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function inAChild(t) {
  log.debug("Entering inAChild().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-unit-'));
  const out = path.join(dir, 'out.json');
  const data = path.join(dir, 'data');
  fs.mkdirSync(data);
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|ADMIN_API_|CONFIG_FILE$)/
      .test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const fs = require("fs"); (' + childMain.toString() + ')()'], {
      env: Object.assign(clean, {
        LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal', UA_ROOT: ROOT,
        UA_OUT: out, STS_PERSISTENCE_MODE: 'ldif',
        STS_PERSISTENCE_DATA_DIR: data, STS_PERSISTENCE_WRITE_DELAY: '0' }),
      encoding: 'utf8', timeout: 600000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    // No report: the child died before writing one, reported below with
    // its exit status and stderr.
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
    findings = null;
  }
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings), 'B. the child process reported',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-1500))) {
    log.debug("Leaving inAChild().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  t.check(findings.length >= 17, 'B. every assertion ran',
          String(findings.length));
  log.debug("Leaving inAChild().");
}

async function run(t) {
  log.debug("Entering run().");
  await theUnits(t);
  inAChild(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unit_atomicity',
  describe: 'one business operation is one unit of work (#1590 P1): ' +
            'dependencies, cascades, cycles, savepoints, writer-0 steals ' +
            'and rollback across an await; and a fault injected at every ' +
            'write of a SCIM create, a service-account create and a ' +
            'person\'s update-fields leaves the realm as it was',
  run: run
};
