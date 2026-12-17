// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// tests/account_activity_nodes.js — ONE PERSON'S ACTIVITY ROW, FILED AT TWO
// NODES (#1590, ASVS 5.0.0 2.3.3 and 14.2.7).
//
// `account_review.activity` was written whole by every act that filed it,
// after an await, so the entry watcher filing a lock with a copy from before
// a sign-in at another node wrote the old `last` back (the person read as
// dormant early), and the other order lost the lock. Two AccountReview
// instances, each with its own copy of the store:
//
//   A  a sign-in at one node and a lock at the other, merged either way:
//      both stand
//   B  a lock lifted later at one node wins over the lock; a rename
//      likewise; `tracked` is the earlier; a lift at a node that never heard
//      of the lock stands; a new row's defaults count for nobody; the copy
//      that counted more stands whatever a clock says
//   C  a seeded fuzz: any three copies merge the same in any grouping and
//      either order
//   D  the store is declared with the merge, both ways round, and the
//      list's hint rows are taken as they arrive
//   E  the delete job asks the entry, not the row, whether a "disabled"
//      person is locked
//
// That a listed row carries no stamps is `account_review.js` A4.

'use strict';

const log = require('bunyan').createLogger({ name: 'account_activity_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const mod = require('../common/account_review');
const { AccountReview } = mod;

const DAY = 24 * 60 * 60 * 1000;
const SUBJECT = 'urn:uuid:cccccccc-0000-4000-8000-000000000001';

function canon(v) {
  log.debug("Entering canon().");
  log.debug("Leaving canon().");
  return JSON.stringify(v, function (_k, x) {
    if (x && typeof x === 'object' && !Array.isArray(x)) {
      const sorted = {};
      Object.keys(x).sort().forEach(function (k) {
        sorted[k] = x[k];
      });
      return sorted;
    }
    return x;
  });
}

// A seeded generator, so a failure is the same failure next time.
function seeded(seed) {
  log.debug("Entering seeded().");
  let x = seed >>> 0;
  log.debug("Leaving seeded().");
  return function (n) {
    x = (x * 1103515245 + 12345) >>> 0;
    return (x >>> 8) % n;
  };
}

// One node: its own copy of the store, and its own clock.
function node(clock) {
  log.debug("Entering node().");
  const rows = new Map();
  const store = {
    get: function (k) {
      return rows.get(k);
    },
    set: function (k, v) {
      rows.set(k, v);
      return true;
    },
    has: function (k) {
      return rows.has(k);
    },
    delete: function (k) {
      return rows.delete(k);
    }
  };
  const review = new AccountReview(Object.assign(
    AccountReview.defaultDeps(), { store: store, now: function () {
      return clock.ms;
    } }));
  log.debug("Leaving node().");
  return { review: review, rows: rows };
}

async function sectionA(t) {
  log.debug("Entering sectionA().");
  const clock = { ms: Date.UTC(2026, 0, 10) };
  const a = node(clock);
  const b = node(clock);
  await a.review.file(SUBJECT, { username: 'amy', last: clock.ms,
                                 basis: 'sign-in' });
  b.rows.set(SUBJECT, Object.assign({}, a.rows.get(SUBJECT)));
  clock.ms += 30 * DAY;
  // A signs in today; B's watcher, holding January's copy, files a lock.
  await a.review.file(SUBJECT, { last: clock.ms, basis: 'sign-in' });
  clock.ms += 1000;
  await b.review.file(SUBJECT, { disabledAt: clock.ms });
  const atA = a.rows.get(SUBJECT);
  const atB = b.rows.get(SUBJECT);
  const merged = [AccountReview.mergeActivity(atA, atB),
                  AccountReview.mergeActivity(atB, atA)];
  t.check(merged.every(function (m) {
    return m.last === atA.last && m.basis === 'sign-in' &&
      m.disabledAt === atB.disabledAt;
  }) && canon(merged[0]) === canon(merged[1]),
  'A1. a sign-in at one node and a lock filed at the other on an older ' +
  'copy: both stand, merged either way', canon(merged));
  log.debug("Leaving sectionA().");
}

async function sectionB(t) {
  log.debug("Entering sectionB().");
  const clock = { ms: Date.UTC(2026, 1, 1) };
  const a = node(clock);
  const b = node(clock);
  await a.review.file(SUBJECT, { username: 'bea', last: clock.ms,
                                 tracked: clock.ms - DAY });
  b.rows.set(SUBJECT, Object.assign({}, a.rows.get(SUBJECT)));
  clock.ms += 1000;
  await a.review.file(SUBJECT, { disabledAt: clock.ms });
  // The other node hears of the lock, then lifts it and renames, later.
  b.rows.set(SUBJECT, AccountReview.mergeActivity(b.rows.get(SUBJECT),
                                                  a.rows.get(SUBJECT)));
  clock.ms += 1000;
  await b.review.file(SUBJECT, { disabledAt: 0, username: 'bea2' });
  const m = AccountReview.mergeActivity(a.rows.get(SUBJECT),
                                        b.rows.get(SUBJECT));
  const n = AccountReview.mergeActivity(b.rows.get(SUBJECT),
                                        a.rows.get(SUBJECT));
  t.check(m.disabledAt === 0 && m.username === 'bea2' &&
          m.tracked === Date.UTC(2026, 1, 1) - DAY &&
          canon(m) === canon(n),
          'B1. a lock lifted and a rename made later at the other node ' +
          'stand; tracked is the earlier', canon([m, n]));
  // B2: a lift at a node that never heard of the lock is written and stands.
  const c = node(clock);
  const d = node(clock);
  await c.review.file(SUBJECT, { username: 'cy', last: clock.ms });
  d.rows.set(SUBJECT, Object.assign({}, c.rows.get(SUBJECT)));
  clock.ms += 1000;
  await c.review.file(SUBJECT, { disabledAt: clock.ms });
  clock.ms += 1000;
  const lifted = await d.review.file(SUBJECT, { disabledAt: 0 });
  const both = [AccountReview.mergeActivity(c.rows.get(SUBJECT),
                                            d.rows.get(SUBJECT)),
                AccountReview.mergeActivity(d.rows.get(SUBJECT),
                                            c.rows.get(SUBJECT))];
  t.check(lifted === 'filed' && both[0].disabledAt === 0 &&
          both[1].disabledAt === 0,
          'B2. a lift filed at a node that had not heard of the lock is ' +
          'written, and stands against it either way', canon([lifted, both]));
  // B3: a new row's defaults are counted by nobody.
  const e = node(clock);
  const f = node(clock);
  await e.review.file(SUBJECT, { username: 'svc', service: true,
                                 last: clock.ms });
  await f.review.file(SUBJECT, { last: clock.ms + 5, basis: 'sign-in' });
  const svc = [AccountReview.mergeActivity(e.rows.get(SUBJECT),
                                           f.rows.get(SUBJECT)),
               AccountReview.mergeActivity(f.rows.get(SUBJECT),
                                           e.rows.get(SUBJECT))];
  // A person filed locked at one node, their first sign-in at the other:
  // the other's default `disabledAt: 0` is no lift.
  const k = node(clock);
  const l = node(clock);
  await k.review.file(SUBJECT, { username: 'kim', disabledAt: clock.ms });
  await l.review.file(SUBJECT, { last: clock.ms + 5, basis: 'sign-in' });
  const lock = [AccountReview.mergeActivity(k.rows.get(SUBJECT),
                                            l.rows.get(SUBJECT)),
                AccountReview.mergeActivity(l.rows.get(SUBJECT),
                                            k.rows.get(SUBJECT))];
  t.check(svc[0].service === true && svc[1].service === true &&
          svc[0].username === 'svc' && svc[0].last === clock.ms + 5 &&
          lock[0].disabledAt === clock.ms &&
          lock[1].disabledAt === clock.ms,
          'B3. a service account, or a lock, filed at one node and a first ' +
          'sign-in at the other: the mark stands, the default does not',
          canon([svc, lock]));
  // B4: counted, never clocked: a node whose clock runs ahead, having
  // counted fewer renames, does not win.
  const slow = { ms: clock.ms };
  const fast = { ms: clock.ms + 3600 * 1000 };
  const g = node(slow);
  const h = node(fast);
  await g.review.file(SUBJECT, { username: 'g1', last: slow.ms });
  h.rows.set(SUBJECT, Object.assign({}, g.rows.get(SUBJECT)));
  await g.review.file(SUBJECT, { username: 'g2' });
  await g.review.file(SUBJECT, { username: 'g3' });
  await h.review.file(SUBJECT, { username: 'h2' });
  const named = AccountReview.mergeActivity(g.rows.get(SUBJECT),
                                            h.rows.get(SUBJECT));
  t.check(named.username === 'g3',
          'B4. the copy that counted more renames stands, whatever the ' +
          'other node\'s clock says', canon(named));
  log.debug("Leaving sectionB().");
}

function sectionC(t) {
  log.debug("Entering sectionC().");
  const merge = AccountReview.mergeActivity;
  const pick = seeded(1590);
  const copy = function () {
    const c = { subject: SUBJECT, shard: 3, at: {} };
    c.last = pick(3) * 10;
    c.basis = ['sign-in', 'mfa', 'created'][pick(3)];
    c.tracked = pick(3) * 5;
    c.username = ['', 'x', 'y'][pick(3)];
    c.disabledAt = pick(2) ? 0 : 50 + pick(3);
    c.service = pick(2) === 0;
    ['username', 'disabledAt', 'service'].forEach(function (f) {
      if (pick(3)) {
        c.at[f] = 100 + pick(4);
      }
    });
    if (!pick(4)) {
      delete c.at;
    }
    return c;
  };
  const failures = { assoc: 0, commute: 0, settled: 0 };
  for (let i = 0; i < 20000; i++) {
    const a = copy();
    const b = copy();
    const c = copy();
    if (canon(merge(merge(a, b), c)) !== canon(merge(a, merge(b, c)))) {
      failures.assoc += 1;
    }
    if (canon(merge(a, b)) !== canon(merge(b, a))) {
      failures.commute += 1;
    }
    const ab = merge(a, b);
    if (canon(merge(ab, ab)) !== canon(ab)) {
      failures.settled += 1;
    }
  }
  t.check(failures.assoc === 0 && failures.commute === 0 &&
          failures.settled === 0,
          'C1. twenty thousand triples of copies: the merge is associative, ' +
          'the same from either side, and settled after one',
          JSON.stringify(failures));
  log.debug("Leaving sectionC().");
}

function sectionD(t) {
  log.debug("Entering sectionD().");
  const realms = require('../common/realms');
  const handle = realms.handleFor('account_review.activity') || {};
  const older = { subject: SUBJECT, last: 10, basis: 'created', tracked: 1,
                  username: 'u', disabledAt: 0, service: false, shard: 1,
                  at: {} };
  const newer = Object.assign({}, older, { last: 20, basis: 'sign-in' });
  const both = typeof handle.mergeRow === 'function'
    ? [handle.mergeRow(older, newer), handle.mergeRow(newer, older)] : [];
  const hint = handle.mergeRow
    ? handle.mergeRow({ day: '2026-01-01' }, { day: '2026-01-02' }) : null;
  t.check(handle.mergeOnApply === true && both.length === 2 &&
          both[0].last === 20 && both[1].last === 20 && hint &&
          hint.day === '2026-01-02',
          'D1. the store merges a person\'s row both ways round, and takes ' +
          'a hint row as it arrives', canon([handle.mergeOnApply, both,
                                             hint]));
  log.debug("Leaving sectionD().");
}

function sectionE(t) {
  log.debug("Entering sectionE().");
  const review = node({ ms: Date.now() }).review;
  const locked = { attributes: { pwdAccountLockedTime: ['20260101000000Z'] } };
  const open = { attributes: {} };
  const row = { subject: SUBJECT, disabledAt: 5, service: false };
  const reasons = [
    review.skipReason('eve', row, ['administrators'], [], open),
    review.skipReason('eve', row, ['administrators'], [], locked)];
  t.check(reasons[0] === 'not locked' && reasons[1] === '',
          'E1. the delete job spares a "disabled" row whose entry is not ' +
          'locked now, and deletes one whose entry is',
          JSON.stringify(reasons));
  log.debug("Leaving sectionE().");
}

async function run(t) {
  log.debug("Entering run().");
  await sectionA(t);
  await sectionB(t);
  sectionC(t);
  sectionD(t);
  sectionE(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'account_activity_nodes',
  describe: 'one person\'s account-review activity filed at two nodes: a ' +
            'sign-in and a lock both stand, merged in any order (#1590)',
  run: run
};
