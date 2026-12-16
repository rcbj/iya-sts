// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ssf_stream_rows.js
//
// ===========================================================================
// A SHARED SIGNALS STREAM'S CONFIGURATION AND ITS BOOKKEEPING (#1590).
//
//   A  `ssf_stream_rows.ts`'s merge of two nodes' copies: the later
//      configuration whole, the bookkeeping by member, alike from either
//      side, and stable when merged again
//   B  a rolled-back pause, PATCH or added subject is put back; it stayed in
//      force, because the record is edited in place
//   C  CONCURRENCY: while an operation that changed a stream is open, events
//      on it wait for nobody, commit, and do not store its change; rolled
//      back, it takes none of them with it
//
// The store half, two nodes and one table, is `cluster_lww_stores.js` E.
// ===========================================================================

const log = require('bunyan').createLogger({ name: 'ssf_stream_rows',
  level: process.env.LOG_LEVEL || 'info' });

const CTX = { issuer: 'https://sts.test', principal: 'rows-receiver',
              audience: 'https://receiver.test/rows' };
const SUBJECT = { format: 'email', email: 'rows@example.com' };

function sorted(value) {
  log.debug("Entering sorted().");
  log.debug("Leaving sorted().");
  return JSON.stringify(value, function (_key, one) {
    return one && typeof one === 'object' && !Array.isArray(one)
      ? Object.fromEntries(Object.entries(one).sort()) : one;
  });
}

function merges(t) {
  log.debug("Entering merges().");
  const rows = require('../ssf/ssf_stream_rows');
  const line = function (at, text) {
    return { at: at, kind: 'push', text: text };
  };
  const base = { stream_id: 's', status: 'enabled', rev: 1, subjects: [],
                 log: [line('1', 'made')], counters: { queued: 1 },
                 eventCounts: {}, lastActivityAt: 5 };
  const paused = Object.assign({}, base, { status: 'paused', rev: 2,
    description: 'changed', counters: { queued: 1, pollCalls: 4 },
    log: [line('1', 'made'), line('2', 'paused')] });
  const pushed = Object.assign({}, base, { counters: { queued: 6 },
    eventCounts: { x: 2 }, lastActivityAt: 9, failingSinceMs: 70,
    healthAtMs: 70, lastPushAt: '3', lastPushError: 'refused',
    log: [line('1', 'made'), line('3', 'failed')] });
  const one = rows.merge(paused, pushed);
  const two = rows.merge(pushed, paused);
  t.equal([one.status, one.description, one.counters.queued,
           one.counters.pollCalls, one.eventCounts.x, one.lastActivityAt,
           one.failingSinceMs, one.lastPushError].join(' '),
          'paused changed 6 4 2 9 70 refused',
          'A. the later configuration, and both copies\' bookkeeping');
  t.equal(one.log.map(function (row) {
    return row.text;
  }).join(' '), 'paused failed', 'A. the newest lines of both logs, no ' +
          'longer than the longer');
  t.equal(sorted(two), sorted(one), 'A. alike from either side');
  t.check(sorted(rows.merge(one, paused)) === sorted(one) &&
          sorted(rows.merge(pushed, one)) === sorted(one),
          'A. and merging it with either copy again gives it again');
  const x = Object.assign({}, base, { status: 'paused', rev: 2 });
  const y = Object.assign({}, base, { status: 'disabled', rev: 2 });
  t.equal(sorted(rows.merge(x, y)), sorted(rows.merge(y, x)),
          'A. two changes made at once are settled alike on both nodes');
  const revived = Object.assign({}, pushed, { failingSinceMs: 0,
                                              healthAtMs: 90 });
  t.equal(rows.merge(pushed, revived).failingSinceMs, 0,
          'A. a run of failures that ended is not brought back');
  log.debug("Leaving merges().");
}

function rolledBack(t) {
  log.debug("Entering rolledBack().");
  const streams = require('../ssf/ssf_streams');
  const scope = require('../persistence/write_scope');
  const id = streams.createStream({ description: 'before',
    delivery: { method: 'urn:ietf:rfc:8936' } }, CTX).stream.stream_id;
  const changes = {
    'a pause': function () {
      return streams.setStatus(id, 'paused', 'test');
    },
    'a PATCH': function () {
      return streams.updateStream(id, { stream_id: id,
                                        description: 'after' }, 'merge', CTX);
    },
    'an added subject': function () {
      return streams.addSubject(id, SUBJECT, true);
    }
  };
  const look = function () {
    const held = streams.getStream(id);
    return [held.status, held.description, held.subjects.length].join(' ');
  };
  Object.keys(changes).forEach(function (what) {
    const before = look();
    const unit = scope.begin('B ' + what, null);
    const done = scope.run(unit, changes[what]);
    const during = look();
    scope.end(unit, 'abort', 'the test');
    t.check(done.ok && during !== before && look() === before,
            'B. ' + what + ' that is rolled back is put back',
            [JSON.stringify(done.errors), before, during, look()].join(' / '));
  });
  const kept = scope.begin('B kept', null);
  scope.run(kept, changes['a pause']);
  scope.end(kept, 'commit');
  t.equal(look(), 'paused before 0', 'B. and one that commits stays');
  log.debug("Leaving rolledBack().");
}

function beside(t) {
  log.debug("Entering beside().");
  const streams = require('../ssf/ssf_streams');
  const scope = require('../persistence/write_scope');
  const id = streams.createStream({
    delivery: { method: 'urn:ietf:rfc:8936' } }, CTX).stream.stream_id;
  const change = scope.begin('C the operator', null);
  scope.run(change, function () {
    streams.setStatus(id, 'paused', 'test');
  });
  const events = Array.from({ length: 20 }, function (_none, i) {
    const unit = scope.begin('C event ' + i, null);
    scope.run(unit, function () {
      const held = streams.getStream(id);
      streams.countEvent(held, 'urn:test:event');
      streams.note(held, 'push', 'Delivered ' + i);
    });
    return unit;
  });
  t.check(events.every(function (unit) {
    return !scope.waiting(unit);
  }), 'C. events on a stream being changed wait for nobody');
  const ends = events.map(function (unit) {
    return scope.end(unit, 'commit').state;
  });
  t.check(ends.every(function (state) {
    return state === 'committed';
  }), 'C. and commit', ends.join(' '));
  t.equal(scope.end(change, 'abort', 'the test').state, 'rolledBack',
          'C. the change is rolled back');
  t.equal(streams.getStream(id).status, 'enabled', 'C. and is not left in ' +
          'force by the events recorded beside it');
  log.debug("Leaving beside().");
}

function run(t) {
  log.debug("Entering run().");
  // What puts a stored row back on a rollback; the service always loads it.
  require('../persistence/persistence_minted');
  merges(t);
  rolledBack(t);
  beside(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'ssf_stream_rows',
  describe: 'a rolled-back change of a Shared Signals stream is put back, ' +
            'and two nodes\' copies of its record merge: the later ' +
            'configuration, both nodes\' counts (#1590)',
  run: run
};
