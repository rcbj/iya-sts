// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ssf_stream_rows.js
//
// ===========================================================================
// A SHARED SIGNALS STREAM'S CONFIGURATION AND ITS BOOKKEEPING (#1590).
//
//   A  `ssf_stream_rows.ts`'s merge of two nodes' copies: each part of the
//      configuration from the copy that changed it last, the bookkeeping by
//      member, alike from either side, and stable when merged again
//   D  EVERY change of the configuration, through the function that makes it,
//      is marked: a copy that had not heard of it does not undo it
//   E  CONCURRENCY: changes made at two nodes at once all stand, down to two
//      subjects; and three nodes' copies, changed at random, end alike in
//      whatever order they meet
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
  const base = { stream_id: 's', status: 'enabled', subjects: [],
                 createdAt: '1', updatedAt: '1',
                 log: [line('1', 'made')], counters: { queued: 1 },
                 eventCounts: {}, lastActivityAt: 5 };
  const paused = Object.assign({}, base, { status: 'paused',
    marks: { status: 2, description: 2 }, description: 'changed',
    counters: { queued: 1, pollCalls: 4 },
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
  const x = Object.assign({}, base, { status: 'paused',
                                      marks: { status: 2 } });
  const y = Object.assign({}, base, { status: 'disabled',
                                      marks: { status: 2 } });
  t.equal(sorted(rows.merge(x, y)), sorted(rows.merge(y, x)),
          'A. two changes made at once are settled alike on both nodes');
  const revived = Object.assign({}, pushed, { failingSinceMs: 0,
                                              healthAtMs: 90 });
  t.equal(rows.merge(pushed, revived).failingSinceMs, 0,
          'A. a run of failures that ended is not brought back');
  // Stored before there were marks, and this service's own stream made
  // afresh by a process that has not read the store yet.
  const old = Object.assign({}, base, { status: 'paused',
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-02T00:00:00.000Z' });
  const fresh = Object.assign({}, base, {
    createdAt: '2026-06-01T00:00:00.000Z',
    updatedAt: '2026-06-01T00:00:00.000Z' });
  t.equal(rows.merge(fresh, old).status + ' ' + rows.merge(old, fresh).status,
          'paused paused', 'A. a change made before there were marks is not ' +
          'lost to a copy made afresh');
  // A node still on the build before marks enables a stream in a row that
  // has them: it raises `updatedAt` and no mark. `paused` is the later text,
  // which is what settles two equal marks.
  const marked = copyOf(old);
  rows.mark(marked, ['status'], Date.parse('2026-03-01T00:00:00.000Z'));
  const enabled = Object.assign(copyOf(marked), { status: 'enabled',
    updatedAt: '2026-03-02T00:00:00.000Z' });
  t.equal(rows.merge(marked, enabled).status + ' ' +
          rows.merge(enabled, marked).status, 'enabled enabled', 'A. nor ' +
          'is one that a node still on the older build made');
  const behind = copyOf(enabled);
  behind.lastActivityAt = 99;
  rows.mark(enabled, ['status'], Date.parse('2026-03-01T12:00:00.000Z'));
  enabled.status = 'disabled';
  t.equal(rows.merge(behind, enabled).status, 'disabled', 'A. which a ' +
          'later change here outranks, though this clock is behind');
  log.debug("Leaving merges().");
}

function copyOf(record) {
  log.debug("Entering copyOf().");
  log.debug("Leaving copyOf().");
  return JSON.parse(JSON.stringify(record));
}

// What a receiver or an operator asked for, as text.
function asked(record) {
  log.debug("Entering asked().");
  log.debug("Leaving asked().");
  return sorted([record.status, record.delivery, record.events_requested,
                 record.events_delivered, record.format, record.description,
                 record.subjects.map(function (one) {
                   return one.key + ' ' + one.verified;
                 }).sort()]);
}

function everyChange(t) {
  log.debug("Entering everyChange().");
  const rows = require('../ssf/ssf_stream_rows');
  const streams = require('../ssf/ssf_streams');
  const events = require('../ssf/ssf_events');
  const receivers = require('../ssf/ssf_receivers');
  const id = streams.createStream({ description: 'before',
    delivery: { method: 'urn:ietf:rfc:8936' } }, CTX).stream.stream_id;
  const held = function () {
    return streams.getStream(id);
  };
  const patch = function (body) {
    return function () {
      return streams.updateStream(id, body, 'merge', CTX).ok;
    };
  };
  const surface = receivers.surfaceOf('admin-console');
  receivers.seedStreams();
  const own = receivers.streamFor('admin-console');
  const without = function (list) {
    return list.filter(function (uri) {
      return uri !== events.ANNOUNCEMENT;
    });
  };
  own.events_requested = without(own.events_requested);
  own.events_delivered = without(own.events_delivered);
  const changes = {
    'a status': [held, function () {
      return streams.setStatus(id, 'paused', 'test').ok;
    }],
    'a status put back': [held, function () {
      return streams.setStatus(id, 'enabled', 'test').ok;
    }],
    'a PATCH of the description': [held, patch({ description: 'after' })],
    'a PATCH of the event types': [held, patch({
      events_requested: [events.CAEP_EVENT_URIS[0]] })],
    'a PATCH of the format': [held, patch({ format: 'email' })],
    'a PATCH of the delivery': [held, patch({ delivery: {
      method: 'urn:ietf:rfc:8935',
      endpoint_url: 'https://receiver.test/push' } })],
    'a PUT': [held, function () {
      return streams.updateStream(id, { description: 'put',
        delivery: { method: 'urn:ietf:rfc:8936' } }, 'replace', CTX).ok;
    }],
    'a subject added': [held, function () {
      return streams.addSubject(id, SUBJECT, true).ok;
    }],
    'a subject named again': [held, function () {
      return streams.addSubject(id, SUBJECT, false).ok;
    }],
    'a subject removed': [held, function () {
      return streams.removeSubject(id, SUBJECT).removed;
    }],
    'the announcement event added to this service\'s own': [function () {
      return own;
    }, function () {
      return receivers.askForAnnouncements(surface, own);
    }]
  };
  Object.keys(changes).forEach(function (what) {
    const look = changes[what][0];
    const behind = copyOf(look());
    const made = changes[what][1]();
    const now = copyOf(look());
    behind.counters.delivered += 1;
    behind.lastActivityAt += 5;
    t.check(made && asked(now) !== asked(behind) &&
            asked(rows.merge(now, behind)) === asked(now) &&
            asked(rows.merge(behind, now)) === asked(now),
            'D. ' + what + ' is not undone by a copy that had not heard ' +
            'of it', asked(rows.merge(now, behind)));
  });
  streams.removeStream(id);
  log.debug("Leaving everyChange().");
}

function subjectAt(n) {
  log.debug("Entering subjectAt().");
  log.debug("Leaving subjectAt().");
  return { key: 's' + n, subject: { format: 'email', email: n + '@x.test' },
           verified: true, addedAt: String(n), updatedAt: String(n) };
}

function atOnce(t) {
  log.debug("Entering atOnce().");
  const rows = require('../ssf/ssf_stream_rows');
  const at = Date.parse('2026-06-01T00:00:00.000Z');
  const iso = new Date(at).toISOString();
  const base = { stream_id: 's', status: 'enabled', subjects: [],
                 createdAt: iso, updatedAt: iso, log: [], counters: {},
                 eventCounts: {}, lastActivityAt: at / 1000 };
  const add = function (copy, n, now) {
    const entry = subjectAt(n);
    rows.markSubject(copy, entry.key, entry, now);
    copy.subjects = copy.subjects.filter(function (one) {
      return one.key !== entry.key;
    }).concat([entry]);
  };
  const drop = function (copy, n, now) {
    rows.markSubject(copy, 's' + n, null, now);
    copy.subjects = copy.subjects.filter(function (one) {
      return one.key !== 's' + n;
    });
  };
  const set = function (copy, name, value, now) {
    copy[name] = value;
    rows.mark(copy, [name], now);
  };
  const seen = function (copy) {
    return [copy.status, copy.description, copy.subjects.map(function (one) {
      return one.key;
    }).join(',')].join(' ');
  };
  const a = copyOf(base);
  const b = copyOf(base);
  set(a, 'status', 'paused', at + 1);
  add(a, 1, at + 1);
  set(b, 'description', 'new', at + 9);
  add(b, 2, at + 9);
  const both = rows.merge(a, b);
  t.equal(seen(both), 'paused new s1,s2', 'E. A PAUSE AND A SUBJECT AT ONE ' +
          'NODE, A DESCRIPTION AND A SUBJECT AT THE OTHER: all four stand');
  // The clock of the node that removes it is five seconds behind.
  const gone = copyOf(both);
  drop(gone, 2, at - 5000);
  t.equal(seen(rows.merge(both, gone)), 'paused new s1', 'E. a subject ' +
          'removed is gone, whatever the clocks say');
  const again = copyOf(gone);
  add(again, 2, at - 5000);
  t.equal(seen(rows.merge(gone, again)), 'paused new s1,s2',
          'E. and can be named again');
  const many = copyOf(base);
  for (let n = 0; n < 1500; n += 1) {
    drop(many, 'never' + n, at + n);
  }
  t.equal(Object.keys(many.removedSubjects).length, 1000,
          'E. what is remembered of removals is bounded');
  const later = copyOf(gone);
  later.lastActivityAt += 7200;
  t.check(!rows.merge(later, gone).removedSubjects &&
          !rows.merge(gone, later).removedSubjects,
          'E. and is forgotten after an hour, though a copy still has it');
  // A fixed sequence, so that a failure is the same one every time.
  let seed = 1590;
  const pick = function (n) {
    seed = (seed * 48271) % 2147483647;
    return seed % n;
  };
  const wrong = [];
  for (let round = 0; round < 300; round += 1) {
    const copies = [copyOf(base), copyOf(base), copyOf(base)];
    for (let step = 0; step < 12; step += 1) {
      const n = pick(3);
      const now = at + pick(6);
      [function () {
        set(copies[n], 'status', ['enabled', 'paused'][pick(2)], now);
      }, function () {
        set(copies[n], 'description', 'd' + pick(4), now);
      }, function () {
        add(copies[n], pick(3), now);
      }, function () {
        drop(copies[n], pick(3), now);
      }, function () {
        copies[n] = rows.merge(copies[n], copies[pick(3)]);
      }][pick(5)]();
    }
    const ends = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1],
                  [2, 1, 0]].map(function (o) {
      return [rows.merge(rows.merge(copies[o[0]], copies[o[1]]),
                         copies[o[2]]),
              rows.merge(copies[o[0]],
                         rows.merge(copies[o[1]], copies[o[2]]))];
    }).flat();
    if (ends.some(function (end) {
      return sorted(end) !== sorted(ends[0]) ||
        sorted(rows.merge(end, copies[0])) !== sorted(end);
    })) {
      wrong.push(round + ': ' + Array.from(new Set(ends.map(seen)))
        .join(' | '));
    }
  }
  t.equal(wrong.slice(0, 3).join('; '), '', 'E. three nodes\' copies, ' +
          'changed at random 300 times over, end alike in every order');
  log.debug("Leaving atOnce().");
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
  everyChange(t);
  atOnce(t);
  rolledBack(t);
  beside(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'ssf_stream_rows',
  describe: 'a rolled-back change of a Shared Signals stream is put back, ' +
            'and changes of it made at two nodes at once all stand, ' +
            'with both nodes\' counts (#1590)',
  run: run
};
