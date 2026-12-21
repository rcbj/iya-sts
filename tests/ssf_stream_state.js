// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: ssf_stream_state.js
//
// ===========================================================================
// A FEDERATION PARTNER'S STREAM STATE, CHANGED AT TWO NODES (#1590).
//
// `ssf/ssf_transmitters.ts` wrote a relationship's stream state whole, from
// a stream act that had awaited the partner and from every push and poll,
// so a node that had not heard of a rotated push secret or a deleted stream
// wrote its older copy back, and the old secret was accepted again.
//
//   A  the merge (`mergeStreams()`): the same from either side, settled
//      after one, each field the later stamp, the counts the larger, a newer
//      relationship's counts over an older's
//   B  a save applies only what its caller changed: an act that read the
//      state before a rotation and a delete keeps the rotated secret, and a
//      delete, while writing its own field
//   C  a node that has not heard: its copy, merged, loses the rotated
//      secret and the deletion to the stamps
//   D  counts are increments: two copies read at once both count
//   E  a forgotten relationship's marker: a save read before it writes
//      nothing, the other node's late write merges into it and no secret
//      comes back, a count on it never writes its identity, and the purge
//      deletes it a day later
//   F  no line but `save()` and `purgeMarkers()` writes the store
//   G  CONCURRENCY: twenty streams rotated at one node while a stale act
//      saves at the other
//   H  a seeded fuzz: any three copies, removed fields and epochs among
//      them, merge the same in any grouping; every copy of an epoch carries
//      its one stamp, the rule the counts merge rests on (#2890)
//   I  the store is declared with the merge (`mergeRow`, `mergeOnApply`)
//   J  the poll job purges a marker a day old
//   K  a relationship made again (discovery) ends its marker
//   L  a relationship made again inherits nothing a stale node merged into
//      its marker under a later stamp
//   M  a discovery that read the state before a forget at this node is
//      refused (STS-SSF-0113), writes nothing and audits nothing (#2890)
//   N  a discovery that began from a marker, when the relationship is
//      forgotten AGAIN while the keys are fetched, is refused the same way
//      and leaves the second marker as it was: the next relationship under
//      that fedId inherits no configuration (#2890)
// ===========================================================================

const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'ssf_stream_state',
  level: process.env.LOG_LEVEL || 'info' });

const module_ = require('../ssf/ssf_transmitters');
const { SsfTransmitters } = module_;
const SsfProperties = require('../ssf/properties');
const HttpStatus = require('../common/http_status');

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

function instance(clock) {
  log.debug("Entering instance().");
  const deps = Object.assign(SsfTransmitters.defaultDeps(), {
    now: function () {
      return clock.ms;
    }
  });
  log.debug("Leaving instance().");
  return new SsfTransmitters(deps);
}

function sectionA(t) {
  log.debug("Entering sectionA().");
  const merge = SsfTransmitters.mergeStreams;
  const row = function (fields, at) {
    return Object.assign({ fedId: 'p', state: 'streaming',
      pushSecretDigest: 'd1', streamId: 's1', streamStatus: 'enabled',
      counts: { received: 1 }, epoch: 'e1' }, fields,
    { at: Object.assign({ pushSecretDigest: 10, streamId: 10,
                          streamStatus: 10, state: 10 }, at || {}) });
  };
  const copies = [
    row({}),
    row({ pushSecretDigest: 'd2' }, { pushSecretDigest: 20 }),
    row({ streamStatus: 'paused' }, { streamStatus: 30 }),
    row({ pushSecretDigest: '', streamId: '', state: 'discovered' },
        { pushSecretDigest: 25, streamId: 25, state: 25 }),
    row({ counts: { received: 7 } }),
    row({ counts: { received: 2 }, epoch: 'e2', deleted: true },
        { epoch: 40, deleted: 40 }),
    // A copy an older build wrote: no stamps at all.
    Object.assign(row({ pushSecretDigest: 'old' }), { at: undefined })];
  const bad = [];
  copies.forEach(function (a, i) {
    copies.forEach(function (b, j) {
      const ab = merge(a, b);
      if (canon(merge(b, a)) !== canon(ab) ||
          canon(merge(ab, a)) !== canon(ab) ||
          canon(merge(b, ab)) !== canon(ab)) {
        bad.push(i + '/' + j);
      }
    });
  });
  t.check(bad.length === 0, 'A1. the merge is the same from either side, ' +
          'and settled after one', JSON.stringify(bad));
  const rotatedAndPaused = merge(copies[1], copies[2]);
  t.check(rotatedAndPaused.pushSecretDigest === 'd2' &&
          rotatedAndPaused.streamStatus === 'paused',
          'A2. each field comes from the copy that stamped it later',
          canon(rotatedAndPaused));
  t.check(merge(copies[4], copies[2]).counts.received === 7 &&
          merge(copies[4], copies[5]).counts.received === 2,
          'A3. the counts are the larger, and a newer relationship\'s ' +
          'over an older\'s', canon(merge(copies[4], copies[5])));
  t.check(merge(copies[1], copies[6]).pushSecretDigest === 'd2' &&
          merge(copies[3], copies[6]).pushSecretDigest === '',
          'A4. an older build\'s unstamped copy loses every stamped field', '');
  log.debug("Leaving sectionA().");
}

function seed(tx, id, clock) {
  log.debug("Entering seed().");
  const s = tx.stateOf(id);
  Object.assign(s, { config: { issuer: 'https://p.test' }, streamId: 's1',
                     delivery: 'push', pushSecretDigest: 'old',
                     state: 'streaming' });
  tx.save(s);
  clock.ms += 10;
  log.debug("Leaving seed().");
}

function sectionB(t) {
  log.debug("Entering sectionB().");
  const clock = { ms: Date.now() };
  const tx = instance(clock);
  seed(tx, 'b1', clock);
  const slow = tx.stateOf('b1');
  const rotate = tx.stateOf('b1');
  rotate.pushSecretDigest = 'new';
  tx.save(rotate);
  clock.ms += 10;
  slow.streamStatus = 'paused';
  slow.lastError = '';
  tx.save(slow);
  const after = tx.stateOf('b1');
  seed(tx, 'b2', clock);
  const slow2 = tx.stateOf('b2');
  const del = tx.stateOf('b2');
  Object.assign(del, { streamId: '', pushSecretDigest: '', delivery: '',
                       state: 'discovered' });
  tx.save(del);
  clock.ms += 10;
  slow2.streamStatus = 'enabled';
  tx.save(slow2);
  const after2 = tx.stateOf('b2');
  t.check(after.pushSecretDigest === 'new' &&
          after.streamStatus === 'paused' &&
          after2.pushSecretDigest === '' && after2.streamId === '' &&
          after2.streamStatus === 'enabled',
          'B1. an act that read the state before a rotation, or a delete, ' +
          'keeps it and writes only its own field', canon([after, after2]));
  // One act's fields under ONE stamp, later than any the row held, even
  // when the clock went back.
  const skewed = tx.stateOf('b1');
  const heldAt = tx.storedRowForTests('b1').at;
  clock.ms -= 60000;
  skewed.streamStatus = 'enabled';
  skewed.pushSecretDigest = 'newer';
  skewed.lastError = 'x';
  tx.save(skewed);
  const stamps = tx.storedRowForTests('b1').at;
  const highest = Math.max.apply(null, Object.keys(heldAt).map(function (k) {
    return heldAt[k];
  }));
  t.check(stamps.streamStatus === stamps.pushSecretDigest &&
          stamps.pushSecretDigest === stamps.lastError &&
          stamps.lastError > highest,
          'B2. every field of one save shares one stamp, later than any ' +
          'the row held, even with the clock gone back', canon(stamps));
  clock.ms += 60000;
  log.debug("Leaving sectionB().");
}

function stored(tx, id) {
  log.debug("Entering stored().");
  log.debug("Leaving stored().");
  return JSON.parse(JSON.stringify(tx.storedRowForTests(id)));
}

function sectionC(t) {
  log.debug("Entering sectionC().");
  const clock = { ms: Date.now() };
  const tx = instance(clock);
  seed(tx, 'c1', clock);
  // The other node's copy: what this one held before it rotated.
  const before = stored(tx, 'c1');
  const rotate = tx.stateOf('c1');
  rotate.pushSecretDigest = 'new';
  tx.save(rotate);
  const here = stored(tx, 'c1');
  // At the other node, later: its act changes the status on the old copy.
  const there = JSON.parse(JSON.stringify(before));
  there.streamStatus = 'paused';
  there.at = Object.assign({}, there.at, { streamStatus: clock.ms + 500 });
  there.updatedAt = clock.ms + 500;
  const merged = SsfTransmitters.mergeStreams(here, there);
  seed(tx, 'c2', clock);
  const before2 = stored(tx, 'c2');
  const del = tx.stateOf('c2');
  Object.assign(del, { streamId: '', pushSecretDigest: '', state:
                       'discovered' });
  tx.save(del);
  const there2 = JSON.parse(JSON.stringify(before2));
  there2.counts = { received: 5 };
  there2.updatedAt = clock.ms + 500;
  const merged2 = SsfTransmitters.mergeStreams(there2, stored(tx, 'c2'));
  t.check(merged.pushSecretDigest === 'new' &&
          merged.streamStatus === 'paused' &&
          merged2.pushSecretDigest === '' && merged2.streamId === '',
          'C1. a node that had not heard writes its older copy, and the ' +
          'merge keeps the rotated secret and the deleted stream',
          canon([merged, merged2]));
  log.debug("Leaving sectionC().");
}

function sectionD(t) {
  log.debug("Entering sectionD().");
  const clock = { ms: Date.now() };
  const tx = instance(clock);
  seed(tx, 'd1', clock);
  const one = tx.stateOf('d1');
  const two = tx.stateOf('d1');
  one.counts.received = (one.counts.received || 0) + 1;
  two.counts.received = (two.counts.received || 0) + 1;
  two.counts.refused = (two.counts.refused || 0) + 1;
  tx.save(one);
  tx.save(two);
  const after = tx.stateOf('d1');
  t.check(after.counts.received === 2 && after.counts.refused === 1,
          'D1. two copies read at once both count', canon(after.counts));
  log.debug("Leaving sectionD().");
}

function sectionE(t) {
  log.debug("Entering sectionE().");
  const clock = { ms: Date.now() };
  const tx = instance(clock);
  seed(tx, 'e1', clock);
  const late = tx.stateOf('e1');
  const lateRow = stored(tx, 'e1');
  tx.markForgotten('e1');
  const markedAt = canon(stored(tx, 'e1'));
  clock.ms += 10;
  // A push this node received on the old copy, saved after: stale.
  late.counts.received = (late.counts.received || 0) + 1;
  late.streamId = 'made-at-the-partner-meanwhile';
  const staleSaved = tx.save(late);
  const marker = stored(tx, 'e1');
  // The other node's late write, merged.
  lateRow.updatedAt = clock.ms + 500;
  const merged = SsfTransmitters.mergeStreams(marker, lateRow);
  t.check(staleSaved === false && canon(marker) === markedAt &&
          marker.deleted === true && !marker.pushSecretDigest &&
          !marker.streamId && merged.deleted === true &&
          !merged.pushSecretDigest && !merged.streamId,
          'E1. a save read before the forget writes nothing (a stream made ' +
          'at the partner meanwhile included), and the other node\'s late ' +
          'write merged brings no secret or stream back',
          canon([staleSaved, marker, merged]));
  // A counter bumped on the marker itself (a poll that read it).
  const onMarker = tx.stateOf('e1');
  onMarker.counts.refused = (onMarker.counts.refused || 0) + 1;
  onMarker.lastPollAt = clock.ms;
  tx.save(onMarker);
  const counted = stored(tx, 'e1');
  t.check(counted.deleted === true && counted.state === 'forgotten' &&
          counted.counts.refused === 1 &&
          counted.at.deleted === marker.at.deleted &&
          counted.at.state === marker.at.state,
          'E2. a count on the marker writes the count, and never the ' +
          'marker\'s identity', canon(counted));
  clock.ms += SsfProperties.STREAM_MARKER_KEEP_MS - 1000;
  const early = tx.purgeMarkers();
  clock.ms += 2000;
  const purged = tx.purgeMarkers();
  t.check(early === 0 && purged === 1 && !tx.storedRowForTests('e1'),
          'E3. the poll job\'s purge deletes the marker a day later, and ' +
          'not before', JSON.stringify([early, purged]));
  log.debug("Leaving sectionE().");
}

function sectionF(t) {
  log.debug("Entering sectionF().");
  const text = fs.readFileSync(path.join(__dirname, '..', 'ssf',
                                         'ssf_transmitters.ts'), 'utf8');
  const writers = [];
  const re = /\bstreams\.(set|delete)\(/g;
  let m = re.exec(text);
  while (m) {
    const before = text.slice(0, m.index);
    const method = (before.match(/\n {2}(?:private |static |async )*([a-zA-Z]+)\(/g) || [])
      .pop() || '';
    writers.push(method.replace(/^\n\s*(?:private |static |async )*/, '')
      .replace(/\($/, ''));
    m = re.exec(text);
  }
  const allowed = ['save', 'purgeMarkers'];
  t.check(writers.length > 0 && writers.every(function (w) {
    return allowed.indexOf(w) >= 0;
  }), 'F1. no line but save() and purgeMarkers() writes a stream\'s state, ' +
      'so no act can write a field unstamped', JSON.stringify(writers));
  log.debug("Leaving sectionF().");
}

function sectionG(t) {
  log.debug("Entering sectionG().");
  const clock = { ms: Date.now() };
  const tx = instance(clock);
  const ids = [];
  for (let i = 0; i < 20; i++) {
    ids.push('g' + i);
    seed(tx, 'g' + i, clock);
  }
  const olds = ids.map(function (id) {
    return { slow: tx.stateOf(id), row: stored(tx, id) };
  });
  ids.forEach(function (id, i) {
    const r = tx.stateOf(id);
    r.pushSecretDigest = 'new-' + i;
    tx.save(r);
  });
  clock.ms += 10;
  const wrong = [];
  ids.forEach(function (id, i) {
    olds[i].slow.streamStatus = 'paused';
    tx.save(olds[i].slow);
    const there = olds[i].row;
    there.streamStatus = 'disabled';
    there.at = Object.assign({}, there.at, { streamStatus: clock.ms + 100 });
    const merged = SsfTransmitters.mergeStreams(stored(tx, id), there);
    if (merged.pushSecretDigest !== 'new-' + i ||
        tx.stateOf(id).pushSecretDigest !== 'new-' + i) {
      wrong.push(id);
    }
  });
  t.check(wrong.length === 0, 'G1. twenty streams rotated while a stale act ' +
          'saves here and another node writes its older copy: every one ' +
          'keeps its new secret', JSON.stringify(wrong));
  log.debug("Leaving sectionG().");
}

function sectionH(t) {
  log.debug("Entering sectionH().");
  const merge = SsfTransmitters.mergeStreams;
  const pick = seeded(1590);
  // Each epoch's one stamp, and the stamps each epoch was drawn with.
  const EPOCH_STAMPS = { e1: 11, e2: 13 };
  const stampsOf = {};
  const values = { streamId: ['', 's1', 's2'], pushSecretDigest: ['', 'd1',
    'd2'], state: ['new', 'streaming', 'forgotten'] };
  const copy = function () {
    const c = { fedId: 'p', at: {}, counts: {} };
    Object.keys(values).forEach(function (key) {
      const choice = pick(4);
      if (choice < 3) {
        c[key] = values[key][choice];
      }
      if (pick(3)) {
        c.at[key] = 10 + pick(5);
      }
    });
    if (pick(3) === 0) {
      c.deleted = true;
      c.at.deleted = 10 + pick(5);
    } else if (pick(2)) {
      c.at.deleted = 10 + pick(5);
    }
    if (pick(2)) {
      // AN EPOCH IS WRITTEN ONCE, WITH ONE STAMP (#2890): by the forget or
      // the discovery that begins it, in one `save()`. The counts merge
      // rests on it (which epoch stands must be the same in any grouping),
      // so the fuzz draws an epoch's stamp from the epoch, never apart from
      // it, and H2 holds every copy it drew to that.
      c.epoch = ['e1', 'e2'][pick(2)];
      c.at.epoch = EPOCH_STAMPS[c.epoch];
    }
    if (c.epoch !== undefined) {
      const seen = stampsOf[c.epoch] || (stampsOf[c.epoch] = {});
      seen[String(c.at.epoch)] = true;
    }
    c.counts = { received: pick(5), refused: pick(3) };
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
    if (canon(merge(ab, ab)) !== canon(ab) ||
        canon(merge(a, ab)) !== canon(ab)) {
      failures.settled += 1;
    }
  }
  const recreated = { fedId: 'p', state: 'streaming', at: { deleted: 50,
                                                            state: 50 } };
  const lacking = { fedId: 'p', state: 'streaming', at: { state: 45 } };
  const old = { fedId: 'p', state: 'forgotten', deleted: true,
                at: { deleted: 40, state: 40 } };
  const viaLacking = merge(merge(recreated, lacking), old);
  t.check(failures.assoc === 0 && failures.commute === 0 &&
          failures.settled === 0 && !viaLacking.deleted &&
          canon(viaLacking) === canon(merge(recreated, old)),
          'H1. twenty thousand triples of copies, removed fields and ' +
          'epochs among them: the merge is associative, the same from ' +
          'either side, and settled after one; a removal\'s stamp is kept ' +
          'through a copy that never held the field',
          JSON.stringify(failures) + ' ' + canon(viaLacking));
  const epochs = Object.keys(stampsOf);
  t.check(epochs.length === Object.keys(EPOCH_STAMPS).length &&
          epochs.every(function (e) {
            return Object.keys(stampsOf[e]).length === 1;
          }),
          'H2. the fuzz holds the rule the counts merge rests on: every ' +
          'copy of one epoch carries that epoch\'s one stamp',
          canon(stampsOf));
  log.debug("Leaving sectionH().");
}

function sectionI(t) {
  log.debug("Entering sectionI().");
  const realms = require('../common/realms');
  const handle = realms.handleFor('ssf.relationshipStreams') || {};
  const newer = { fedId: 'p', pushSecretDigest: 'new',
                  at: { pushSecretDigest: 20 } };
  const older = { fedId: 'p', pushSecretDigest: 'old',
                  at: { pushSecretDigest: 10 } };
  const merged = typeof handle.mergeRow === 'function'
    ? handle.mergeRow(older, newer) : null;
  const reversed = typeof handle.mergeRow === 'function'
    ? handle.mergeRow(newer, older) : null;
  t.check(handle.mergeOnApply === true && merged && reversed &&
          merged.pushSecretDigest === 'new' &&
          reversed.pushSecretDigest === 'new',
          'I1. the store is declared with the merge, and merges what ' +
          'arrives into what is held', JSON.stringify({
            mergeOnApply: handle.mergeOnApply,
            merged: merged && merged.pushSecretDigest }));
  log.debug("Leaving sectionI().");
}

async function sectionJ(t) {
  log.debug("Entering sectionJ().");
  const clock = { ms: Date.now() };
  const tx = instance(clock);
  seed(tx, 'j1', clock);
  tx.markForgotten('j1');
  clock.ms += SsfProperties.STREAM_MARKER_KEEP_MS + 1000;
  const total = await tx.pollAll();
  t.check(!tx.storedRowForTests('j1') && total.markersPurged >= 1,
          'J1. the poll job purges a marker a day old',
          JSON.stringify(total));
  log.debug("Leaving sectionJ().");
}

function sectionK(t) {
  log.debug("Entering sectionK().");
  const clock = { ms: Date.now() };
  const tx = instance(clock);
  seed(tx, 'k1', clock);
  tx.markForgotten('k1');
  clock.ms += 10;
  // What discovery does to a marker it read.
  const again = tx.stateOf('k1');
  again.deleted = undefined;
  again.deletedAt = undefined;
  again.state = 'discovered';
  again.config = { issuer: 'https://p.test' };
  tx.save(again);
  clock.ms += SsfProperties.STREAM_MARKER_KEEP_MS + 1000;
  tx.purgeMarkers();
  const row = tx.storedRowForTests('k1');
  t.check(row && !row.deleted && row.state === 'discovered' &&
          row.at.deleted > 0,
          'K1. a relationship made again ends its marker, with the ' +
          'removal stamped, and the purge leaves it', canon(row));
  log.debug("Leaving sectionK().");
}

async function sectionL(t) {
  log.debug("Entering sectionL().");
  const realms = require('../common/realms');
  const handle = realms.handleFor('ssf.relationshipStreams');
  const clock = { ms: Date.now() };
  const tx = instance(clock);
  const record = { fedId: 'l1', fedPeer: 'https://p.test' };
  const doc = { issuer: 'https://p.test', jwks_uri: 'https://p.test/jwks',
                configuration_endpoint: 'https://p.test/ssf/stream' };
  Object.assign(tx.deps, {
    federation: function () {
      return { signalsIssuerOf: function () {
        return 'https://p.test';
      }, get: function () {
        return record;
      } };
    },
    fedHttp: function () {
      return { fetchPublished: function () {
        return Promise.resolve({ ok: true,
                                 body: Buffer.from(JSON.stringify(doc)) });
      } };
    },
    jwks: function () {
      return { ensure: function () {
        return Promise.resolve({ ok: true });
      } };
    }
  });
  tx.heldTo = function () {
    return undefined;
  };
  tx.audited = function () {
    return undefined;
  };
  tx.receives = function () {
    return true;
  };
  // The answer's view reads the federation module; what is held is the row.
  tx.view = function () {
    return {};
  };
  seed(tx, 'l1', clock);
  // B had not heard of the forget: it rotated the secret on its old copy,
  // stamped later than the marker A is about to write.
  const atB = stored(tx, 'l1');
  tx.markForgotten('l1');
  const later = clock.ms + 60000;
  Object.assign(atB, { delivery: 'push', pushSecretDigest:
                       SsfTransmitters.digest('Bearer B-ROTATED'),
                       streamId: 's-B' });
  atB.at = Object.assign({}, atB.at, { delivery: later,
                                       pushSecretDigest: later,
                                       streamId: later });
  const marker = stored(tx, 'l1');
  const merged = handle.mergeRow(marker, atB);
  handle.restore('', 'l1', merged);
  clock.ms += 10;
  const found = await tx.discover(record, { actor: 'tester' });
  const row = tx.storedRowForTests('l1');
  let status = 0;
  const res = { status: function (n) {
    status = n;
    return res;
  }, json: function () {
    return res;
  }, setHeader: function () {
    return res;
  } };
  await tx.pushRoute({ params: { id: 'l1' }, headers: {
    authorization: 'Bearer B-ROTATED' }, body: 'x' }, res);
  t.check(merged.deleted === true && merged.streamId === 's-B' &&
          found.ok === true && row && !row.deleted && !row.streamId &&
          !row.pushSecretDigest && !row.delivery &&
          row.state === 'discovered' && row.epoch !== marker.epoch &&
          row.epoch !== atB.epoch && status === HttpStatus.NOT_FOUND,
          'L1. a relationship made again inherits nothing a node that had ' +
          'not heard of its deletion merged into the marker: no stream, no ' +
          'delivery, and the old push secret refused',
          canon([found.ok, row, status]));
  // Counts of an older epoch are not kept, however often it is made again.
  for (let i = 0; i < 5; i++) {
    const s = tx.stateOf('l1');
    s.counts.received = (s.counts.received || 0) + 1;
    tx.save(s);
    tx.markForgotten('l1');
    clock.ms += 10;
    await tx.discover(record, { actor: 'tester' });
  }
  const last = tx.storedRowForTests('l1');
  const legacy = SsfTransmitters.mergeStreams(
    Object.assign({}, last, { countsByEpoch: { old: { received: 9 } } }),
    last);
  t.check(!('countsByEpoch' in last) && Object.keys(last.counts).every(function (k) {
            return last.counts[k] === 0;
          }) &&
          !('countsByEpoch' in legacy),
          'L2. the counts of an older epoch are not kept: five deletions ' +
          'and re-creations leave only the standing one\'s',
          canon([last.counts, Object.keys(last)]));
  log.debug("Leaving sectionL().");
}

async function sectionM(t) {
  log.debug("Entering sectionM().");
  const errorCodes = require('../common/error_codes');
  const clock = { ms: Date.now() };
  const tx = instance(clock);
  const record = { fedId: 'm1', fedPeer: 'https://p.test' };
  const doc = { issuer: 'https://p.test', jwks_uri: 'https://p.test/jwks',
                configuration_endpoint: 'https://p.test/ssf/stream' };
  const audited = [];
  Object.assign(tx.deps, {
    federation: function () {
      return { signalsIssuerOf: function () {
        return 'https://p.test';
      }, get: function () {
        return record;
      } };
    },
    fedHttp: function () {
      return { fetchPublished: function () {
        return Promise.resolve({ ok: true,
                                 body: Buffer.from(JSON.stringify(doc)) });
      } };
    },
    // The relationship is forgotten at this node while its keys are
    // fetched: after the discovery read the state, before it saves.
    jwks: function () {
      return { ensure: function () {
        tx.markForgotten('m1');
        clock.ms += 10;
        return Promise.resolve({ ok: true });
      } };
    }
  });
  tx.heldTo = function () {
    return undefined;
  };
  tx.audited = function (action) {
    audited.push(action);
    return undefined;
  };
  tx.view = function () {
    return {};
  };
  seed(tx, 'm1', clock);
  const marker = stored(tx, 'm1');
  const found = await tx.discover(record, { actor: 'tester' });
  const row = tx.storedRowForTests('m1');
  t.check(found.ok === false &&
          errorCodes.codeOf(found) === 'STS-SSF-0113',
          'M1. a discovery that read the state before a forget at this ' +
          'node is refused with STS-SSF-0113, not answered as having worked',
          canon(found));
  t.check(audited.length === 0 && row && row.deleted === true &&
          !row.config && row.epoch !== marker.epoch,
          'M2. it writes nothing over the marker and audits no discovery',
          canon([audited, row]));
  log.debug("Leaving sectionM().");
}

async function sectionN(t) {
  log.debug("Entering sectionN().");
  const errorCodes = require('../common/error_codes');
  const clock = { ms: Date.now() };
  const tx = instance(clock);
  const record = { fedId: 'n1', fedPeer: 'https://p.test' };
  const doc = { issuer: 'https://p.test', jwks_uri: 'https://p.test/jwks',
                configuration_endpoint: 'https://p.test/ssf/stream' };
  const audited = [];
  let forgetAgain = true;
  Object.assign(tx.deps, {
    federation: function () {
      return { signalsIssuerOf: function () {
        return 'https://p.test';
      }, get: function () {
        return record;
      } };
    },
    fedHttp: function () {
      return { fetchPublished: function () {
        return Promise.resolve({ ok: true,
                                 body: Buffer.from(JSON.stringify(doc)) });
      } };
    },
    // The relationship made again is deleted again while its keys are
    // fetched: after the discovery read the first marker, before it saves.
    jwks: function () {
      return { ensure: function () {
        if (forgetAgain) {
          tx.markForgotten('n1');
          clock.ms += 10;
        }
        return Promise.resolve({ ok: true });
      } };
    }
  });
  tx.heldTo = function () {
    return undefined;
  };
  tx.audited = function (action) {
    audited.push(action);
    return undefined;
  };
  tx.view = function () {
    return {};
  };
  seed(tx, 'n1', clock);
  tx.markForgotten('n1');
  clock.ms += 10;
  const first = stored(tx, 'n1');
  const found = await tx.discover(record, { actor: 'tester' });
  const row = tx.storedRowForTests('n1');
  t.check(found.ok === false &&
          errorCodes.codeOf(found) === 'STS-SSF-0113',
          'N1. a discovery that began from a marker is refused with ' +
          'STS-SSF-0113 when the relationship is forgotten again meanwhile',
          canon(found));
  t.check(audited.length === 0 && row && row.deleted === true &&
          !row.config && !row.discoveryUrl &&
          row.state === 'forgotten' && row.epoch !== first.epoch,
          'N2. it writes nothing over the second marker and audits no ' +
          'discovery', canon([audited, row]));
  forgetAgain = false;
  clock.ms += 10;
  const again = await tx.discover(record, { actor: 'tester' });
  const last = tx.storedRowForTests('n1');
  t.check(again.ok === true && last && !last.deleted &&
          last.state === 'discovered' && !last.streamId &&
          last.epoch !== row.epoch && audited.length === 1,
          'N3. discovering again makes the relationship anew from the ' +
          'second marker', canon([again.ok, last, audited]));
  log.debug("Leaving sectionN().");
}

async function run(t) {
  log.debug("Entering run().");
  sectionA(t);
  sectionB(t);
  sectionC(t);
  sectionD(t);
  sectionE(t);
  sectionF(t);
  sectionG(t);
  sectionH(t);
  sectionI(t);
  await sectionJ(t);
  sectionK(t);
  await sectionL(t);
  await sectionM(t);
  await sectionN(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'ssf_stream_state',
  describe: 'a federation partner\'s stream state changed at two nodes: a ' +
            'rotated push secret and a deleted stream are never written ' +
            'back, the counts all count, and a forgotten relationship\'s ' +
            'marker is purged a day later (#1590)',
  run: run
};
