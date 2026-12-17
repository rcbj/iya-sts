// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: risc_opt_out_nodes.js
//
// ===========================================================================
// AN ACCOUNT HOLDER'S OPT-OUT, AND ANOTHER NODE'S EVENT ABOUT THE ACCOUNT
// (#1590).
//
// The RISC register keeps one row per account, and every event rewrites the
// whole of it. The holder's opt-out wins over an account event, and only the
// holder's own later move undoes it (`RiscRegister.mergeRows()`).
//
//   A  the merge: the same in any order, the opt state by the holder's moves
//      and the rest by the later change
//   B  an opt-out made here, and the other node's account event: saved over
//      it, and arriving after it, both are kept
//   C  the holder opting back in later is what undoes it
//   D  a pending opt-out the job has taken is not taken again
//   E  CONCURRENCY: twenty accounts opted out here while the other node
//      writes an event about each
//   P  a node of an older build's opt-out and opt-in stand (P1, P1b, P1c);
//      the holder's cancel stands over the job's opt-out-effective from the
//      same state (P2); an opt event sent by hand is not counted (P4); the
//      job's own SET after a cancel won does not undo it (P6); an act on
//      three streams is one counted move (P7)
//   E2E the same through `ssf.emitRiscAccountAct()` and three poll streams
//   RB  an opt move counted inside a rolled-back unit is undone
//   X  A DROP IS A MARKER (#2841): a reset here, and the cap's eviction,
//      keep an opt-out the other node recorded meanwhile; an opted-in
//      marker goes a day later; markers count against the cap, the settled
//      ones going first; CONCURRENCY: twenty accounts opted out
//      there while one reset here drops them all
// ===========================================================================

const harness = require('./tools/two_node_store');

const log = require('bunyan').createLogger({ name: 'risc_opt_out_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const HANDLE = 'risc.register';
const ASSERTIONS = 21;
const ISS = 'https://sts.example';

function row(fields) {
  log.debug("Entering row().");
  log.debug("Leaving row().");
  return Object.assign({ accountId: 'a', lifecycle: 'active',
    optOut: 'opt-in', optOutInitiatedAt: '', updatedAt: '2026-01-01',
    counts: {}, total: 0 }, fields);
}

function sectionA(t, merge) {
  log.debug("Entering sectionA().");
  const rows = [row({}),
    row({ optOut: 'opt-out-initiated', optOutInitiatedAt: '2026-01-02',
          optGen: 1, updatedAt: '2026-01-02' }),
    row({ lifecycle: 'disabled', updatedAt: '2026-01-03', total: 1 }),
    row({ optOut: 'opt-in', optGen: 2, updatedAt: '2026-01-04' }),
    row({ optOut: 'opt-out-initiated', optGen: 1, updatedAt: '2026-01-02' }),
    row({ optOut: 'opt-out', optGen: 2, updatedAt: '2026-01-01',
          total: 4 }),
    row({ lifecycle: 'disabled', updatedAt: '2026-01-03', total: 2 }),
    // The job's opt-out-effective and the holder's cancel, from one count.
    row({ optOut: 'opt-out', optGen: 3, optBy: 'job',
          optAt: '2026-01-05T00:00:00.002Z', optMark: 'opt-out' }),
    row({ optOut: 'opt-in', optGen: 3, optAt: '2026-01-05T00:00:00.001Z',
          optMark: 'opt-in' }),
    // A node of an older build moved the state without a stamp.
    row({ optOut: 'opt-out-initiated', optOutInitiatedAt: '2026-01-06',
          optGen: 3, optAt: '2026-01-05T00:00:00.001Z', optMark: 'opt-in',
          updatedAt: '2026-01-06' }),
    // The same instant, two states.
    row({ optOut: 'opt-in', optGen: 4, optAt: '2026-01-07T00:00:00.000Z',
          optMark: 'opt-in', updatedAt: '2026-01-07' }),
    row({ optOut: 'opt-out', optGen: 4, optAt: '2026-01-07T00:00:00.000Z',
          optMark: 'opt-out', updatedAt: '2026-01-07', total: 9 })];
  // Every row again with its members in the other order, and with an
  // `optGen` of 0 written out: the same content.
  rows.slice().forEach(function (one) {
    const turned = {};
    Object.keys(one).reverse().forEach(function (name) {
      turned[name] = one[name];
    });
    if (!one.optGen) {
      turned.optGen = 0;
    }
    rows.push(turned);
  });
  const text = function (one) {
    const own = Object.assign({}, one);
    if (!own.optGen) {
      delete own.optGen;
    }
    return JSON.stringify(Object.entries(own).sort());
  };
  const bad = [];
  rows.forEach(function (a, i) {
    rows.forEach(function (b, j) {
      if (text(merge(a, b)) !== text(merge(b, a))) {
        bad.push(i + '/' + j);
      }
      rows.forEach(function (c, k) {
        if (text(merge(merge(a, b), c)) !== text(merge(a, merge(b, c)))) {
          bad.push(i + '/' + j + '/' + k);
        }
      });
    });
  });
  const both = merge(rows[1], rows[2]);
  t.check(!bad.length && both.optOut === 'opt-out-initiated' &&
          both.lifecycle === 'disabled' &&
          merge(rows[1], rows[3]).optOut === 'opt-in' &&
          merge(rows[1], rows[4]).optOutInitiatedAt === '' &&
          merge(rows[7], rows[8]).optOut === 'opt-in' &&
          merge(rows[8], rows[9]).optOut === 'opt-out-initiated',
          'A. the merge is the same in any order and whatever the order of ' +
          'a row\'s members; the opt state is the holder\'s latest move ' +
          '(over the job\'s at one count, an older build\'s move dated by ' +
          'its write) and the rest the latest change',
          bad.slice(0, 20).join(' ') + ' ' + text(both));
  log.debug("Leaving sectionA().");
}

async function body(t, node) {
  log.debug("Entering body().");
  const config = require('../common/config');
  config.setOverride('risc.enabled', true);
  require('../common/protocol_stack');
  const risc = require('../ssf/risc');
  sectionA(t, risc.RiscRegister.mergeRows);
  // Each due event applied as the no-stream path does.
  const act = function (who, name) {
    risc.observeAct({ username: who, act: name, issuer: ISS })
      .forEach(function (one) {
        risc.applyDue(one);
      });
  };
  const optOut = function (who) {
    act(who, 'optOutInitiated');
  };
  // The other node's whole row, written from a copy that predates the
  // opt-out, about an account event it saw a moment later.
  const there = function (who, base) {
    node.write(HANDLE, who, Object.assign({}, base, {
      lifecycle: 'disabled', updatedAt: new Date(Date.now() + 1000)
        .toISOString(), total: 7 }));
  };
  // B1.
  act('b1', 'credentialChangeRequired');
  await node.minted.flush();
  const before = node.stored(HANDLE, 'b1');
  optOut('b1');
  there('b1', before);
  await node.minted.flush();
  const saved = node.stored(HANDLE, 'b1');
  t.check(saved.optOut === 'opt-out-initiated' && saved.lifecycle ===
          'disabled' && risc.get('b1').optOut === 'opt-out-initiated',
          'B1. an opt-out saved here over the other node\'s account event ' +
          'keeps both, in the store and here', JSON.stringify(saved));
  // B2.
  act('b2', 'credentialChangeRequired');
  await node.minted.flush();
  const old = node.stored(HANDLE, 'b2');
  optOut('b2');
  await node.minted.flush();
  there('b2', old);
  await node.arrives(HANDLE, 'b2');
  t.check(risc.get('b2').optOut === 'opt-out-initiated' &&
          risc.get('b2').lifecycle === 'disabled',
          'B2. the other node\'s event arriving after an opt-out leaves the ' +
          'opt-out', JSON.stringify(risc.get('b2')));
  // The other node wrote its copy whole, as an older build does; the next
  // write of the account here puts the opt-out back in the store.
  act('b2', 'recoveryChanged');
  await node.minted.flush();
  t.equal(node.stored(HANDLE, 'b2').optOut, 'opt-out-initiated',
          'B3. and the next write of the account here puts it back in the ' +
          'store, behind an older build\'s copy');
  // C.
  act('b2', 'optOutCancelled');
  await node.minted.flush();
  there('b2', Object.assign({}, old, { optOut: 'opt-out-initiated',
                                       optGen: 1 }));
  await node.arrives(HANDLE, 'b2');
  t.equal(risc.get('b2').optOut, 'opt-in',
          'C. the holder\'s later opt-in stands over an older copy that ' +
          'says opted out');
  // D.
  config.setOverride('risc.optOutDelayHours', '0');
  const due = risc.optOutsDue();
  await node.minted.flush();
  const taken = node.stored(HANDLE, 'b1');
  there('b1', Object.assign({}, taken, { optOutInitiatedAt:
    risc.get('b1').optOutInitiatedAt || '2026-01-01T00:00:00.000Z' }));
  await node.arrives(HANDLE, 'b1');
  config.clearOverride('risc.optOutDelayHours');
  t.check(due.indexOf('b1') >= 0 && !risc.get('b1').optOutInitiatedAt,
          'D. a pending opt-out the job has taken is not made due again by ' +
          'an older copy', JSON.stringify(risc.get('b1')));
  // E.
  const many = [];
  for (let i = 0; i < 20; i += 1) {
    const who = 'e' + i;
    act(who, 'credentialChangeRequired');
    many.push(who);
  }
  await node.minted.flush();
  const copies = many.map(function (who) {
    return node.stored(HANDLE, who);
  });
  await Promise.all(many.map(async function (who, i) {
    await new Promise(function (resolve) { setTimeout(resolve, i % 5); });
    optOut(who);
    const flushed = i % 2 ? node.minted.flush() : null;
    there(who, copies[i]);
    await flushed;
    await (i % 4 ? node.minted.flush() : node.arrives(HANDLE, who));
  }));
  await node.minted.flush();
  const lost = many.filter(function (who) {
    return node.stored(HANDLE, who).optOut !== 'opt-out-initiated' ||
           risc.get(who).optOut !== 'opt-out-initiated';
  });
  t.check(!lost.length, 'E. of twenty opt-outs at once with the other ' +
          'node\'s events, none is lost', lost.join(' '));
  // P. A node of an older build: it writes the row it holds whole, with its
  // own `updatedAt`, and never touches `optGen` or the stamp.
  const olderBuild = function (who, base, fields) {
    node.write(HANDLE, who, Object.assign({}, base, fields, {
      updatedAt: new Date(Date.now() + 1000).toISOString() }));
  };
  act('p1', 'credentialChangeRequired');
  await node.minted.flush();
  olderBuild('p1', node.stored(HANDLE, 'p1'), {
    optOut: 'opt-out-initiated', optOutInitiatedAt: new Date().toISOString() });
  await node.arrives(HANDLE, 'p1');
  t.equal(risc.get('p1').optOut, 'opt-out-initiated',
          'P1. an opt-out made at a node of an older build stands here');
  act('p1', 'recoveryChanged');
  await node.minted.flush();
  t.equal(node.stored(HANDLE, 'p1').optOut, 'opt-out-initiated',
          'P1b. and the next write here keeps it in the store');
  optOut('p1c');
  await node.minted.flush();
  olderBuild('p1c', node.stored(HANDLE, 'p1c'), {
    optOut: 'opt-in', optOutInitiatedAt: '' });
  await node.arrives(HANDLE, 'p1c');
  t.equal(risc.get('p1c').optOut, 'opt-in',
          'P1c. an opt-in made at a node of an older build after an opt-out ' +
          'here stands too');
  // The holder's cancel here, and the job's opt-out-effective at the other
  // node from the same opt-out-initiated, a moment later.
  optOut('p2');
  await node.minted.flush();
  const pending = node.stored(HANDLE, 'p2');
  act('p2', 'optOutCancelled');
  await node.minted.flush();
  node.write(HANDLE, 'p2', Object.assign({}, pending, {
    optOut: 'opt-out', optOutInitiatedAt: '',
    optGen: (Number(pending.optGen) || 0) + 1, optBy: 'job',
    optAt: new Date(Date.now() + 1000).toISOString(), optMark: 'opt-out',
    updatedAt: new Date(Date.now() + 1000).toISOString() }));
  await node.arrives(HANDLE, 'p2');
  act('p2', 'recoveryChanged');
  await node.minted.flush();
  t.check(risc.get('p2').optOut === 'opt-in' &&
          node.stored(HANDLE, 'p2').optOut === 'opt-in',
          'P2. the holder\'s cancel stands over the job\'s ' +
          'opt-out-effective made from the same state',
          JSON.stringify(node.stored(HANDLE, 'p2')));
  // A SET that went out, or one sent by hand, moves the state uncounted.
  optOut('p4');
  const held = structuredClone(risc.get('p4'));
  risc.applyToState(held, 'https://schemas.openid.net/secevent/risc/' +
                    'event-type/opt-in', {});
  t.check(held.optOut === 'opt-in' &&
          (Number(held.optGen) || 0) ===
          (Number(risc.get('p4').optGen) || 0),
          'P4. an opt-in sent by hand moves the state and is not counted ' +
          'as the holder\'s move', JSON.stringify(held));
  // The ordinary path: a stream takes the event, the act's move is counted
  // once (`countOptMove()`), and each stream's SET comes back through
  // `noteTransmitted()` after signing.
  let jtis = 0;
  const sent = function (due, streams) {
    for (let i = 0; i < streams; i += 1) {
      jtis += 1;
      risc.noteTransmitted({ stream_id: 's' + i }, { iss: ISS,
        jti: 'j' + jtis, sub_id: due.subject,
        events: { [due.uri]: due.payload } });
    }
  };
  const viaStreams = function (who, name) {
    const dues = risc.observeAct({ username: who, act: name, issuer: ISS });
    dues.forEach(function (one) {
      risc.countOptMove(one);
    });
    return dues;
  };
  // P6: the job makes the opt-out effective here; the holder's cancel at
  // the other node from the same state wins; then the job's own SET is
  // counted here after signing.
  optOut('p6');
  await node.minted.flush();
  const job = viaStreams('p6', 'optOutEffective');
  await node.minted.flush();
  const effective = node.stored(HANDLE, 'p6');
  node.write(HANDLE, 'p6', Object.assign({}, effective, {
    optOut: 'opt-in', optOutInitiatedAt: '', optBy: undefined,
    optAt: new Date(Date.now() - 1000).toISOString(), optMark: 'opt-in' }));
  await node.arrives(HANDLE, 'p6');
  job.forEach(function (one) {
    sent(one, 2);
  });
  await node.minted.flush();
  t.check(risc.get('p6').optOut === 'opt-in' &&
          node.stored(HANDLE, 'p6').optOut === 'opt-in',
          'P6. the job\'s own SET counted after the holder\'s cancel won ' +
          'does not undo the cancel, here or in the store',
          JSON.stringify(node.stored(HANDLE, 'p6')));
  // P7.
  const gen = Number((risc.get('p7') || {}).optGen) || 0;
  viaStreams('p7', 'optOutInitiated').forEach(function (one) {
    sent(one, 3);
  });
  t.check(risc.get('p7').optOut === 'opt-out-initiated' &&
          Number(risc.get('p7').optGen) === gen + 1 &&
          risc.get('p7').total === 3,
          'P7. an act sent on three streams is one counted move',
          JSON.stringify(risc.get('p7')));
  // E2E: the same through `ssf.emitRiscAccountAct()` and three real poll
  // streams, so the count is made by `sendOneRiscEvent()` itself. While the
  // SETs are signed the row is moved, as the merge does when another node's
  // move wins; the SETs coming back must not move it again.
  config.setOverride('ssf.enabled', 'true');
  const ssfStreams = require('../ssf/ssf_streams');
  const ssf = require('../ssf/ssf');
  const setEvents = require('../ssf/ssf_events');
  const optTypes = ['opt-out-initiated', 'opt-out-cancelled',
                    'opt-out-effective', 'opt-in'].map(function (name) {
    return setEvents.RISC_PREFIX + name;
  });
  const made = [0, 1, 2].map(function (i) {
    return ssfStreams.createStream({ delivery: { method:
      ssfStreams.DELIVERY_POLL }, events_requested: optTypes },
    { issuer: ISS, principal: 'e2e-' + i,
      audience: 'https://receiver.test/' + i });
  });
  const realSign = setEvents.signSet;
  let signed = 0;
  setEvents.signSet = function (claims, options) {
    signed += 1;
    const held = risc.get('e2e');
    if (held && held.optOut !== 'opt-in') {
      held.optOut = 'opt-in';
      held.optOutInitiatedAt = '';
      held.optMark = 'opt-in';
    }
    return realSign.call(setEvents, claims, options);
  };
  let e2e;
  try {
    e2e = await ssf.emitRiscAccountAct({ username: 'e2e',
      act: 'optOutInitiated', initiatingEntity: 'user' });
  } finally {
    setEvents.signSet = realSign;
  }
  const after = risc.get('e2e') || {};
  // RB: an opt move counted inside a unit that is rolled back.
  const scope = require('../persistence/write_scope');
  act('rb', 'credentialChangeRequired');
  await node.minted.flush();
  const rbGen = Number(risc.get('rb').optGen) || 0;
  const unit = scope.begin('risc_opt_out_nodes', null);
  await scope.run(unit, function () {
    viaStreams('rb', 'optOutInitiated');
    return Promise.resolve();
  });
  scope.end(unit, 'abort', 'the test');
  await node.minted.flush();
  const rolled = risc.get('rb');
  t.check(rolled.optOut === 'opt-in' &&
          (Number(rolled.optGen) || 0) === rbGen &&
          node.stored(HANDLE, 'rb').optOut === 'opt-in' &&
          (Number(node.stored(HANDLE, 'rb').optGen) || 0) === rbGen,
          'RB. an opt move counted inside a unit that is rolled back is ' +
          'undone, here and in the store', JSON.stringify(rolled));
  // Every stream that takes the type is sent one: the three made here and
  // the service's own.
  const sentTo = (e2e && e2e.sent) || 0;
  t.check(made.every(function (one) { return one.ok; }) && sentTo >= 3 &&
          signed === sentTo && Number(after.optGen) === 1 &&
          after.optOut === 'opt-in' && after.total === sentTo,
          'E2E. an act through three poll streams is counted once by the ' +
          'emitter, and the SETs signed after the row moved do not move it ' +
          'back', JSON.stringify({ e2e: e2e, signed: signed,
            optGen: after.optGen, optOut: after.optOut, total: after.total,
            made: made.map(function (one) { return one.errors; }) }));
  // X. A key the store no longer holds reads as nothing.
  const storedOr = function (who) {
    try {
      return node.stored(HANDLE, who);
    } catch (e) {
      log.debug("Caught in body(): " + ((e && e.message) || e));
      return undefined;
    }
  };
  // X. The other node's opt-out of a row this node holds as opted in,
  // written to the store and not yet heard of here.
  const optedThere = function (who) {
    const mine = node.stored(HANDLE, who);
    const at = new Date(Date.now() + 1000).toISOString();
    node.write(HANDLE, who, Object.assign({}, mine, {
      optOut: 'opt-out-initiated', optOutInitiatedAt: at,
      optGen: (Number(mine.optGen) || 0) + 1, optBy: 'holder', optAt: at,
      optMark: 'opt-out-initiated', updatedAt: at }));
  };
  act('x1', 'credentialChangeRequired');
  await node.minted.flush();
  optedThere('x1');
  risc.clear();
  await node.minted.flush();
  const cleared = storedOr('x1');
  await node.arrives(HANDLE, 'x1');
  t.check(!!cleared && cleared.optOut === 'opt-out-initiated' &&
          (risc.get('x1') || {}).optOut === 'opt-out-initiated' &&
          (risc.get('x1') || {}).total === 0,
          'X. a reset here keeps the opt-out the other node recorded ' +
          'meanwhile, in the store and here, and nothing else of the row',
          JSON.stringify(cleared));
  act('x2', 'credentialChangeRequired');
  await node.minted.flush();
  optedThere('x2');
  config.setOverride('risc.maxAccountsTracked', String(risc.list().length));
  act('x3', 'credentialChangeRequired');
  config.clearOverride('risc.maxAccountsTracked');
  await node.minted.flush();
  const evicted = storedOr('x2');
  t.check(!!evicted && evicted.optOut === 'opt-out-initiated',
          'X. and so does the cap\'s eviction of the row',
          JSON.stringify(evicted));
  act('x5', 'credentialChangeRequired');
  await node.minted.flush();
  const later = new Date(Date.now() + 2000).toISOString();
  node.write(HANDLE, 'x5', Object.assign({}, node.stored(HANDLE, 'x5'), {
    dropped: new Date(Date.now() - 2 * 86400000).toISOString(),
    updatedAt: later }));
  await node.arrives(HANDLE, 'x5');
  const hidden = !risc.get('x5');
  const purgedNow = risc.purgeMarkers();
  await node.minted.flush();
  t.check(hidden && purgedNow >= 1 && storedOr('x5') === undefined,
          'X. an opted-in marker is no row here, and the job deletes it for ' +
          'good a day after the drop', JSON.stringify(storedOr('x5')));
  // MARKERS COUNT AGAINST THE CAP: two opted-in markers past the settle
  // window go first when a new row takes the store over it, and an
  // opt-out's marker stays.
  const settledAgo = new Date(Date.now() - 20 * 60000).toISOString();
  for (const who of ['y1', 'y2']) {
    act(who, 'credentialChangeRequired');
    await node.minted.flush();
    node.write(HANDLE, who, Object.assign({}, node.stored(HANDLE, who), {
      dropped: settledAgo, updatedAt: new Date(Date.now() + 2000)
        .toISOString() }));
    await node.arrives(HANDLE, who);
  }
  const shownBefore = risc.list().length;
  config.setOverride('risc.maxAccountsTracked', String(shownBefore + 1));
  act('y3', 'credentialChangeRequired');
  config.clearOverride('risc.maxAccountsTracked');
  await node.minted.flush();
  t.check(storedOr('y1') === undefined && storedOr('y2') === undefined &&
          !!risc.get('y3') && (storedOr('x1') || {}).optOut ===
            'opt-out-initiated' && risc.list().length === shownBefore + 1,
          'X. markers count against the cap: over it, the settled opted-in ' +
          'markers go before any row, and an opt-out stays',
          JSON.stringify([storedOr('y1'), storedOr('y2'), !!risc.get('y3'),
            (storedOr('x1') || {}).optOut, risc.list().length,
            shownBefore]));
  const crowd = [];
  for (let i = 0; i < 20; i += 1) {
    crowd.push('xc' + i);
    act('xc' + i, 'credentialChangeRequired');
  }
  await node.minted.flush();
  crowd.forEach(function (who, i) {
    if (i % 2 === 0) {
      optedThere(who);
    }
  });
  risc.clear();
  await node.minted.flush();
  const wrongly = crowd.filter(function (who, i) {
    const row = storedOr(who);
    return i % 2 === 0 ? !row || row.optOut !== 'opt-out-initiated'
                       : !!row && !row.dropped;
  });
  t.check(!wrongly.length, 'X. of twenty rows dropped by one reset while ' +
          'the other node opted ten of them out, the ten keep the opt-out ' +
          'and the other ten are dropped', wrongly.join(' '));
  log.debug("Leaving body().");
}

function run(t) {
  log.debug("Entering run().");
  harness.runInChild(t, __filename, ASSERTIONS);
  log.debug("Leaving run().");
}

if (require.main === module && process.env[harness.OUT]) {
  harness.childMain(body);
}

module.exports = {
  name: 'risc_opt_out_nodes',
  describe: 'an account holder\'s RISC opt-out stands over another node\'s ' +
            'account event, and only their own later move undoes it (#1590)',
  run: run
};
