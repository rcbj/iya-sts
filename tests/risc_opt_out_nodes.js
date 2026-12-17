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
// ===========================================================================

const harness = require('./tools/two_node_store');

const log = require('bunyan').createLogger({ name: 'risc_opt_out_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const HANDLE = 'risc.register';
const ASSERTIONS = 7;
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
    row({ lifecycle: 'disabled', updatedAt: '2026-01-03', total: 2 })];
  const text = function (one) {
    return JSON.stringify(Object.entries(one).sort());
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
          merge(rows[1], rows[4]).optOutInitiatedAt === '',
          'A. the merge is the same in any order; the opt state is the ' +
          'holder\'s latest move and the rest the latest change',
          bad.join(' ') + ' ' + text(both));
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
