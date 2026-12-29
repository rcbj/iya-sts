// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: replication_behind.js
//
// ===========================================================================
// WHETHER A PROCESS IS HEARING THE OTHERS (#3147): `hearing()` in
// `persistence/persistence_replication.js`. A process that says it is behind
// refuses every hardware credential, so it has to be right both ways. Each
// case drives a follower of its own over a stand-in log, on a clock moved by
// hand; nothing waits.
// ===========================================================================

const log = require('bunyan').createLogger({ name: 'replication-behind',
  level: process.env.LOG_LEVEL || 'info' });

const MINUTE = 60 * 1000;
const realNow = Date.now;
let ahead = 0;

function advance(ms) {
  log.debug("Entering advance().");
  ahead += ms;
  Date.now = function () {
    return realNow() + ahead;
  };
  log.debug("Leaving advance().");
}

// A log of `rows` rows; `away` makes each read of it fail.
function standIn() {
  log.debug("Entering standIn().");
  const store = { rows: [], away: false };
  store.latestChangeSeq = function () {
    return Promise.resolve(0);
  };
  store.changesSince = function (after, limit) {
    return store.away ? Promise.reject(new Error('the store is away'))
      : Promise.resolve(store.rows.filter(function (row) {
        return row.seq > after;
      }).slice(0, limit));
  };
  store.changesAt = function () {
    return Promise.resolve([]);
  };
  store.add = function (count) {
    for (let i = 0; i < count; i++) {
      store.rows.push({ seq: store.rows.length + 1, kind: 'test', realm: '',
                        key: 'k' + store.rows.length, origin: 'other' });
    }
  };
  log.debug("Leaving standIn().");
  return store;
}

async function run(t) {
  log.debug("Entering run().");
  const replication = require('../persistence/persistence_replication');
  const scheduler = require('../cluster/scheduler');
  const config = require('../common/config');
  const said = [];
  const fresh = async function (applier) {
    log.debug("Entering fresh().");
    const store = standIn();
    const follower = replication.createReplication('behind-test');
    await follower.start(store, { test: applier || function () {
      return null;
    } });
    log.debug("Leaving fresh().");
    return { store: store, follower: follower };
  };
  const followers = [];
  const wasOff = config.value('scheduler.disabledJobs');
  try {
    const none = replication.createReplication('behind-none');
    advance(10 * MINUTE);
    t.equal(none.hearing().why, '', '1. with no store to follow, never behind');

    const idle = await fresh();
    followers.push(idle.follower);
    const answers = [];
    for (let i = 0; i < 5; i++) {
      advance(50 * 1000);
      await idle.follower.syncNow();
      answers.push(idle.follower.hearing().why);
    }
    t.equal(answers.join(','), ',,,,', '2. an idle log that is still read ' +
            'is not behind, however long nothing is written');

    let slow = null;
    slow = await fresh(function () {
      // Each row takes twenty seconds; the whole pull takes three minutes.
      advance(20 * 1000);
      said.push(slow.follower.hearing().why);
      return null;
    });
    followers.push(slow.follower);
    slow.store.add(9);
    await slow.follower.syncNow();
    t.equal(said.length + ' ' + said.join('') + slow.follower.hearing().why,
            '9 ', '3. A LONG PULL STILL APPLYING ROWS is not behind, nor ' +
            'when it has just finished');

    const stalled = await fresh();
    followers.push(stalled.follower);
    stalled.store.away = true;
    await stalled.follower.syncNow();
    const once = stalled.follower.hearing().why;
    advance(MINUTE + 1000);
    await stalled.follower.syncNow();
    const minute = stalled.follower.hearing();
    stalled.store.away = false;
    await stalled.follower.syncNow();
    t.equal([once, minute.behind, minute.why,
             stalled.follower.hearing().why].join('|'), '|true|behind|',
            '4. A STALLED STORE: not after one failed pull, behind after a ' +
            'minute, and not once a pull completes');

    let during = '';
    let catching = null;
    catching = await fresh(function () {
      during += catching.follower.hearing().why + ' ';
      return null;
    });
    followers.push(catching.follower);
    advance(MINUTE + 1000);
    catching.store.add(3);
    await catching.follower.syncNow();
    t.equal(during + '|' + catching.follower.hearing().why,
            'behind behind behind |', '5. ONE ALREADY BEHIND stays so while ' +
            'it catches up, until the pull completes');

    const errorCodes = require('../common/error_codes');
    const stuck = await fresh(function (row) {
      if (row.seq === 2) {
        throw errorCodes.mark(new Error('its own flush'), 'STS-STORE-0176');
      }
      return null;
    });
    followers.push(stuck.follower);
    stuck.store.add(3);
    for (let i = 0; i < 4; i++) {
      await stuck.follower.pull();
      advance(20 * 1000);
    }
    t.equal(stuck.follower.hearing().why, 'behind', '6. A PAGE THAT FAILS AT ' +
            'THE SAME ROW each time is not progress');

    const off = await fresh();
    followers.push(off.follower);
    config.setOverride('scheduler.disabledJobs',
               'persistence.behind-test-change-log-pull');
    const job = scheduler.job('persistence.behind-test-change-log-pull');
    const atOnce = off.follower.hearing().why;
    await off.follower.syncNow();
    const nudged = off.follower.hearing().why;
    config.setOverride('scheduler.disabledJobs', String(wasOff || ''));
    t.equal([!!job, atOnce, nudged, off.follower.hearing().why].join('|'),
            'true|switched-off|switched-off|', '7. A PULL SWITCHED OFF is ' +
            'said at once, whether or not a nudge still pulls, and not once ' +
            'it is on');
  } finally {
    Date.now = realNow;
    ahead = 0;
    config.setOverride('scheduler.disabledJobs', String(wasOff || ''));
    for (const one of followers) {
      await one.stop();
    }
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'replication_behind',
  describe: 'a process says it is behind the others when its store stalls or ' +
            'its pull is switched off, and not when idle, applying a long ' +
            'pull or following nothing (#3147)',
  run: run
};
