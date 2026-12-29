// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cell_delivery_restart.js
//
// ===========================================================================
// A DELIVERY BETWEEN CELLS THAT WAS QUEUED WHEN THE NODE STOPPED.
//
// Two lives over one store (`tools/restarted_store.js`).
//
//   A  the other cell does not answer: the delivery stays queued, and is in
//      the store when the node stops
//   B  the next life has the store and the sweep as soon as the service has
//      loaded, before anything asks for a delivery; the sweep is one job
//   C  the sweep then sends what was queued, once, and it is done
// ===========================================================================

const harness = require('./tools/restarted_store');

const log = require('bunyan').createLogger({ name: 'cell_delivery_restart',
  level: process.env.LOG_LEVEL || 'info' });

const HANDLE = 'cells.deliveries';
const JOB = 'cells.delivery-sweep';
const ASSERTIONS = 9;
const CELL = 'eu';
const OP = 'test-operation';

// Answers in place of the other cell, and keeps what was sent to it.
function otherCell(answer) {
  log.debug('Entering otherCell().');
  const sent = [];
  require('../common/cell_channel').call = function (cell, op, body) {
    sent.push(cell + ' ' + op + ' ' + JSON.stringify(body));
    return answer();
  };
  log.debug('Leaving otherCell().');
  return sent;
}

async function until(ready) {
  log.debug('Entering until().');
  for (let i = 0; i < 400 && !ready(); i += 1) {
    await new Promise(function (resolve) {
      setTimeout(resolve, 25);
    });
  }
  log.debug('Leaving until().');
}

async function stopped(t, store) {
  log.debug('Entering stopped().');
  require('../common/protocol_stack');
  await store.start();
  const sent = otherCell(function () {
    return Promise.reject(new Error('connect ECONNREFUSED'));
  });
  const deliveries = require('../common/cell_deliveries');
  deliveries.deliver(CELL, OP, { n: 1 });
  await until(function () {
    const row = deliveries.rows({})[0];
    return row && row.attempts === 1 && !row.inFlight;
  });
  const row = deliveries.rows({})[0] || {};
  t.equal(sent.length, 1, 'A. the delivery was tried');
  t.equal(row.state, 'pending', 'A. and is still queued');
  await store.stop();
  t.equal(store.kept(HANDLE), 1, 'A. it is in the store');
  log.debug('Leaving stopped().');
}

async function started(t, store) {
  log.debug('Entering started().');
  require('../common/protocol_stack');
  t.check(require('../common/realms').handleFor(HANDLE),
    'B. the store is declared once the service has loaded');
  await store.start();
  const scheduler = require('../cluster/scheduler');
  const job = scheduler.job(JOB);
  t.equal(scheduler.jobIds().filter(function (id) {
    return id === JOB;
  }).length, 1, 'B. the sweep is one job');
  const sent = otherCell(function () {
    return Promise.resolve({ ok: true });
  });
  const deliveries = require('../common/cell_deliveries');
  // Due a backoff after the attempt that failed.
  await until(function () {
    return !deliveries.rows({}).some(function (row) {
      return Number(row.nextAttemptAt) > Date.now();
    });
  });
  if (job) {
    await job.run();
  }
  t.equal(sent.join('; '), CELL + ' ' + OP + ' {"n":1}',
    'C. the sweep sends what was queued, once');
  const rows = deliveries.rows({});
  t.equal(rows.length, 1, 'C. it is the one that was queued');
  t.equal(rows[0] && rows[0].state, 'sent', 'C. and it is done');
  deliveries.deliver(CELL, OP, { n: 2 });
  t.equal(scheduler.jobIds().filter(function (id) {
    return id === JOB;
  }).length, 1, 'B. and still one job after the next delivery');
  log.debug('Leaving started().');
}

function run(t) {
  log.debug('Entering run().');
  harness.runLives(t, __filename, 2, ASSERTIONS);
  log.debug('Leaving run().');
}

if (require.main === module && process.env[harness.LIFE]) {
  // This service is one of two cells, read when it loads.
  Object.assign(process.env, { STS_CELL_ID: 'usw',
    STS_CELL_JURISDICTION: 'us', STS_CELL_PEERS: JSON.stringify([
      { id: CELL, jurisdiction: 'eu', url: 'https://eu.cells.test:8443' }]) });
  harness.childMain([stopped, started]);
}

module.exports = {
  name: 'cell_delivery_restart',
  describe: 'a delivery between cells that was queued when the node stopped ' +
            'is sent once it has started again',
  run: run
};
