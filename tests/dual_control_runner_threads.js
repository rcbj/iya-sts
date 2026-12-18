// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: dual_control_runner_threads.js
//
// ===========================================================================
// AN ACT APPROVED IN A REQUEST WORKER IS ALIVE TO EVERY THREAD OF ITS NODE
// (#1590).
//
// An approved held act records the node and start running it, and the job
// leaves it while that start is alive (`cluster.js`'s `runnerAlive()`). A
// request worker is a thread with an environment of its own, and it must
// answer its front's start: one that drew its own made every act approved
// in a worker read as stopped to the job in another thread, which ended it
// at fifteen minutes while it ran. Real worker threads, the pool's own
// environment, the real `runnerAlive()`, unclustered.
//
//   A  a worker thread answers the front's start
//   B  a runner recorded in a worker reads alive here, and another start's
//      reads gone
//   C  the job leaves an approved act a worker recorded, past fifteen
//      minutes
//   D  the runner names the worker thread's own run, the one the pool
//      handed it (#2825)
//   E  an act whose worker thread its front reaped is ended as stopped once
//      the abandon delay has passed, not at the day's limit; another
//      thread's going changes nothing (#2825)
// ===========================================================================

const path = require('path');
const { Worker } = require('worker_threads');

const log = require('bunyan').createLogger({
  name: 'dual_control_runner_threads', level: process.env.LOG_LEVEL || 'info'
});

const ROOT = path.join(__dirname, '..');

// The run the pool would draw for the thread (#2825).
const THREAD_RUN = 'thread-run-2825';

// What a worker thread started by the pool answers.
function askWorker() {
  log.debug("Entering askWorker().");
  const pool = require('../common/request_pool');
  const code = 'const { parentPort } = require("worker_threads");\n' +
    'const cluster = require(' + JSON.stringify(ROOT + '/cluster/cluster') +
    ');\n' +
    'const dc = require(' +
    JSON.stringify(ROOT + '/admin-core/dual_control') + ');\n' +
    'parentPort.postMessage({ start: cluster.startId(),\n' +
    '  runner: dc.DualControl.defaultDeps().runner() });\n';
  log.debug("Leaving askWorker().");
  return new Promise(function (resolve, reject) {
    const worker = new Worker(code, { eval: true,
      env: pool.threadEnvironment('protocol', 0, THREAD_RUN) });
    worker.once('message', function (answer) {
      worker.terminate().then(function () {
        resolve(answer);
      }, reject);
    });
    worker.once('error', reject);
  });
}

async function run(t) {
  log.debug("Entering run().");
  const cluster = require('../cluster/cluster');
  const { DualControl } = require('../admin-core/dual_control');
  const answer = await askWorker();
  t.check(answer.start && answer.start === cluster.startId(),
          'A. a request worker thread answers its front\'s start',
          JSON.stringify([answer.start, cluster.startId()]));
  t.check(cluster.runnerAlive(answer.runner) === true &&
          cluster.runnerAlive({ node: '', start: 'another-start' }) ===
            false && cluster.runnerAlive({}) === null,
          'B. a runner recorded in a worker is alive here; another start\'s ' +
          'is gone, and none recorded is not known',
          JSON.stringify(answer.runner));
  const rows = new Map();
  const deps = Object.assign(DualControl.defaultDeps(), { requests: rows,
    goneThreads: new Map(),
    now: function () { return Date.now() + 3600 * 1000; },
    audit: { audit: function () {} } });
  const dc = new DualControl(deps);
  const at = Math.floor(Date.now() / 1000);
  rows.set('dc_runner', { id: 'dc_runner', status: 'approved',
    operationId: 'rotateKek', what: 'Rotate the key-encryption key',
    requester: { name: 'alice' }, authority: 'ADMIN_WRITE',
    createdAt: at, expiresAt: at + 86400, decidedBy: 'bob', decidedAt: at,
    runner: answer.runner });
  await dc.sweep();
  t.equal(rows.get('dc_runner').status, 'approved',
          'C. the job leaves an act a worker of this start is running, an ' +
          'hour after it was approved');
  t.check(answer.runner.thread === THREAD_RUN &&
          cluster.threadRun() === '',
          'D. the runner names the worker thread\'s own run; a front ' +
          'process has none', JSON.stringify(answer.runner));
  // Another thread of this start gone: the act is still left.
  dc.noteThreadGone('another-thread-run');
  await dc.sweep();
  const left = rows.get('dc_runner').status;
  // Its own thread gone: ended as stopped, an hour in, not at a day.
  dc.noteThreadGone(THREAD_RUN);
  await dc.sweep();
  const ended = rows.get('dc_runner');
  t.check(left === 'approved' && ended.status === 'failed' &&
          /service stopped/.test(JSON.stringify(ended)) &&
          !!deps.goneThreads.get(THREAD_RUN),
          'E. an act whose worker thread was reaped is ended as stopped ' +
          'once the abandon delay has passed; another thread\'s going ' +
          'leaves it', JSON.stringify([left, ended.status]));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'dual_control_runner_threads',
  describe: 'an act approved in a request worker reads as running to every ' +
            'thread of its node, through the pool\'s own environment (#1590)',
  run: run
};
