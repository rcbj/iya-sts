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
//   F  the front's real reap() records it: a stub worker forked through the
//      real pool (`useWorkerModule()`) exits, and its run is in
//      `dualControl.goneThreads` (#2825; with the call removed nothing else
//      fails)
// ===========================================================================

const fs = require('fs');
const os = require('os');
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

// F's stub, a worker THREAD as the real one is: the pool's start handshake
// (`begin` in, `ready` out, listening on the socket it is given), and an
// exit on its own when told, as a crash is.
const STUB = [
  "'use strict';",
  "const http = require('http');",
  "const wt = require('worker_threads');",
  "wt.parentPort.on('message', function (m) {",
  "  if (m && (m.stop || m.die2825)) {",
  "    process.exit(m.stop ? 0 : 3);",
  "  }",
  "  if (!m || !m.begin) { return; }",
  "  http.createServer(function (req, res) {",
  "    res.end('stub');",
  "  }).listen(m.socket, function () {",
  "    wt.parentPort.postMessage({ ready: true });",
  "  });",
  "});",
  ""
].join('\n');

function pause(ms) {
  log.debug("Entering pause().");
  log.debug("Leaving pause().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// F: forks the stub through the REAL pool, lets it exit, and answers what
// the front's reap() left in the real `dualControl.goneThreads`.
async function reapedThread() {
  log.debug("Entering reapedThread().");
  const pool = require('../common/request_pool');
  const realms = require('../common/realms');
  const { DualControl } = require('../admin-core/dual_control');
  const gone = DualControl.defaultDeps().goneThreads;
  const lookup = function (run) {
    return realms.run(realms.get(realms.DEFAULT_ID), function () {
      return gone.get(run);
    });
  };
  const stubPath = path.join(os.tmpdir(), 'sts-dc-thread-stub-' +
                             process.pid + '.js');
  fs.writeFileSync(stubPath, STUB);
  const had = process.env.STS_WORKERS_REQUEST_COUNT;
  process.env.STS_WORKERS_REQUEST_COUNT = '1';
  const out = { started: false, run: '', before: null, after: null };
  pool.reset();
  pool.useWorkerModule(stubPath);
  try {
    const entry = pool.fork(pool.PROTOCOL_POOL, 0);
    await Promise.race([entry.settled, pause(20000)]);
    out.started = !!entry.ready;
    out.run = entry.threadRun || '';
    out.before = lookup(out.run) || null;
    if (out.started) {
      entry.child.send({ die2825: true });
      for (let i = 0; i < 200 && !lookup(out.run); i += 1) {
        await pause(50);
      }
    }
    out.after = lookup(out.run) || null;
  } finally {
    await pool.stop(3000);
    pool.reset();
    if (had === undefined) {
      delete process.env.STS_WORKERS_REQUEST_COUNT;
    } else {
      process.env.STS_WORKERS_REQUEST_COUNT = had;
    }
    try {
      fs.unlinkSync(stubPath);
    } catch (e) {
      log.debug("Caught in reapedThread(): " + ((e && e.message) || e));
      // A temporary file left behind fails nothing.
    }
  }
  log.debug("Leaving reapedThread().");
  return out;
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
  const reaped = await reapedThread();
  t.check(reaped.started && !!reaped.run && reaped.before === null &&
          !!reaped.after && Number(reaped.after.at) > 0,
          'F. a worker forked through the real pool that exits on its own ' +
          'is reaped, and its thread\'s run is recorded in ' +
          'dualControl.goneThreads', JSON.stringify(reaped));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'dual_control_runner_threads',
  describe: 'an act approved in a request worker reads as running to every ' +
            'thread of its node, through the pool\'s own environment (#1590)',
  run: run
};
