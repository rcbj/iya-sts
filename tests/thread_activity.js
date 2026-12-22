// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: thread_activity.js
//
// ===========================================================================
// WHICH THREAD WAS BLOCKED, WHAT IT WAS RUNNING, AND WHERE A RUN RAN (#2614).
//
// `common/thread_activity.ts` names a thread and keeps a per-thread register
// of the requests and job bodies in flight; `persistence.js`'s event-loop
// report (STS-STORE-0068, STS-STORE-0192) reads both, and
// `cluster/scheduler.ts` logs each run's start and end with the thread it
// ran on. In process, because each is a library: nothing here binds a port.
//
//   A. the thread's name: `front` on the main thread; a request worker's pool,
//      position and thread id inside a real worker thread, the same text
//      `workerLabel()` builds on the pool's side; and the worker's register
//      is its own — nothing begun on the main thread is seen there;
//   B. the register: in flight oldest first, the KEEP longest finished, the
//      window reset, the reporting job left out, `end()` idempotent;
//   C. a path as a line may carry it: no query string, a long segment
//      replaced by its length, a realm id kept;
//   D. `watchApp()`: a request is in flight until its response finishes or
//      closes, and a second wrap is refused;
//   E. `during()`: a body that returns, throws, resolves and rejects is
//      ended each time and its answer passed on;
//   F. the scheduler: a body is an activity of its thread while it runs; a
//      run of a second or more is logged at info at its end, naming the job,
//      the realm, the node, the worker it ran on (by the pool's name), its
//      start and its duration; a short run logs nothing at info; a
//      per-process run names this thread;
//   G. `persistence.blockReportMs` is a per-process row, 5000 by default,
//      that 0 is legal for; STS-STORE-0192 is in the table;
//   H. the window's synchronous store reads (#2614's second part): each
//      question a `SyncQuery` bridge asks on this thread is counted with its
//      wait, by name — and a `minted.*` question by the store it read, never
//      a value asked about — the kinds that waited longest first, the
//      number of kinds bounded, the line saying so, and the window reset.
// ===========================================================================

delete process.env.CONFIG_FILE;

const path = require('path');
const EventEmitter = require('events');
const { Worker } = require('worker_threads');
const ROOT = path.join(__dirname, '..');
const kit = require('./scheduler_kit');
const ThreadActivity = require(ROOT + '/common/thread_activity');
const SyncQuery = require(ROOT + '/common/sync_query');

const log = require('bunyan').createLogger({ name: 'thread_activity',
  level: process.env.LOG_LEVEL || 'info' });

const MINUTE = 60000;

// What a worker thread says its name is, and what its register holds.
function askWorker(env) {
  log.debug('Entering askWorker().');
  const source =
    "const wt = require('worker_threads');" +
    "const A = require(wt.workerData.module);" +
    "const r = A.report('', false);" +
    "wt.parentPort.postMessage({ label: A.label(), " +
    "  inFlight: r.inFlightCount, id: wt.threadId });";
  log.debug('Leaving askWorker().');
  return new Promise(function (resolve, reject) {
    const w = new Worker(source, {
      eval: true, env: Object.assign({}, process.env, env),
      workerData: { module: ROOT + '/common/thread_activity' } });
    w.once('message', function (m) {
      resolve(m);
      w.terminate();
    });
    w.once('error', reject);
  });
}

function fakeRes() {
  log.debug('Entering fakeRes().');
  log.debug('Leaving fakeRes().');
  return new EventEmitter();
}

async function run(t) {
  log.debug('Entering run().');
  // -------------------------------------------------------------------------
  t.log.info('=== A. the thread\'s name ===');
  {
    ThreadActivity.resetForTest();
    t.equal(ThreadActivity.label(), 'front',
            'A1: the main thread is the front');
    t.equal(ThreadActivity.workerLabel('protocol', 3, 9),
            'protocol worker 3 (thread 9)',
            'A2: the pool\'s side names a worker by pool, position and ' +
            'thread');
    t.equal(ThreadActivity.workerLabel('surfaces', null, 4),
            'surfaces worker (thread 4)',
            'A3: a worker with no position is named by its thread');
    // Something in flight HERE, which the worker must not see.
    const token = ThreadActivity.begin('job', 'test.main', 'default');
    const answer = await askWorker({ STS_REQUEST_WORKER: '1',
                                     STS_REQUEST_WORKER_POOL: 'protocol',
                                     STS_REQUEST_WORKER_SLOT: 'protocol-3' });
    t.equal(answer.label, ThreadActivity.workerLabel('protocol', 3,
                                                     answer.id),
            'A4: a request worker names itself as the pool names it');
    t.equal(answer.inFlight, 0,
            'A5: a worker thread\'s register is its own: nothing the main ' +
            'thread has in flight is in it');
    const other = await askWorker({ STS_REQUEST_WORKER: '' });
    t.equal(other.label, 'thread ' + other.id,
            'A6: a thread that is not a request worker is named by its id');
    ThreadActivity.end(token);
  }

  // -------------------------------------------------------------------------
  t.log.info('=== B. the register ===');
  {
    ThreadActivity.resetForTest();
    const lag = ThreadActivity.begin('job', 'persistence.event-loop-lag',
                                     'default');
    const a = ThreadActivity.begin('job', 'test.a', 'acme');
    const b = ThreadActivity.begin('job', 'test.b', 'default');
    let r = ThreadActivity.report('persistence.event-loop-lag', false);
    t.check(r.inFlightCount === 2 && r.inFlight.length === 2 &&
            r.inFlight[0].what === 'test.a in realm acme' &&
            r.inFlight[1].what === 'test.b',
            'B1: in flight, oldest first, the reporting job left out, a ' +
            'realm other than the default named', JSON.stringify(r));
    ThreadActivity.end(a);
    ThreadActivity.end(a);
    r = ThreadActivity.report('persistence.event-loop-lag', false);
    t.check(r.inFlightCount === 1 && r.longest.length === 1 &&
            r.longest[0].what === 'test.a in realm acme',
            'B2: an ended activity leaves the flight and is kept among the ' +
            'longest, once however often it is ended', JSON.stringify(r));
    // Seven more: the longest keeps five.
    const tokens = [];
    for (let i = 0; i < 7; i++) {
      tokens.push(ThreadActivity.begin('job', 'test.n' + i, ''));
    }
    tokens.forEach(function (one) {
      ThreadActivity.end(one);
    });
    r = ThreadActivity.report('', true);
    t.check(r.longest.length === 5 && r.longest.every(function (one, i) {
      return i === 0 || r.longest[i - 1].ms >= one.ms;
    }), 'B3: at most five finished are kept, longest first',
            JSON.stringify(r.longest));
    r = ThreadActivity.report('', false);
    t.check(r.longest.length === 0 && r.inFlightCount === 2,
            'B4: a reset empties the window\'s longest and leaves the ' +
            'flight alone', JSON.stringify(r));
    t.check(/^in flight: .*test\.b \(\d+ ms\).*; the longest that finished/
      .test(ThreadActivity.describe(r)),
            'B5: the report reads as the end of one line',
            ThreadActivity.describe(r));
    ThreadActivity.end(b);
    ThreadActivity.end(lag);
  }

  // -------------------------------------------------------------------------
  t.log.info('=== C. a path as a line may carry it ===');
  {
    const long = 'A'.repeat(40);
    t.equal(ThreadActivity.pathOf('/oauth2/token?code=secret#x'),
            '/oauth2/token', 'C1: no query string, no fragment');
    t.equal(ThreadActivity.pathOf('/gnap/token/' + long),
            '/gnap/token/{40 characters}',
            'C2: a long segment (a handle) is replaced by its length');
    t.equal(ThreadActivity.pathOf('/realm/' + long + '/admin-api/users'),
            '/realm/' + long + '/admin-api/users',
            'C3: a realm id is kept');
  }

  // -------------------------------------------------------------------------
  t.log.info('=== D. watchApp() ===');
  {
    ThreadActivity.resetForTest();
    let handled = 0;
    const app = { handle: function (req, res, cb) {
      handled += 1;
      return cb;
    } };
    ThreadActivity.watchApp(app);
    const wrapped = app.handle;
    ThreadActivity.watchApp(app);
    t.check(app.handle === wrapped, 'D1: a second wrap is refused');
    const res = fakeRes();
    app.handle({ method: 'GET', url: '/admin-api/users?x=1',
                 originalUrl: '/realm/acme/admin-api/users?x=1' }, res,
               null);
    let r = ThreadActivity.report('', false);
    t.check(handled === 1 && r.inFlightCount === 1 &&
            r.inFlight[0].what === 'GET /realm/acme/admin-api/users',
            'D2: a request is in flight by method and path while it is ' +
            'handled', JSON.stringify(r));
    res.emit('finish');
    res.emit('close');
    r = ThreadActivity.report('', false);
    t.check(r.inFlightCount === 0 && r.longest.length === 1,
            'D3: its response finishing ends it, once',
            JSON.stringify(r));
    const res2 = fakeRes();
    app.handle({ method: 'POST', url: '/oauth2/token' }, res2, null);
    res2.emit('close');
    r = ThreadActivity.report('', false);
    t.equal(r.inFlightCount, 0, 'D4: so does a response that only closes');
  }

  // -------------------------------------------------------------------------
  t.log.info('=== E. during() ===');
  {
    ThreadActivity.resetForTest();
    t.equal(ThreadActivity.during('test.sync', '', function () {
      return 7;
    }), 7, 'E1: a body\'s value is answered');
    let threw = '';
    try {
      ThreadActivity.during('test.throw', '', function () {
        throw new Error('boom');
      });
    } catch (e) {
      log.debug('Caught in run(): ' + ((e && e.message) || e));
      threw = e.message;
    }
    t.equal(threw, 'boom', 'E2: a throw is passed on');
    const v = await ThreadActivity.during('test.resolve', '', function () {
      t.equal(ThreadActivity.report('', false).inFlightCount, 1,
              'E3: a body is in flight while it runs');
      return Promise.resolve('ok');
    });
    t.equal(v, 'ok', 'E4: a promise\'s value is answered');
    let rejected = '';
    await ThreadActivity.during('test.reject', '', function () {
      return Promise.reject(new Error('no'));
    }).then(null, function (e) {
      log.debug('Caught in run(): ' + ((e && e.message) || e));
      rejected = e.message;
    });
    t.equal(rejected, 'no', 'E5: a rejection is passed on');
    t.equal(ThreadActivity.report('', false).inFlightCount, 0,
            'E6: and every one of them was ended');
  }

  // -------------------------------------------------------------------------
  t.log.info('=== F. the scheduler\'s run lines ===');
  {
    ThreadActivity.resetForTest();
    const w = kit.world({ clustered: false });
    const workerNode = w.node('worker', { worker: true });
    const pool = {
      workers: function () {
        return [{ id: 7, inFlight: 0, lagMs: null,
                  name: ThreadActivity.workerLabel('protocol', 2, 7) }];
      },
      run: function (workerId, request) {
        return workerNode.scheduler.runDelegated(request);
      },
      renew: function () {},
      fence: function () {}
    };
    const front = w.node('front', { runner: pool });
    let seen = null;
    const job = function (id, body) {
      return { id: id, title: 'A test job', describe: 'For the test.',
               owner: 'tests/thread_activity.js',
               everyMs: function () {
                 return 10 * MINUTE;
               },
               run: body };
    };
    // A body that blocks for two seconds of the world's clock.
    const slow = function () {
      seen = ThreadActivity.report('', false);
      w.db += 2000;
      return { ran: true };
    };
    front.scheduler.register(job('test.slow', slow));
    workerNode.scheduler.register(job('test.slow', slow));
    front.scheduler.start('front');
    await w.advance(MINUTE);
    t.check(!!seen && seen.inFlight.some(function (one) {
      return one.kind === 'job' && /^test\.slow/.test(one.what);
    }), 'F1: a body is an activity of its thread while it runs',
            JSON.stringify(seen));
    const info = w.logs.filter(function (one) {
      return one.level === 'info' && /^scheduler: run /.test(String(one.m));
    }).map(function (one) {
      return String(one.m);
    });
    const slowLine = info.filter(function (m) {
      return / of test\.slow /.test(m);
    });
    t.check(slowLine.length === 1 &&
            / succeeded on node front, in protocol worker 2 \(thread 7\): /
              .test(slowLine[0]) &&
            /started \d{4}-\d\d-\d\dT[\d:.]+Z, ran \d+ ms\.$/
              .test(slowLine[0]),
            'F2: a run of a second or more is logged at info at its end, ' +
            'naming the node, the worker, its start and its duration',
            JSON.stringify(info));
    // A short run, in a world of its own: run beside the slow one, it would
    // have lasted as long, which is what a blocked loop does to it.
    const wq = kit.world({ clustered: false });
    const soloFront = wq.node('front');
    let quickRan = 0;
    soloFront.scheduler.register(job('test.quick', function () {
      quickRan += 1;
      return { ran: true };
    }));
    soloFront.scheduler.start('front');
    await wq.advance(MINUTE);
    t.check(quickRan === 1 && !wq.logs.some(function (one) {
      return one.level === 'info' && / of test\.quick /.test(String(one.m));
    }), 'F3: a short run logs nothing at info', JSON.stringify(wq.logs));
    t.check(!info.some(function (m) {
      return / started on node /.test(m);
    }), 'F4: no start line at info: the end line carries the start',
            JSON.stringify(info));

    // A per-process run names this thread.
    const w2 = kit.world({ clustered: false });
    const solo = w2.node('solo', { worker: true });
    solo.scheduler.register(Object.assign(job('test.local', function () {
      w2.db += 1500;
    }), { kind: 'per-process' }));
    solo.scheduler.start('front');
    await w2.advance(MINUTE);
    const local = w2.logs.filter(function (one) {
      return one.level === 'info' &&
        /^scheduler: per-process run of test\.local succeeded on node solo, in front: started /
          .test(String(one.m));
    });
    t.check(local.length >= 1,
            'F5: a long per-process run is logged at info with this thread',
            JSON.stringify(w2.logs));
  }

  // -------------------------------------------------------------------------
  t.log.info('=== G. the setting and the code ===');
  {
    const config = require(ROOT + '/common/config');
    const table = require(ROOT + '/common/error_codes');
    const row = config.SETTINGS.filter(function (one) {
      return one.key === 'persistence.blockReportMs';
    })[0];
    t.check(!!row && row.dflt === 5000 && row.min === 0 && row.runtime &&
            config.isPerProcess('persistence.blockReportMs'),
            'G1: persistence.blockReportMs is a per-process row, 5000 by ' +
            'default, and 0 is legal', JSON.stringify(row));
    t.equal(Number(config.value('persistence.blockReportMs')), 5000,
            'G2: and that is what is read');
    t.check(table.isKnown('STS-STORE-0192'),
            'G3: STS-STORE-0192 is in the table');
  }

  // -------------------------------------------------------------------------
  t.log.info('=== H. the window\'s synchronous store reads ===');
  {
    ThreadActivity.resetForTest();
    let r = ThreadActivity.report('', false);
    t.check(r.syncCount === 0 && r.syncMs === 0 && r.syncWaits.length === 0 &&
            / no synchronous store read\.$/.test(ThreadActivity.describe(r)),
            'H1: a window with no synchronous read says so',
            ThreadActivity.describe(r));
    const bridge = new SyncQuery({
      backend: path.join(__dirname, 'sync_query_kit.js'),
      timeoutMs: function () {
        return 2000;
      } });
    try {
      bridge.query('slow', [60, 'a']);
      bridge.query('slow', [60, 'b']);
      bridge.query('echo', ['c']);
    } finally {
      await bridge.stop();
    }
    r = ThreadActivity.report('', false);
    const slow = r.syncWaits[0] || {};
    t.check(r.syncCount === 3 && r.syncMs >= 110 && slow.what === 'slow' &&
            slow.count === 2 && slow.ms >= 110 && slow.longestMs >= 55 &&
            r.syncWaits.length === 2 && r.syncWaits[1].what === 'echo',
            'H2: every question a bridge asks on this thread is counted ' +
            'with its wait, by name, the longest-waiting kind first',
            JSON.stringify(r));
    ThreadActivity.noteSyncWait('minted.byIndex',
                                ['ssf_streams.queued', 'acme', 'abc'], 7);
    ThreadActivity.noteSyncWait('minted.read', ['not a store name!', 'x'], 3);
    ThreadActivity.noteSyncWait('directory.byUid', ['alice'], 5);
    r = ThreadActivity.report('', false);
    const names = r.syncWaits.map(function (one) {
      return one.what;
    });
    const text = ThreadActivity.describe(r);
    t.check(names.indexOf('minted.byIndex ssf_streams.queued') >= 0 &&
            text.indexOf('acme') < 0 && text.indexOf('alice') < 0 &&
            text.indexOf('not a store name') < 0,
            'H3: a minted question is named with its store and nothing ' +
            'else; no other argument reaches the line', text);
    t.check(/; and in the window, 6 synchronous store read\(s\), \d+ ms waited in all \(slow 2x \d+ ms, longest \d+ ms; /
              .test(text),
            'H4: the line gives the count, the total and each kind', text);
    for (let i = 0; i < 80; i++) {
      ThreadActivity.noteSyncWait('kind' + i, [], 1);
    }
    r = ThreadActivity.report('', true);
    t.check(r.syncCount === 86,
            'H5: every read is counted however many kinds there are',
            String(r.syncCount));
    r = ThreadActivity.report('', false);
    t.check(r.syncCount === 0 && r.syncMs === 0 && r.syncWaits.length === 0,
            'H6: a report that resets the window starts the reads again',
            JSON.stringify(r));
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'thread_activity',
  describe: 'which thread a blocked event loop is, what it had in flight, ' +
            'and the scheduler\'s run lines with the worker a run ran on ' +
            '(#2614)',
  run: run
};
