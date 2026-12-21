// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/scheduler-takeover.js
//
// ===========================================================================
// THE SCHEDULER SURVIVES A CRASHED LEADER (#49, D10(a), 2026-09-22).
//
// The last step of the `cluster` mode, run by `run-tests.sh` from the host
// against the stack the suite has just finished with — because stopping a
// node is something only the host can do, and it removes a node, so nothing
// may run after it. `tests/CLAUDE.md` recorded that the `cluster` mode never
// stopped a node; this is the step that does.
//
//   node scheduler-takeover.js before <base>   prints the leader's node name
//                                              on its last line
//   node scheduler-takeover.js after <base> <the node that was stopped>
//
// Between the two the launcher `docker kill`s the named node's container: a
// CRASH, not a clean stop, so its lease is not released and the survivor has
// to wait out `cluster.nodeTtlMs` for it, which is the case the in-process
// test (`tests/scheduler_cluster.js` C) simulates and this proves.
//
// `after` asserts, through the balancer — so every request that lands on the
// dead node is a connection error, retried — that:
//
//   1. the OTHER node leads, and ticks, within the node lifetime and three
//      ticks;
//   2. a run queued now is run by it, once;
//   3. every slot of the session-expiry job is still one succeeded run — the
//      crash cost the job nothing and doubled nothing;
//   4. a run the dead node had left `running` (the crash can land inside
//      one, rarely) was taken over — `abandoned` beside it — or, its slot
//      having passed, abandoned in place, once its claim lapsed, which it
//      waits for only when there is one. The run is asked for by its id.
//
// The fence itself — the dead node's late result refused — needs a node that
// wakes, and a crashed container does not; `tests/scheduler_cluster.js` C
// holds that half in process.
// ===========================================================================

const https = require('https');
const http = require('http');
const trust = require('./trust.js');

const log = require('bunyan').createLogger({ name: 'scheduler-takeover',
  level: process.env.LOG_LEVEL || 'info' });
// Not common/http_status: this file also runs where only that module's
// .ts exists (a checkout on the host or a CI runner, /repo inside a
// container, or an image built from its own directory alone), and node
// cannot load it there. The values are that class's.
const HttpStatus = { OK: 200, ACCEPTED: 202, INTERNAL_SERVER_ERROR: 500 };

async function request(url, options, body) {
  log.debug('Entering request().');
  // VERIFIED (2026-11-20): the launcher runs this in the service image with
  // no bundle, so the anchor is the service Root the balancer's revocation
  // port publishes, which every node's leaf chains to (tools/trust.js's
  // anchorsFor(), as tools/admin-api-token.js has it).
  const ca = await trust.anchorsFor(url);
  log.debug('Leaving request().');
  return new Promise(function (resolve, reject) {
    const u = new URL(url);
    const mod = u.protocol === 'http:' ? http : https;
    const opts = Object.assign({
      hostname: u.hostname, port: u.port, path: u.pathname + u.search,
      method: 'GET',
      // A new connection per request, so the balancer really picks a node
      // each time — the same reason tools/fresh-connections.js exists.
      agent: false,
      ca: ca
    }, options || {});
    opts.headers = Object.assign({
      authorization: 'Bearer ' + (process.env.STS_ADMIN_API_TOKEN || '')
    }, (options && options.headers) || {});
    const r = mod.request(opts, function (res) {
      let text = '';
      res.on('data', function (c) {
        text += c;
      });
      res.on('end', function () {
        let json = null;
        try {
          json = JSON.parse(text);
        } catch (e) {
          log.debug('Caught in request(): ' + ((e && e.message) || e));
          json = null;
        }
        resolve({ status: res.statusCode, json: json, text: text });
      });
    });
    r.setTimeout(10000, function () {
      r.destroy(new Error('timed out'));
    });
    r.on('error', reject);
    if (body) {
      r.write(body);
    }
    r.end();
  });
}

// A request that lands on the dead node fails; the next one may not.
async function patiently(url, options, body) {
  log.debug('Entering patiently().');
  let last = null;
  for (let i = 0; i < 12; i++) {
    try {
      const r = await request(url, options, body);
      if (r.status < HttpStatus.INTERNAL_SERVER_ERROR) {
        log.debug('Leaving patiently().');
        return r;
      }
      last = new Error('answered ' + r.status + ' ' + r.text.slice(0, 200));
    } catch (e) {
      log.debug('Caught in patiently(): ' + ((e && e.message) || e));
      last = e;
    }
    await new Promise(function (resolve) {
      setTimeout(resolve, 500);
    });
  }
  log.debug('Leaving patiently(). Gave up.');
  throw last;
}

// `job`, where given, narrows the runs to that job's: the newest 500 runs of
// every job are a few minutes of history on a busy cluster, so a record from
// earlier than that is not in an unfiltered answer at all.
async function report(base, job) {
  log.debug('Entering report().');
  const r = await patiently(base + '/admin-api/scheduler?per=500' +
                            (job ? '&job=' + encodeURIComponent(job) : ''));
  if (r.status !== HttpStatus.OK || !r.json) {
    log.debug('Leaving report(). Refused.');
    throw new Error('GET /admin-api/scheduler answered ' + r.status + ' ' +
                    r.text.slice(0, 300));
  }
  log.debug('Leaving report().');
  return r.json;
}

// One run by its id: `GET /admin-api/scheduler?run=`, which answers the run
// from the node's own rows or, failing that, from one by-id read of the
// store per realm (`Scheduler.findRun()`). Null when it is not found.
async function runById(base, runId) {
  log.debug('Entering runById(). ' + runId);
  const r = await patiently(base + '/admin-api/scheduler?run=' +
                            encodeURIComponent(runId));
  if (r.status !== HttpStatus.OK || !r.json) {
    log.debug('Leaving runById(). Refused.');
    throw new Error('GET /admin-api/scheduler?run= answered ' + r.status +
                    ' ' + r.text.slice(0, 300));
  }
  log.debug('Leaving runById(). ' + !!r.json.found);
  return r.json.found ? r.json.detail || null : null;
}

// STEP 4's QUESTION, apart from the requests that answer it, so that
// `tests/scheduler.js` can hold it: has the run `runId` a dead node left
// running been settled? Either the run ITSELF is `abandoned` (its slot had
// passed: STS-SCHED-0011, abandoned in place), or a run among `runs` — the
// job's report, which holds its current slot and the nineteen before it —
// records `abandonedOf` it (the current slot's row taken over).
/**
 * Answers whether a dead node's running run has been settled.
 *
 * @param runId - the run the dead node left running
 * @param detail - that run as `?run=` answered it, or null
 * @param runs - the job's runs from its filtered report
 * @returns true when it was abandoned in place or taken over
 */
function runSettled(runId, detail, runs) {
  log.debug('Entering runSettled(). ' + runId);
  const inPlace = !!(detail && String(detail.runId) === String(runId) &&
                     detail.state === 'abandoned');
  const takenOver = (runs || []).some(function (x) {
    return x.abandonedOf === runId ||
           (x.runId === runId && x.state === 'abandoned');
  });
  log.debug('Leaving runSettled(). ' + inPlace + ' ' + takenOver);
  return inPlace || takenOver;
}

// Waits on a CONDITION, polled, for at most `limitMs`.
async function until(what, fn, limitMs) {
  log.debug('Entering until(). ' + what);
  const deadline = Date.now() + limitMs;
  for (;;) {
    const got = await fn();
    if (got) {
      log.debug('Leaving until(). Met.');
      return got;
    }
    if (Date.now() > deadline) {
      log.debug('Leaving until(). Timed out.');
      throw new Error('timed out after ' + limitMs + 'ms waiting for ' + what);
    }
    await new Promise(function (resolve) {
      setTimeout(resolve, 1000);
    });
  }
}

function fail(message) {
  log.debug('Entering fail().');
  log.error('scheduler-takeover: FAILED: ' + message);
  log.debug('Leaving fail().');
  process.exit(1);
}

async function before(base) {
  log.debug('Entering before().');
  const json = await until('a live scheduler leader', async function () {
    const r = await report(base);
    return r.leader && r.leader.known && r.leader.live && r.leader.nodeName
      ? r : null;
  }, 120000);
  log.info('scheduler-takeover: the scheduler is led by ' +
           json.leader.nodeName + ' (node ' + json.leader.node + ', lease ' +
           'token ' + json.leader.token + ').');
  // The LAST line is what the launcher reads.
  process.stdout.write(String(json.leader.nodeName) + '\n');
  log.debug('Leaving before().');
}

async function after(base, stopped) {
  log.debug('Entering after(). stopped=' + stopped);
  const settings = await patiently(base + '/admin-api/config');
  let ttlMs = 30000;
  let tickS = 15;
  ((settings.json && settings.json.groups) || []).forEach(function (g) {
    (g.settings || []).forEach(function (row) {
      if (row.key === 'cluster.nodeTtlMs') {
        ttlMs = Number(row.value) || ttlMs;
      }
      if (row.key === 'scheduler.tickS') {
        tickS = Number(row.value) || tickS;
      }
    });
  });
  const limit = ttlMs + 3 * tickS * 1000 + 30000;
  const led = await until('another node to lead', async function () {
    const r = await report(base);
    return r.leader && r.leader.known && r.leader.live &&
           r.leader.nodeName && r.leader.nodeName !== stopped ? r : null;
  }, limit);
  log.info('  ✓ 1. ' + led.leader.nodeName + ' leads within ' + limit +
           'ms of ' + stopped + ' being killed (lease token ' +
           led.leader.token + ').');
  const queued = await patiently(base + '/admin-api/scheduler/run',
    { method: 'POST', headers: { 'content-type': 'application/json' } },
    JSON.stringify({ job: 'scheduler.history' }));
  if (queued.status !== HttpStatus.ACCEPTED || !queued.json || !queued.json
    .runId) {
    fail('queueing a run of scheduler.history answered ' + queued.status +
         ' ' + queued.text.slice(0, 300));
  }
  const ran = await until('the queued run to finish', async function () {
    const r = await patiently(base + '/admin-api/scheduler?run=' +
                              encodeURIComponent(queued.json.runId));
    const d = r.json && r.json.detail;
    return d && (d.state === 'succeeded' || d.state === 'failed') ? d : null;
  }, 3 * tickS * 1000 + 30000);
  if (ran.state !== 'succeeded' || ran.nodeName === stopped) {
    fail('the run queued after the crash ended ' + ran.state + ' on ' +
         ran.nodeName + ': ' + JSON.stringify(ran));
  }
  log.info('  ✓ 2. a run queued now is run once, on ' + ran.nodeName + '.');
  // THE SLOTS ARE LOOKED FOR AMONG THAT JOB'S RUNS ALONE (2026-11-05), as the
  // takeover below is: the unfiltered newest 500 scroll past a thirty-second
  // job by the end of a full run, and this check then reported "every one of
  // 0 slots" and passed having looked at nothing. No slot at all now fails.
  const json = await report(base);
  const expiry = await report(base, 'authn.session-expiry');
  const bySlot = {};
  (expiry.runs || []).forEach(function (r) {
    if (r.jobId === 'authn.session-expiry' && r.state === 'succeeded' &&
        r.trigger === 'schedule') {
      bySlot[r.dueAt] = (bySlot[r.dueAt] || 0) + 1;
    }
  });
  if (!Object.keys(bySlot).length) {
    fail('no succeeded scheduled run of authn.session-expiry was reported, ' +
         'so nothing shows the crash cost it nothing.');
  }
  const doubles = Object.keys(bySlot).filter(function (k) {
    return bySlot[k] > 1;
  });
  if (doubles.length) {
    fail('slots of authn.session-expiry ran twice: ' + doubles.join(', '));
  }
  log.info('  ✓ 3. every one of ' + Object.keys(bySlot).length + ' slots of ' +
           'authn.session-expiry is one succeeded run.');
  const leftRunning = (json.runs || []).filter(function (r) {
    return r.state === 'running' && r.nodeName === stopped;
  });
  if (!leftRunning.length) {
    log.info('  ✓ 4. the crash left no run in progress on ' + stopped +
             ' (it rarely does: the jobs run for milliseconds).');
    log.debug('Leaving after().');
    return;
  }
  const one = leftRunning[0];
  const job = (json.jobs || []).filter(function (j) {
    return j.id === one.jobId;
  })[0];
  const timeoutMs = Number(job && job.timeoutMs) || 600000;
  // THE TAKEOVER IS LOOKED FOR AMONG THAT JOB'S RUNS ALONE (2026-10-01): the
  // unfiltered newest 500 scroll past it within minutes, and this wait then
  // ran to its whole bound with the takeover already recorded.
  // TWO WAYS A DEAD NODE'S RUN IS SETTLED (2026-11-05). The current slot's
  // row is taken over: a new run records `abandonedOf` it. A row whose slot
  // has PASSED is abandoned IN PLACE by `abandonOrphans()` (STS-SCHED-0011,
  // 2026-11-03): its own state becomes `abandoned` and nothing reruns it.
  // Only the first was looked for, so a crash inside attribute-sources.refresh
  // — longer since #704 sliced it — waited the whole bound for a run that
  // is never made.
  //
  // AND THE RUN ITSELF IS ASKED FOR BY ID (2026-11-14, GitHub Actions run
  // 43642810770). node-a left `ssf.internal-poll` (every second, the default
  // 600 s timeout) running; node-b abandoned it in place at 00:41:02, inside
  // the bound, and this wait ran out at 675000 ms anyway. A job-filtered
  // report holds that job's last twenty slots by id beside a twenty-row
  // newest window (#1764), and a row about six hundred slots back is in
  // neither. `?run=` reads exactly that row (`Scheduler.findRun()`: the
  // node's rows, then one by-id read per realm — no scan), so the window is
  // not widened and step 4 still asks the same thing: that the dead node's
  // run was settled, once its claim lapsed, within the bound.
  await until('the dead node\'s run to be taken over', async function () {
    const detail = await runById(base, one.runId);
    if (runSettled(one.runId, detail, [])) {
      return true;
    }
    const r = await report(base, one.jobId);
    return runSettled(one.runId, detail, r.runs || []);
  }, timeoutMs + 3 * tickS * 1000 + 30000);
  log.info('  ✓ 4. the run ' + stopped + ' left running was taken over, or ' +
           'its passed slot abandoned in place.');
  log.debug('Leaving after().');
}

async function main() {
  log.debug('Entering main().');
  const phase = process.argv[2];
  const base = String(process.argv[3] || '').replace(/\/+$/, '');
  if (!base || (phase !== 'before' && phase !== 'after')) {
    fail('usage: scheduler-takeover.js before|after <base> [stopped node]');
  }
  if (phase === 'before') {
    await before(base);
  } else {
    await after(base, String(process.argv[4] || ''));
  }
  log.debug('Leaving main().');
}

// Run as the launcher runs it; required (by `tests/scheduler.js`), it only
// lends `runSettled()`.
if (require.main === module) {
  main().catch(function (e) {
    fail((e && e.message) || String(e));
  });
}

module.exports = { runSettled: runSettled };
