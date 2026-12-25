// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cluster_barrier_pass_log.js
//
// ===========================================================================
// THE CLUSTER BARRIER SAYS WHAT IT DID FOR A REQUEST (#2101, 2026-12-19).
//
// Seen once in the cluster mode: a sign-in finished on node A and, 36 ms
// later, node B read the session as the arrival it had been
// (STS-AUTHN-0346). Nothing on either node's log said whether B's rule 1
// pass was met by a pull that should have carried A's change, by one that
// could not have, or by none. rcbj kept the ticket open and asked for the
// logging, so the next occurrence leaves evidence. This file holds what
// that logging says:
//
//   1. `syncNow()` answers which pull it needed and which one met it, and
//      when that one started; a row applied says so at debug, by a digest
//      of its key and never the key;
//   2. every outcome of a pass through `cluster_barrier.js`'s middleware: a
//      quick pass at debug only, a slow one, one met by a pull that started
//      before the request arrived, one with no pull, at info, and one that
//      gave up on STS-CLUSTER-0018's warn — each naming the node, the
//      pool's ticket, the wait and the change-log positions;
//   3. at most one info line per outcome per second, the rest counted;
//   4. `describePass()` with no pass, and outside active-active;
//   5. STS-AUTHN-0346's own line carries the request's pass.
//
// WHY IN PROCESS: what is asserted is the text a process writes about its
// own state; two live nodes would produce it only when the race happens.
// IN A CHILD PROCESS, `cluster_barrier_throughput.js`'s reason: this file
// stubs the store and the cluster modules, which are one per process. The
// child reads its own bunyan lines off `process.stdout`.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({
  name: 'cluster_barrier_pass_log',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const CHILD_FLAG = 'STS_CLUSTER_BARRIER_PASS_LOG_CHILD';
const NODE_ID = 'node-2101-test';
// The lines captureRecords() keeps.
const KEPT = /"name":"sts-(cluster-barrier|persistence-replication)"|\[STS-/;

function sleep(ms) {
  log.debug("Entering sleep().");
  log.debug("Leaving sleep().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

function recordingHarness() {
  log.debug("Entering recordingHarness().");
  const seen = [];
  function check(condition, what, detail) {
    log.debug("Entering check().");
    seen.push({ ok: !!condition, what: what,
                detail: detail === undefined ? '' : String(detail) });
    log.debug("Leaving check().");
    return !!condition;
  }
  log.debug("Leaving recordingHarness().");
  return { log: log, seen: seen, check: check };
}

// Every bunyan record this process writes, as it is written. A logger
// keeps a reference to process.stdout, so the method is wrapped rather
// than the stream replaced.
function captureRecords() {
  log.debug("Entering captureRecords().");
  const records = [];
  const write = process.stdout.write.bind(process.stdout);
  let partial = '';
  // No Entering/Leaving pair: a line written from here would be written
  // through here.
  process.stdout.write = function (chunk) {
    partial += String(chunk);
    let at = partial.indexOf('\n');
    while (at >= 0) {
      const line = partial.slice(0, at);
      partial = partial.slice(at + 1);
      at = partial.indexOf('\n');
      // Every logger is at debug here, so only the lines this file reads
      // are kept and parsed.
      if (!KEPT.test(line)) {
        continue;
      }
      try {
        records.push(JSON.parse(line));
      } catch (e) {
        // Not a bunyan record (a module's own print); kept as text.
        records.push({ msg: line, level: 0, name: '',
                       unparsed: String((e && e.message) || e) });
      }
    }
    return true;
  };
  log.debug("Leaving captureRecords().");
  return {
    records: records,
    since: function (mark, name, pattern) {
      log.debug("Entering since().");
      log.debug("Leaving since().");
      return records.slice(mark).filter(function (one) {
        return (!name || one.name === name) &&
          pattern.test(String(one.msg || ''));
      });
    },
    restore: function () {
      log.debug("Entering restore().");
      process.stdout.write = write;
      log.debug("Leaving restore().");
    }
  };
}

function request(port, pathname) {
  log.debug("Entering request().");
  log.debug("Leaving request().");
  return new Promise(function (resolve, reject) {
    const req = http.request({ host: '127.0.0.1', port: port,
                               method: 'GET', path: pathname },
    function (res) {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', function (chunk) {
        text += chunk;
      });
      res.on('end', function () {
        resolve({ status: res.statusCode, text: text });
      });
    });
    req.on('error', reject);
    req.end();
  });
}

// ---------------------------------------------------------------------------
// 1. THE PULL THAT MET A BARRIER, AND THE ROWS IT APPLIED.
// ---------------------------------------------------------------------------
async function pullNumbers(t, cap) {
  log.debug("Entering pullNumbers().");
  t.log.info('=== 1. syncNow() names its pull; a row applied, by digest ===');
  const replication = require('../persistence/persistence_replication');
  const rows = [];
  let seq = 0;
  const driver = {
    origin: function () {
      log.debug("Entering origin().");
      log.debug("Leaving origin().");
      return 'this-process';
    },
    latestChangeSeq: function () {
      log.debug("Entering latestChangeSeq().");
      log.debug("Leaving latestChangeSeq().");
      return Promise.resolve(seq);
    },
    changesSince: function (after, limit) {
      log.debug("Entering changesSince().");
      log.debug("Leaving changesSince().");
      return Promise.resolve(rows.filter(function (row) {
        return row.seq > after;
      }).slice(0, limit));
    },
    changeCeiling: function () {
      log.debug("Entering changeCeiling().");
      log.debug("Leaving changeCeiling().");
      return Promise.resolve(seq);
    }
  };
  const applied = [];
  replication.reset();
  await replication.start(driver, { directory: function (change) {
    applied.push(change.key);
  } });
  try {
    const secret = 'uid=pass-log-person,ou=people';
    seq += 1;
    rows.push({ seq: seq, origin: 'node-a', kind: 'directory', realm: '',
                key: secret });
    const mark = cap.records.length;
    const asked = Date.now();
    const answer = await replication.syncNow();
    t.check(answer.caughtUp === true && applied.indexOf(secret) >= 0,
            'the barrier caught up and applied the row',
            JSON.stringify(answer));
    t.check(typeof answer.needPull === 'number' &&
            typeof answer.byPull === 'number' &&
            answer.byPull > answer.needPull,
            'its answer names the pull it needed and a later one that met it',
            JSON.stringify(answer));
    t.check(answer.byPullStartedAt >= answer.askedAt &&
            answer.askedAt >= asked,
            'and the pull that met it started after it was asked',
            JSON.stringify(answer));
    const lines = cap.since(mark, 'sts-persistence-replication',
                            /^replication: applied seq 1 directory /);
    const tag = require('../cluster/cluster_barrier').keyTag(secret);
    t.check(lines.length === 1 &&
            lines[0].msg.indexOf(' key ' + tag + ' ') > 0 &&
            lines[0].msg.indexOf('from node-a') > 0 &&
            lines[0].msg.indexOf(' in pull ' + answer.byPull) > 0,
            'the row applied is said at debug: its seq, kind, origin, pull ' +
            'and a digest of its key', JSON.stringify(lines));
    t.check(cap.since(mark, '', /^replication: applied /)
      .every(function (one) {
        return String(one.msg || '').indexOf('pass-log-person') < 0;
      }), 'and the applied line does not hold the key itself');
  } finally {
    replication.reset();
  }
  log.debug("Leaving pullNumbers().");
}

// ---------------------------------------------------------------------------
// 2-5. THE MIDDLEWARE'S OUTCOMES, ON A LOOPBACK PORT.
// ---------------------------------------------------------------------------
async function outcomes(t, cap) {
  log.debug("Entering outcomes().");
  const express = require('express');
  const realms = require('../common/realms');
  const cluster = require('../cluster/cluster');
  const persistence = require('../persistence/persistence');
  const barrier = require('../cluster/cluster_barrier');
  const active = { value: true };
  cluster.isActiveActive = function () {
    log.debug("Entering the stubbed isActiveActive().");
    log.debug("Leaving the stubbed isActiveActive().");
    return active.value;
  };
  cluster.enabled = function () {
    log.debug("Entering the stubbed enabled().");
    log.debug("Leaving the stubbed enabled().");
    return active.value;
  };
  cluster.nodeId = function () {
    log.debug("Entering the stubbed nodeId().");
    log.debug("Leaving the stubbed nodeId().");
    return NODE_ID;
  };
  persistence.writeGeneration = function () {
    log.debug("Entering the stubbed writeGeneration().");
    log.debug("Leaving the stubbed writeGeneration().");
    return { directory: 0, minted: 0 };
  };
  persistence.keysPending = function () {
    log.debug("Entering the stubbed keysPending().");
    log.debug("Leaving the stubbed keysPending().");
    return false;
  };
  persistence.commitThrough = function () {
    log.debug("Entering the stubbed commitThrough().");
    log.debug("Leaving the stubbed commitThrough().");
    return Promise.resolve([]);
  };
  persistence.replicationStatus = function () {
    log.debug("Entering the stubbed replicationStatus().");
    log.debug("Leaving the stubbed replicationStatus().");
    return { appliedSeq: 4101, highestSeq: 4102, holes: 1,
             coordinating: true };
  };
  // What the next barrier's pull answers, and how long it takes.
  const next = { answer: null, delayMs: 0 };
  persistence.syncNow = function () {
    log.debug("Entering the stubbed syncNow().");
    const asked = Date.now();
    const answer = Object.assign({ caughtUp: true, coordinating: true,
                                   applied: 4100, target: 4100,
                                   needPull: 7, byPull: 8,
                                   byPullStartedAt: asked, askedAt: asked },
                                 next.answer || {});
    log.debug("Leaving the stubbed syncNow().");
    return sleep(next.delayMs).then(function () {
      return answer;
    });
  };

  const app = express();
  // The pool's ticket, as request_worker.ts sets it from its header.
  app.use(function (req, res, nextFn) {
    const ticket = /[?&]ticket=(\d+)/.exec(String(req.url));
    if (ticket) {
      req.stsPoolTicket = Number(ticket[1]);
    }
    nextFn();
  });
  app.use(barrier.middleware());
  app.get('/probe', function (req, res) {
    res.json({ pass: barrier.passOf(req),
               said: barrier.describePass(req) });
  });
  app.get('/oauth2/authorize', async function (req, res) {
    await realms.run(realms.DEFAULT_REALM, function () {
      return require('../authn/authn').spendAccountTicket(req);
    });
    res.json({ ok: true });
  });
  const server = http.createServer(app);
  await new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  const NAME = 'sts-cluster-barrier';
  const passLines = function (mark) {
    log.debug("Entering passLines().");
    log.debug("Leaving passLines().");
    return cap.since(mark, NAME, /^cluster barrier pass: /);
  };
  try {
    t.log.info('=== 2a. a quick pass: debug only ===');
    barrier.resetPassLines();
    let mark = cap.records.length;
    let got = await request(port, '/probe?ticket=17');
    let body = JSON.parse(got.text);
    t.check(got.status === HttpStatus.OK && body.pass &&
            body.pass.needPull === 7 && body.pass.byPull === 8 &&
            body.pass.caughtUp === true && body.pass.applied === 4100,
            'the pass is recorded on the request', got.text);
    let lines = passLines(mark);
    t.check(lines.length === 1 && lines[0].level === 20 &&
            lines[0].msg.indexOf('node ' + NODE_ID) > 0 &&
            lines[0].msg.indexOf('pool ticket 17') > 0 &&
            /needed a pull above #7, met by #8/.test(lines[0].msg),
            'a quick pass is one DEBUG line naming the node, the pool\'s ' +
            'ticket and the pulls', JSON.stringify(lines));
    t.check(/^cluster barrier: node node-2101-test (front|worker thread \d+), pool ticket 17; waited \d+ ms; needed a pull above #7, met by #8 started \d+ ms after the request reached the barrier; caughtUp true, coordinating true; applied 4100 of 4100 at the pass, \d+ ms ago; now applied 4101 of 4102, 1 hole\(s\), coordinating true$/
      .test(body.said), 'describePass() says the node, the ticket, the ' +
            'pass and where the log stands now', body.said);

    t.log.info('=== 2b. a slow pass: info ===');
    next.delayMs = 300;
    mark = cap.records.length;
    got = await request(port, '/probe');
    next.delayMs = 0;
    lines = passLines(mark);
    t.check(lines.length === 1 && lines[0].level === 30 &&
            /, waited \(waited (\d+) ms;/.test(lines[0].msg) &&
            Number(/waited (\d+) ms/.exec(lines[0].msg)[1]) >= 290 &&
            lines[0].msg.indexOf('pool ticket none') > 0,
            'a pass that waited 250 ms or more is an INFO line with its ' +
            'wait, and says it carried no pool ticket', JSON.stringify(lines));

    t.log.info('=== 2c. met by a pull that started before it arrived ===');
    next.answer = { byPullStartedAt: Date.now() - 60000 };
    mark = cap.records.length;
    got = await request(port, '/probe');
    next.answer = null;
    lines = passLines(mark);
    t.check(lines.length === 1 && lines[0].level === 30 &&
            /was met by a pull that started before it arrived/
              .test(lines[0].msg) &&
            /started -\d+ ms after the request reached the barrier/
              .test(lines[0].msg),
            'a pass met too early is an INFO line, and the instant shows it',
            JSON.stringify(lines));

    t.log.info('=== 2d. no pull: the store does not coordinate ===');
    next.answer = { caughtUp: false, coordinating: false };
    mark = cap.records.length;
    got = await request(port, '/probe');
    next.answer = null;
    lines = passLines(mark);
    t.check(lines.length === 1 && lines[0].level === 30 &&
            /was served with no pull: the store does not coordinate/
              .test(lines[0].msg) &&
            /caughtUp false, coordinating false/.test(lines[0].msg),
            'a pass with no pull is an INFO line', JSON.stringify(lines));

    t.log.info('=== 2e. a pass that gave up: STS-CLUSTER-0018 ===');
    next.answer = { caughtUp: false, coordinating: true, byPull: 7 };
    mark = cap.records.length;
    got = await request(port, '/probe?ticket=23');
    next.answer = null;
    const warned = cap.since(mark, NAME, /^\[STS-CLUSTER-0018\] /);
    t.check(warned.length === 1 && warned[0].level === 40 &&
            warned[0].msg.indexOf('node ' + NODE_ID) > 0 &&
            warned[0].msg.indexOf('pool ticket 23') > 0 &&
            /needed a pull above #7, met by #7/.test(warned[0].msg) &&
            /now applied 4101 of 4102/.test(warned[0].msg),
            'the give-up\'s warning now carries the node, the ticket, the ' +
            'pulls and the position', JSON.stringify(warned));
    t.check(passLines(mark).every(function (one) {
      return one.level === 20;
    }), 'and no INFO pass line beside it');

    t.log.info('=== 3. one info line per outcome per second ===');
    barrier.resetPassLines();
    next.answer = { byPullStartedAt: Date.now() - 60000 };
    mark = cap.records.length;
    await request(port, '/probe');
    await request(port, '/probe');
    lines = passLines(mark);
    t.check(lines.length === 1,
            'two in the same second write one line', JSON.stringify(lines));
    await sleep(1050);
    mark = cap.records.length;
    await request(port, '/probe');
    next.answer = null;
    lines = passLines(mark);
    t.check(lines.length === 1 &&
            /\(1 more like it in the last second not logged\)$/
              .test(lines[0].msg),
            'and the next says how many were not', JSON.stringify(lines));

    t.log.info('=== 4. describePass() with no pass ===');
    t.check(/; no pass recorded on this request; now applied 4101/
      .test(barrier.describePass({})),
            'an active node with no pass on the request says so',
            barrier.describePass({}));
    active.value = false;
    got = await request(port, '/probe');
    body = JSON.parse(got.text);
    active.value = true;
    t.check(body.pass === null &&
            /no pass: rule 1 does not run here \(not active-active\)/
              .test(body.said), 'outside active-active it says rule 1 ' +
            'does not run', body.said);

    t.log.info('=== 5. STS-AUTHN-0346 carries the request\'s pass ===');
    mark = cap.records.length;
    got = await request(port, '/oauth2/authorize?ticket=31&sts_account=' +
                        'nothing-minted-here');
    const refused = cap.since(mark, '', /^\[STS-AUTHN-0346\] /);
    t.check(got.status === HttpStatus.OK && refused.length === 1 &&
            refused[0].level === 30 &&
            refused[0].msg.indexOf('Session (none); cluster barrier: node ' +
                                   NODE_ID) > 0 &&
            refused[0].msg.indexOf('pool ticket 31') > 0 &&
            /waited \d+ ms; needed a pull above #7, met by #8/
              .test(refused[0].msg) &&
            /now applied 4101 of 4102, 1 hole\(s\)/.test(refused[0].msg) &&
            refused[0].msg.indexOf('nothing-minted-here') < 0,
            'the refusal\'s line says the node, the pool ticket, the pass ' +
            'and the applied position, and not the ticket it ignored',
            JSON.stringify(refused));
  } finally {
    server.close();
  }
  log.debug("Leaving outcomes().");
}

async function childMain() {
  log.debug("Entering childMain().");
  delete process.env.CONFIG_FILE;
  const out = process.env.PROBE_OUT;
  const t = recordingHarness();
  const cap = captureRecords();
  let threw = '';
  try {
    require('../common/config').setOverride('global.logLevel', 'debug');
    await pullNumbers(t, cap);
    await outcomes(t, cap);
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    threw = (e && e.stack) || String(e);
  } finally {
    cap.restore();
  }
  fs.writeFileSync(out, JSON.stringify({ seen: t.seen, threw: threw }));
  log.debug("Leaving childMain().");
  // Timers from the store may still be armed; the answer is out.
  process.exit(0);
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-pass-log-out-'));
  const outFile = path.join(dir, 'out.json');
  const env = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|CONFIG_FILE$)/.test(key)) {
      env[key] = process.env[key];
    }
  });
  Object.assign(env, { PROBE_OUT: outFile, LOG_LEVEL: 'fatal' });
  env[CHILD_FLAG] = '1';
  const child = childProcess.spawnSync(process.execPath, [__filename],
    { cwd: path.join(__dirname, '..'), env: env, encoding: 'utf8',
      timeout: 120000, maxBuffer: 256 * 1024 * 1024 });
  let result = null;
  try {
    result = JSON.parse(fs.readFileSync(outFile, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    t.bad('the child process reported nothing',
          'status ' + child.status + ', signal ' + child.signal + ': ' +
          String(child.stderr || '').slice(-2000));
    log.debug("Leaving run().");
    return;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  result.seen.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  if (result.threw) {
    t.bad('the child process threw', result.threw);
  }
  t.check(result.seen.length >= 18,
          'every section ran — a section that stopped being reached would ' +
          'take its assertions with it and still say "passed"',
          String(result.seen.length) + ' assertion(s) recorded');
  log.debug("Leaving run().");
}

if (require.main === module && process.env[CHILD_FLAG] === '1') {
  childMain();
}

module.exports = {
  name: 'cluster_barrier_pass_log',
  describe: 'issue #2101: the cluster barrier says each request\'s pass ' +
            '(debug), a slow, early or pull-less pass (info), a give-up ' +
            '(STS-CLUSTER-0018) with the node, pool ticket, pulls and ' +
            'position, and STS-AUTHN-0346 carries it',
  run: run
};
