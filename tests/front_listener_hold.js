// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: front_listener_hold.js
//
// ===========================================================================
// AN ANSWER THAT REPLACED THE ROOT IS FORWARDED ONLY ONCE THE FRONT PROCESS'S
// LISTENER CHAINS TO IT (#3102, 2026-12-20).
//
// Full Tests run 50660909304, `mode (mariadb)`: `sts_console_after_root`
// fetched the service's anchor the moment its second `POST
// /admin-api/pki/build-root` answered 200, and the main port presented a
// chain the Root on the revocation listener did not verify. The worker that
// answered had replaced the Root and rebuilt the process branch; the front
// process, which owns the socket, re-issued its certificate nine seconds
// later, when its change-log pull brought the branch. `request_pool.js`'s
// LISTENER_ROOT_HEADER block argues the fix; this holds each half:
//
//   A. the header is spelt alike by the worker and the pool;
//   B. a worker's answer is marked with the Root's fingerprint when the
//      keystore's listener generation moved while it was answered, and not
//      otherwise, nor when the worker holds no Root;
//   C. in a CHILD with a real hierarchy (it replaces the Root, which
//      `run.js`'s one process must not see): the generation moves on a save
//      of the Root's or the process branch's row; `tls.listenerChainsTo()`
//      is true for the Root held and the listener under it, false for a Root
//      the listener does not chain to and for a Root not held; the front
//      holds a marked answer while its listener waits for the branch,
//      reads both rows from the store on every look, builds no branch of its
//      own, and forwards the answer once the branch has arrived and the
//      listener is re-issued under it; an unmarked answer goes at once; and
//      a hold for a Root that never comes runs out and says so.
//
// What it does not hold: a real worker thread and a real store together,
// which `tests/protocol/sts_console_after_root.js` drives over HTTP.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'front_listener_hold',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');
const MARKER = '#ANSWER#';

// A server whose one handler is given the answer; resolves with the headers
// a client received.
function answerOnce(handler) {
  log.debug("Entering answerOnce().");
  return new Promise(function (resolve, reject) {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', function () {
      http.get({ host: '127.0.0.1', port: server.address().port, path: '/' },
        function (res) {
          res.resume();
          res.on('end', function () {
            server.close();
            resolve(res.headers);
          });
        }).on('error', function (e) {
        server.close();
        reject(e);
      });
    });
  }).then(function (headers) {
    log.debug("Leaving answerOnce().");
    return headers;
  });
}

async function checkMarking(t, worker, pool) {
  log.debug("Entering checkMarking().");
  const header = 'x-sts-pool-listener-root';
  t.check(worker.LISTENER_ROOT_HEADER === pool.LISTENER_ROOT_HEADER &&
          worker.LISTENER_ROOT_HEADER === header,
          'A1. the worker and the pool spell the listener header alike',
          worker.LISTENER_ROOT_HEADER + ' / ' + pool.LISTENER_ROOT_HEADER);
  let gen = 7;
  const keystore = { listenerHierarchyGeneration: function () {
    return gen;
  } };
  const fingerprint = function () {
    return 'AA:BB';
  };
  const moved = await answerOnce(function (req, res) {
    worker.markListenerAnswer(res, keystore, fingerprint);
    gen++;
    res.end('ok');
  });
  t.check(moved[header] === 'AA:BB',
          'B1. an answer during which the listener generation moved carries ' +
          'the fingerprint of the Root the worker holds',
          JSON.stringify(moved));
  const still = await answerOnce(function (req, res) {
    worker.markListenerAnswer(res, keystore, fingerprint);
    res.end('ok');
  });
  t.check(still[header] === undefined,
          'B2. an answer during which it did not move is not marked',
          JSON.stringify(still));
  const noRoot = await answerOnce(function (req, res) {
    worker.markListenerAnswer(res, keystore, function () {
      return '';
    });
    gen++;
    res.writeHead(HttpStatus.CREATED, { 'content-type': 'text/plain' });
    res.end('ok');
  });
  t.check(noRoot[header] === undefined &&
          noRoot['content-type'] === 'text/plain',
          'B3. a worker holding no Root marks nothing, and an explicit ' +
          'writeHead() keeps its own headers', JSON.stringify(noRoot));
  log.debug("Leaving checkMarking().");
}

// ---------------------------------------------------------------------------
// THE CHILD reports what it saw and asserts nothing; run() below does.
// Written to a file, for `tests/worker_server_certificate.js`'s reason.
// ---------------------------------------------------------------------------
function childSource() {
  log.debug("Entering childSource().");
  log.debug("Leaving childSource().");
  return [
    "'use strict';",
    'delete process.env.CONFIG_FILE;',
    'const tls = require(' +
      JSON.stringify(path.join(ROOT, 'tls', 'tls_server.js')) + ');',
    'const pki = require(' +
      JSON.stringify(path.join(ROOT, 'common', 'pki.js')) + ');',
    'const keystore = require(' +
      JSON.stringify(path.join(ROOT, 'common', 'keystore.js')) + ');',
    'const stsCrypto = require(' +
      JSON.stringify(path.join(ROOT, 'common', 'crypto.js')) + ');',
    'const pool = require(' +
      JSON.stringify(path.join(ROOT, 'common', 'request_pool.js')) + ');',
    'const MARKER = ' + JSON.stringify(MARKER) + ';',
    'const H = pool.LISTENER_ROOT_HEADER;',
    'function answer(what) {',
    "  process.stdout.write('\\n' + MARKER + JSON.stringify(what) + '\\n');",
    '}',
    'function rootFp() {',
    '  return stsCrypto.parseCertificate(pki.serviceRoot().certificatePem)',
    '    .fingerprint256;',
    '}',
    'function body(pem) {',
    "  return String(pem || '').replace(/-----[^-]+-----|\\s+/g, '');",
    '}',
    'function processBranch() {',
    '  return body(pki.rawRowFor(pki.PROCESS_SCOPE).intermediate',
    '    .certificatePem);',
    '}',
    'function tick() {',
    '  return new Promise(function (r) { setTimeout(r, 20); });',
    '}',
    '(async function () {',
    '  const out = {};',
    '  await pki.start();',
    '  const fp0 = rootFp();',
    '  out.startChains = tls.listenerChainsTo(fp0);',
    '  out.startAny = tls.listenerChainsTo(\'\');',
    '',
    '  // The generation: a Root save and a process-branch save move it.',
    '  const g0 = keystore.listenerHierarchyGeneration();',
    "  await pki.buildRoot({ organisation: 'iya-sts' });",
    '  const g1 = keystore.listenerHierarchyGeneration();',
    '  out.rootMoves = g1 > g0;',
    '  const fp1 = rootFp();',
    '  out.newRoot = fp1 !== fp0;',
    '  // The listener still chains to the old Root through the old branch.',
    '  out.newNotYet = tls.listenerChainsTo(fp1);',
    '  out.oldNotHeld = tls.listenerChainsTo(fp0);',
    '  out.awaits = tls.listenerAwaitsBranch();',
    '',
    '  // The hold: the branch "arrives" at the third look at the store, the',
    '  // way a worker\'s row reaches the front process.',
    '  const realApply = keystore.applyStoredChange;',
    '  const asked = [];',
    '  let built = false;',
    '  const branchBefore = processBranch();',
    '  let branchBuiltHere = false;',
    '  keystore.applyStoredChange = async function (key) {',
    '    asked.push(key);',
    '    if (asked.length === 5 && !built) {',
    '      built = true;',
    '      const g2 = keystore.listenerHierarchyGeneration();',
    '      await pki.buildScope(pki.PROCESS_SCOPE, {});',
    '      out.branchMoves = keystore.listenerHierarchyGeneration() > g2;',
    '    } else if (!built && processBranch() !== branchBefore) {',
    '      branchBuiltHere = true;',
    '    }',
    "    return { kind: 'pki', realm: key, adopted: false };",
    '  };',
    '  const forwarded = [];',
    '  let chainsWhenForwarded = null;',
    '  let builtWhenForwarded = null;',
    '  pool.holdForListener({ name: \'plain\', headers: {} }, function (a) {',
    '    forwarded.push(a.name);',
    "  }, '/plain');",
    '  out.plainAtOnce = forwarded.join() === \'plain\';',
    '  const marked = {};',
    '  marked[H] = fp1;',
    '  pool.holdForListener({ name: \'root\', headers: marked },',
    '    function (a) {',
    '      forwarded.push(a.name);',
    '      chainsWhenForwarded = tls.listenerChainsTo(fp1);',
    '      builtWhenForwarded = built;',
    "    }, '/admin-api/pki/build-root');",
    '  await tick();',
    '  out.heldWhileWaiting = forwarded.join() === \'plain\';',
    '  for (let i = 0; i < 200 && forwarded.length < 2; i++) {',
    '    await tick();',
    '  }',
    '  out.forwarded = forwarded;',
    '  out.chainsWhenForwarded = chainsWhenForwarded;',
    '  out.builtWhenForwarded = builtWhenForwarded;',
    '  out.branchBuiltHere = branchBuiltHere;',
    '  out.asked = asked.slice(0, 2);',
    '  out.looks = asked.length;',
    '  out.counts = pool.listenerHoldCounts();',
    '',
    '  // A Root that never comes: the hold runs out.',
    "  out.runsOut = await pool.awaitListenerUnder('00:11', 300);",
    '  keystore.applyStoredChange = realApply;',
    '  answer(out);',
    '  process.exit(0);',
    '})().catch(function (e) {',
    '  answer({ error: e.stack || e.message });',
    '  process.exit(1);',
    '});'
  ].join('\n');
}

function runTheChild() {
  log.debug("Entering runTheChild().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-listener-hold-'));
  const file = path.join(dir, 'child.js');
  fs.writeFileSync(file, childSource());
  const env = Object.assign({}, process.env, { LOG_LEVEL: 'fatal' });
  delete env.CONFIG_FILE;
  try {
    const run = childProcess.spawnSync(process.execPath, [file], {
      cwd: ROOT,
      env: env,
      encoding: 'utf8',
      // Two Roots and two branches of key pairs: generous, for
      // listener_branch_adoption.js's reason.
      timeout: 240000,
      maxBuffer: 32 * 1024 * 1024
    });
    const line = String(run.stdout || '').split('\n')
      .filter(function (one) {
        return one.indexOf(MARKER) === 0;
      })
      .pop();
    if (!line) {
      log.debug("Leaving runTheChild(). No answer.");
      return { error: 'the child exited ' + run.status +
                      ' without answering. stderr: ' +
                      String(run.stderr || '').slice(-1500) };
    }
    log.debug("Leaving runTheChild().");
    return JSON.parse(line.slice(MARKER.length));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function checkChild(t, out) {
  log.debug("Entering checkChild().");
  t.check(out.startChains && out.startAny,
          'C1. after pki.start() the listener chains to the Root held');
  t.check(out.rootMoves && out.newRoot,
          'C2. replacing the Root moves the listener generation');
  t.check(out.newNotYet === false,
          'C3. a new Root the listener does not chain to yet is not ' +
          'answered as chained');
  t.check(out.oldNotHeld === false,
          'C4. nor is the old Root, which is no longer the one held');
  t.check(out.awaits, 'C5. the listener is waiting for the process branch');
  t.check(out.plainAtOnce, 'C6. an unmarked answer is forwarded at once');
  t.check(out.heldWhileWaiting,
          'C7. **A MARKED ANSWER IS HELD WHILE THE LISTENER WAITS FOR THE ' +
          'BRANCH** — the 200 that went out nine seconds early in run ' +
          '50660909304');
  t.check(JSON.stringify(out.asked) ===
          JSON.stringify(['pki:*service', 'pki:*process']),
          'C8. each look reads the Root\'s row and the branch\'s from the ' +
          'store', JSON.stringify(out.asked));
  t.check(out.branchMoves,
          'C9. a save of the process branch moves the generation too');
  t.check(!out.branchBuiltHere,
          'C10. the hold builds no branch of its own: a branch is built ' +
          'once, in the process that replaced the Root');
  t.check(JSON.stringify(out.forwarded) === JSON.stringify(['plain', 'root']) &&
          out.builtWhenForwarded === true && out.chainsWhenForwarded === true,
          'C11. it is forwarded once the branch has arrived and the listener ' +
          'presents a chain under the new Root', JSON.stringify(out));
  t.check(out.counts && out.counts.holds >= 1 && out.counts.runOut === 0,
          'C12. one hold, none run out', JSON.stringify(out.counts));
  t.check(out.runsOut === false,
          'C13. a hold for a Root that never comes runs out (STS-WORKER-0060)');
  log.debug("Leaving checkChild().");
}

async function run(t) {
  log.debug("Entering run().");
  const pool = require('../common/request_pool');
  const worker = require('../common/request_worker');
  await checkMarking(t, worker, pool);
  const out = runTheChild();
  if (out.error) {
    t.bad('the child process answered', out.error);
    log.debug("Leaving run(). The child failed.");
    return;
  }
  checkChild(t, out);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'front_listener_hold',
  describe: 'an answer that replaced the service Root is forwarded by the ' +
            'front process only once its own listener presents a chain ' +
            'under that Root (#3102)',
  run: run
};
