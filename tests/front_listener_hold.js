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
//   B. an answer whose request was flagged as having replaced the service
//      Root carries the Root's fingerprint, an unflagged one nothing, a
//      flag a rollback cleared nothing, an error answer nothing, and a
//      worker holding no Root nothing;
//   C. in a CHILD with a real hierarchy (it replaces the Root, which
//      `run.js`'s one process must not see), with the worker's keystore
//      observer installed:
//      - the act that replaces the Root and rebuilds the process branch is
//        marked, and a request in flight BESIDE it is not, nor one that
//        saves only the process branch (the review of #3103: a
//        process-wide counter marked both), nor a Root saved without its
//        branch (import-ca, ensureRoot()), nor a build-root rolled back
//        after its save, nor an error answer (the second review);
//      - `tls.listenerChainsTo()` is true for the Root held and the listener
//        under it, false for a Root the listener does not chain to and for a
//        Root not held;
//      - the front holds marked answers while its listener waits for the
//        branch, ALL OF THEM ON ONE SHARED WAIT, reads both rows from the
//        store on every look, builds no branch of its own, and forwards them
//        once the branch has arrived and the listener is re-issued under it;
//        an unmarked answer goes at once;
//      - a hold for a Root another act has replaced again ends as
//        superseded, without a warning, once the listener chains to the
//        later Root (the third review; the second review's "nothing is
//        coming" early exit is gone, because it ended the very window
//        being waited out);
//      - a hold for a Root that never comes runs out, and one whose store
//        read never settles is still forwarded at its budget, counted as
//        run out (STS-WORKER-0060).
//
// What it does not hold: a real worker thread and a real store together,
// which `tests/protocol/sts_console_after_root.js` drives over HTTP.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const nodeCrypto = require('crypto');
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
  const fingerprint = function () {
    return 'AA:BB';
  };
  const flagged = await answerOnce(function (req, res) {
    worker.markListenerAnswer(res, fingerprint);
    worker.flagListenerRoot(res);
    res.end('ok');
  });
  t.check(flagged[header] === 'AA:BB',
          'B1. the answer of a request that saved a new service Root carries ' +
          'the fingerprint of the Root the worker holds',
          JSON.stringify(flagged));
  const still = await answerOnce(function (req, res) {
    worker.markListenerAnswer(res, fingerprint);
    res.end('ok');
  });
  t.check(still[header] === undefined,
          'B2. an answer whose request saved no new Root is not marked',
          JSON.stringify(still));
  const noRoot = await answerOnce(function (req, res) {
    worker.markListenerAnswer(res, function () {
      return '';
    });
    worker.flagListenerRoot(res);
    res.writeHead(HttpStatus.CREATED, { 'content-type': 'text/plain' });
    res.end('ok');
  });
  t.check(noRoot[header] === undefined &&
          noRoot['content-type'] === 'text/plain',
          'B3. a worker holding no Root marks nothing, and an explicit ' +
          'writeHead() keeps its own headers', JSON.stringify(noRoot));
  const cleared = await answerOnce(function (req, res) {
    worker.markListenerAnswer(res, fingerprint);
    worker.flagListenerRoot(res);
    worker.flagListenerRoot(res, false);
    res.end('ok');
  });
  t.check(cleared[header] === undefined,
          'B5. a rollback clears the mark', JSON.stringify(cleared));
  const failed = await answerOnce(function (req, res) {
    worker.markListenerAnswer(res, fingerprint);
    worker.flagListenerRoot(res);
    res.writeHead(HttpStatus.INTERNAL_SERVER_ERROR);
    res.end('no');
  });
  t.check(failed[header] === undefined,
          'B6. an error answer is never marked', JSON.stringify(failed));
  t.check(worker.flagListenerRoot() === false,
          'B4. outside a request (a job) there is no answer to flag');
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
    'const worker = require(' +
      JSON.stringify(path.join(ROOT, 'common', 'request_worker.js')) + ');',
    'const MARKER = ' + JSON.stringify(MARKER) + ';',
    'const H = pool.LISTENER_ROOT_HEADER;',
    "const http = require('http');",
    "const os = require('os');",
    "const fs = require('fs');",
    "const path = require('path');",
    'const express = require(' +
      JSON.stringify(require.resolve('express')) + ');',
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
    '// An answer as a request worker holds one: what writeHead() sends.',
    'function fakeAnswer() {',
    '  const res = { headersSent: false, sent: null, headers: {} };',
    '  res.setHeader = function (k, v) { res.headers[k] = v; };',
    '  res.writeHead = function () {',
    '    res.headersSent = true;',
    '    res.sent = Object.assign({}, res.headers);',
    '  };',
    '  worker.markListenerAnswer(res, worker.RequestWorker',
    '    .heldRootFingerprint);',
    '  return res;',
    '}',
    '(async function () {',
    '  const out = {};',
    '  await pki.start();',
    '  worker.installListenerRootMarker();',
    '  const fp0 = rootFp();',
    '  out.startChains = tls.listenerChainsTo(fp0);',
    '  out.startAny = tls.listenerChainsTo(\'\');',
    '',
    '  // Which answers are marked: the build-root act (a new Root and the',
    '  // process branch rebuilt under it, then said, as rebuildEveryScope()',
    '  // says it), and a request in flight beside it.',
    '  const rootRes = fakeAnswer();',
    '  const besideRes = fakeAnswer();',
    '  const branchRes = fakeAnswer();',
    '  let rootBuilt = null;',
    '  const builtPromise = new Promise(function (r) { rootBuilt = r; });',
    '  const beside = worker.runInResponse(besideRes, async function () {',
    '    await builtPromise;',
    '    besideRes.writeHead(200);',
    '  });',
    '  await worker.runInResponse(rootRes, async function () {',
    "    await pki.buildRoot({ organisation: 'iya-sts' });",
    '    await pki.buildScope(pki.PROCESS_SCOPE, {});',
    '    pki.listenerRootReplaced();',
    '    rootBuilt();',
    '    rootRes.writeHead(200);',
    '  });',
    '  await beside;',
    '  const fp1 = rootFp();',
    '  out.newRoot = fp1 !== fp0;',
    '  out.rootMarked = rootRes.sent[H] === fp1;',
    '  out.besideMarked = besideRes.sent[H] !== undefined;',
    '  await tls.reconcileWithHierarchy({ buildBranch: false });',
    '  out.firstReissued = tls.listenerChainsTo(fp1);',
    '',
    '  // A build-root that fails after its save: the rollback restores the',
    '  // service row, and its error answer is not marked; nor is any error.',
    '  const rolledRes = fakeAnswer();',
    '  await worker.runInResponse(rolledRes, async function () {',
    '    pki.listenerRootReplaced();',
    '    keystore.restorePki(pki.SERVICE_SCOPE,',
    '      pki.rawRowFor(pki.SERVICE_SCOPE));',
    '    rolledRes.writeHead(200);',
    '  });',
    '  out.rolledMarked = rolledRes.sent[H] !== undefined;',
    '  const failedRes = fakeAnswer();',
    '  await worker.runInResponse(failedRes, async function () {',
    '    pki.listenerRootReplaced();',
    '    failedRes.writeHead(500);',
    '  });',
    '  out.failedMarked = failedRes.sent[H] !== undefined;',
    '  out.rolledChains = tls.listenerChainsTo(fp1);',
    '',
    '  // A Root saved without its branch — import-ca with a Root, or',
    '  // ensureRoot() inside a sign-in — marks nothing.',
    '  const importRes = fakeAnswer();',
    '  await worker.runInResponse(importRes, async function () {',
    "    await pki.buildRoot({ organisation: 'iya-sts' });",
    '    importRes.writeHead(200);',
    '  });',
    '  out.importMarked = importRes.sent[H] !== undefined;',
    '  const fp2 = rootFp();',
    '  // The listener still chains to the old Root through the old branch.',
    '  out.newNotYet = tls.listenerChainsTo(fp2);',
    '  out.oldNotHeld = tls.listenerChainsTo(fp1);',
    '  out.awaits = tls.listenerAwaitsBranch();',
    '',
    '  // The hold, three answers for one Root: the branch "arrives" at the',
    '  // fifth read of the store, the way a worker\'s row reaches the front.',
    '  const realApply = keystore.applyStoredChange;',
    '  const asked = [];',
    '  let built = false;',
    '  const branchBefore = processBranch();',
    '  let branchBuiltHere = false;',
    '  keystore.applyStoredChange = async function (key) {',
    '    asked.push(key);',
    '    if (asked.length === 5 && !built) {',
    '      built = true;',
    '      await worker.runInResponse(branchRes, async function () {',
    '        await pki.buildScope(pki.PROCESS_SCOPE, {});',
    '        branchRes.writeHead(200);',
    '      });',
    '    } else if (!built && processBranch() !== branchBefore) {',
    '      branchBuiltHere = true;',
    '    }',
    "    return { kind: 'pki', realm: key, adopted: false };",
    '  };',
    '  const waitsBefore = pool.listenerHoldCounts().waits;',
    '  const forwarded = [];',
    '  let chainsWhenForwarded = true;',
    '  let builtWhenForwarded = true;',
    '  pool.holdForListener({ name: \'plain\', headers: {} }, function (a) {',
    '    forwarded.push(a.name);',
    "  }, '/plain');",
    '  out.plainAtOnce = forwarded.join() === \'plain\';',
    '  const marked = {};',
    '  marked[H] = fp2;',
    "  ['root1', 'root2', 'root3'].forEach(function (name) {",
    '    pool.holdForListener({ name: name, headers: marked },',
    '      function (a) {',
    '        forwarded.push(a.name);',
    '        chainsWhenForwarded = chainsWhenForwarded &&',
    '          tls.listenerChainsTo(fp2);',
    '        builtWhenForwarded = builtWhenForwarded && built;',
    "      }, '/admin-api/pki/build-root');",
    '  });',
    '  await tick();',
    '  out.heldWhileWaiting = forwarded.join() === \'plain\';',
    '  for (let i = 0; i < 200 && forwarded.length < 4; i++) {',
    '    await tick();',
    '  }',
    '  out.branchMarked = branchRes.sent && branchRes.sent[H] !== undefined;',
    '  out.forwarded = forwarded;',
    '  out.chainsWhenForwarded = chainsWhenForwarded;',
    '  out.builtWhenForwarded = builtWhenForwarded;',
    '  out.branchBuiltHere = branchBuiltHere;',
    '  out.asked = asked.slice(0, 2);',
    '  out.reads = asked.length;',
    '  out.waits = pool.listenerHoldCounts().waits - waitsBefore;',
    '  out.counts = pool.listenerHoldCounts();',
    '',
    '  // SUPERSEDED: an answer held for a Root (fpA) another act has',
    '  // replaced before it reached here; the store moves on to a later',
    '  // Root and its branch (the third read), and the wait ends once the',
    '  // listener chains to that one, with no STS-WORKER-0060.',
    "  const fpA = 'FE:ED:FA:CE';",
    '  let supersedeReads = 0;',
    '  let laterRoot = null;',
    '  keystore.applyStoredChange = async function (key) {',
    '    supersedeReads++;',
    '    if (supersedeReads === 3) {',
    "      await pki.buildRoot({ organisation: 'iya-sts' });",
    '      await pki.buildScope(pki.PROCESS_SCOPE, {});',
    '      laterRoot = rootFp();',
    '    }',
    '    // A store that READ the row (read: true), standing in for the',
    '    // persisted path in this development child.',
    "    return { kind: 'pki', realm: key, adopted: false, read: true };",
    '  };',
    '  const stale = {};',
    '  stale[H] = fpA;',
    '  const runOutStale = pool.listenerHoldCounts().runOut;',
    '  const supersededBefore = pool.listenerHoldCounts().superseded;',
    '  const staleStarted = Date.now();',
    '  out.staleChains = false;',
    '  out.staleMs = await new Promise(function (resolve) {',
    "    pool.holdForListener({ name: 'stale', headers: stale },",
    '      function () {',
    '        out.staleChains = !!laterRoot && rootFp() === laterRoot &&',
    '          tls.listenerChainsTo(laterRoot);',
    '        resolve(Date.now() - staleStarted);',
    "      }, '/admin-api/pki/build-root', { budgetMs: 10000 });",
    '  });',
    '  out.staleSuperseded = pool.listenerHoldCounts().superseded -',
    '    supersededBefore;',
    '  out.staleRunOut = pool.listenerHoldCounts().runOut - runOutStale;',
    '',
    '  // A Root that never comes: the hold runs out.',
    "  out.runsOut = await pool.awaitListenerUnder('00:11', 300);",
    '',
    '  // A store read that never settles: still forwarded at the budget.',
    '  keystore.applyStoredChange = function () {',
    '    return new Promise(function () {});',
    '  };',
    '  const stalledMarked = {};',
    "  stalledMarked[H] = '22:33';",
    '  const runOutBefore = pool.listenerHoldCounts().runOut;',
    '  const started = Date.now();',
    '  out.stalledMs = await new Promise(function (resolve) {',
    "    pool.holdForListener({ name: 'stalled', headers: stalledMarked },",
    '      function () {',
    '        resolve(Date.now() - started);',
    "      }, '/stalled', { budgetMs: 400 });",
    '  });',
    '  out.stalledRunOut = pool.listenerHoldCounts().runOut - runOutBefore;',
    '  // SUPERSEDED BY A ROOT THAT ARRIVED FIRST (the fourth review',
    '  // of #3103): two build-roots back to back on two workers. The',
    "  // second act's Root (built here now) reaches this process before",
    "  // the first act's answer is held, so the Root held when the wait",
    '  // begins is the LATER one. The answer names the Root it replaced,',
    '  // and the wait ends as superseded.',
    '  keystore.applyStoredChange = realApply;',
    '  // TWO OVERLAPPING ACTS (the review of #3139): the second build queues',
    '  // behind the first and replaces the Root THAT build made, so the Root',
    '  // each replaced is read inside the build, never before it was queued.',
    '  const fpOverlap = rootFp();',
    "  const overlapA = pki.buildRoot({ organisation: 'iya-sts' });",
    "  const overlapB = pki.buildRoot({ organisation: 'iya-sts' });",
    '  const builtA = await overlapA;',
    '  const builtB = await overlapB;',
    '  out.overlap = { aReplaced: builtA.replaced === fpOverlap,',
    '                  bReplaced: !!builtB.replaced &&',
    '                    builtB.replaced !== fpOverlap &&',
    '                    builtB.replaced !== rootFp() };',
    '  await pki.buildScope(pki.PROCESS_SCOPE, {});',
    '  await tls.reconcileWithHierarchy({ buildBranch: false });',
    '  const fpBefore = rootFp();',
    "  await pki.buildRoot({ organisation: 'iya-sts' });",
    '  await pki.buildScope(pki.PROCESS_SCOPE, {});',
    '  await tls.reconcileWithHierarchy({ buildBranch: false });',
    '  const fpLater = rootFp();',
    '  const early = {};',
    "  early[H] = 'AB:CD;' + fpBefore;",
    '  const earlyRunOut = pool.listenerHoldCounts().runOut;',
    '  const earlySuperseded = pool.listenerHoldCounts().superseded;',
    '  const earlyStarted = Date.now();',
    '  out.earlyMs = await new Promise(function (resolve) {',
    "    pool.holdForListener({ name: 'early', headers: early },",
    '      function () {',
    '        resolve(Date.now() - earlyStarted);',
    "      }, '/admin-api/pki/build-root', { budgetMs: 600 });",
    '  });',
    '  out.earlyChains = tls.listenerChainsTo(fpLater);',
    '  out.earlySuperseded = pool.listenerHoldCounts().superseded -',
    '    earlySuperseded;',
    '  out.earlyRunOut = pool.listenerHoldCounts().runOut - earlyRunOut;',
    '',
    '  // TWO ROOTS BEHIND, NOTHING READ (the re-review of #3139): A',
    '  // replaced R0 with R1 and B R1 with R2; B\'s answer names R2;R1',
    '  // while this process still holds R0, chained to. This child does',
    '  // not persist keys, so the real applyStoredChange() reads nothing',
    '  // (read: false), and nothing it holds is known to be the store\'s:',
    '  // the wait must not end superseded.',
    '  const behindHeld = rootFp();',
    '  const behind = {};',
    "  behind[H] = '0B:0B;0A:0A';",
    '  const behindRunOut = pool.listenerHoldCounts().runOut;',
    '  const behindSuperseded = pool.listenerHoldCounts().superseded;',
    '  const behindStarted = Date.now();',
    '  out.behindMs = await new Promise(function (resolve) {',
    "    pool.holdForListener({ name: 'behind', headers: behind },",
    '      function () {',
    '        resolve(Date.now() - behindStarted);',
    "      }, '/admin-api/pki/build-root', { budgetMs: 700 });",
    '  });',
    '  out.behindHeldChains = tls.listenerChainsTo(behindHeld);',
    '  out.behindSuperseded = pool.listenerHoldCounts().superseded -',
    '    behindSuperseded;',
    '  out.behindRunOut = pool.listenerHoldCounts().runOut - behindRunOut;',
    '',
    '  // A HELD ANSWER THROUGH THE PROXY (the fourth review of #3103):',
    '  // a worker answers marked for the Root this process holds, the',
    '  // store reads are slowed so the answer is held, and then either',
    '  // its connection is cut or the client goes while it waits.',
    '  const rejections = [];',
    "  process.on('unhandledRejection', function (e) {",
    '    rejections.push(String((e && e.message) || e));',
    '  });',
    '  const uncaught = [];',
    "  process.on('uncaughtException', function (e) {",
    '    uncaught.push(String((e && e.message) || e));',
    '  });',
    '  keystore.applyStoredChange = function (key) {',
    '    return new Promise(function (r) {',
    '      setTimeout(function () {',
    "        r({ kind: 'pki', realm: key, adopted: false });",
    '      }, 400);',
    '    });',
    '  };',
    '  const sock = path.join(os.tmpdir(),',
    "    'sts-held-' + process.pid + '.sock');",
    '  try { fs.unlinkSync(sock); } catch (e) { void e; }',
    '  let cutNext = true;',
    '  const fakeWorker = http.createServer(function (req, res) {',
    '    res.setHeader(H, rootFp());',
    "    res.writeHead(200, { 'content-length': '64' });",
    "    res.write('partial');",
    '    if (cutNext) {',
    '      setTimeout(function () { req.socket.destroy(); }, 50);',
    '    }',
    '  });',
    '  await new Promise(function (r) { fakeWorker.listen(sock, r); });',
    '  const entry = { pid: 931, socket: sock, tickets: new Set(),',
    '    agent: new http.Agent({ keepAlive: false, maxSockets: 8 }),',
    '    inFlight: 0, served: 0, generation: 0 };',
    '  const front = express();',
    '  front.use(function (req, res) {',
    '    pool.proxy(entry, req, res, 0, 0);',
    '  });',
    '  const frontServer = http.createServer(front);',
    '  await new Promise(function (r) {',
    "    frontServer.listen(0, '127.0.0.1', r);",
    '  });',
    '  const port = frontServer.address().port;',
    '  const ask = function (leaveAfterMs) {',
    '    return new Promise(function (resolve) {',
    '      const started = Date.now();',
    '      let settled = false;',
    '      const end = function (what) {',
    '        if (!settled) {',
    '          settled = true;',
    '          what.ms = Date.now() - started;',
    '          resolve(what);',
    '        }',
    '      };',
    "      const r = http.request({ host: '127.0.0.1', port: port,",
    "                               path: '/x', agent: false },",
    '      function (a) {',
    "        a.on('data', function () {});",
    "        a.on('end', function () { end({ status: a.statusCode }); });",
    "        a.on('error', function (e) {",
    '          end({ status: a.statusCode, reset: e.code || e.message });',
    '        });',
    "        a.on('aborted', function () {",
    "          end({ status: a.statusCode, reset: 'aborted' });",
    '        });',
    '      });',
    "      r.on('error', function (e) {",
    '        end({ reset: e.code || e.message });',
    '      });',
    '      r.end();',
    '      if (leaveAfterMs) {',
    '        setTimeout(function () {',
    '          r.destroy();',
    '          end({ left: true });',
    '        }, leaveAfterMs);',
    '      }',
    '      setTimeout(function () { end({ hung: true }); }, 4000);',
    '    });',
    '  };',
    '  out.cut = await ask(0);',
    '  await tick();',
    '  out.cutInFlight = entry.inFlight;',
    '  cutNext = false;',
    '  out.left = await ask(100);',
    '  await new Promise(function (r) { setTimeout(r, 1500); });',
    '  out.leftInFlight = entry.inFlight;',
    '  out.served = entry.served;',
    '  out.rejections = rejections;',
    '  out.uncaught = uncaught;',
    '  frontServer.close();',
    '  fakeWorker.close();',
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
  t.check(out.newRoot && out.rootMarked,
          'C2. the request that replaced the Root is marked with the new ' +
          'Root\'s fingerprint');
  t.check(out.besideMarked === false,
          'C3. **A REQUEST IN FLIGHT BESIDE IT IS NOT MARKED**, so it is not ' +
          'held (the review of #3103)');
  t.check(out.firstReissued,
          'C3a. the listener is re-issued under that Root once the branch is ' +
          'here');
  t.check(out.rolledMarked === false && out.rolledChains,
          'C3b. **A BUILD-ROOT ROLLED BACK AFTER ITS SAVE IS NOT MARKED**: ' +
          'the restore clears the mark, so the failed act is answered at ' +
          'once (the second review of #3103)');
  t.check(out.failedMarked === false,
          'C3c. nor is an error answer of the act');
  t.check(out.importMarked === false,
          'C3d. **A ROOT SAVED WITHOUT ITS BRANCH IS NOT MARKED** — ' +
          'import-ca with a Root, ensureRoot() in a sign-in: no chain is ' +
          'coming, and the answer would have waited the whole budget');
  t.check(out.newNotYet === false,
          'C4. a new Root the listener does not chain to yet is not ' +
          'answered as chained');
  t.check(out.oldNotHeld === false,
          'C5. nor is the old Root, which is no longer the one held');
  t.check(out.awaits, 'C6. the listener is waiting for the process branch');
  t.check(out.plainAtOnce, 'C7. an unmarked answer is forwarded at once');
  t.check(out.heldWhileWaiting,
          'C8. **MARKED ANSWERS ARE HELD WHILE THE LISTENER WAITS FOR THE ' +
          'BRANCH** — the 200 that went out nine seconds early in run ' +
          '50660909304');
  t.check(out.waits === 1,
          'C9. three answers held for one Root share ONE wait',
          'waits ' + out.waits + ', store reads ' + out.reads);
  t.check(JSON.stringify(out.asked) ===
          JSON.stringify(['pki:*service', 'pki:*process']),
          'C10. each look reads the Root\'s row and the branch\'s from the ' +
          'store', JSON.stringify(out.asked));
  t.check(out.branchMarked === false,
          'C11. a save of the process branch alone changes no Root and marks ' +
          'nothing');
  t.check(!out.branchBuiltHere,
          'C12. the hold builds no branch of its own: a branch is built ' +
          'once, in the process that replaced the Root');
  t.check(JSON.stringify(out.forwarded) ===
          JSON.stringify(['plain', 'root1', 'root2', 'root3']) &&
          out.builtWhenForwarded === true && out.chainsWhenForwarded === true,
          'C13. they are forwarded once the branch has arrived and the ' +
          'listener presents a chain under the new Root', JSON.stringify(out));
  t.check(out.staleSuperseded === 1 && out.staleRunOut === 0 &&
          out.staleChains === true && out.staleMs < 5000,
          'C13a. **AN ANSWER HELD FOR A ROOT REPLACED AGAIN GOES AS ' +
          'SUPERSEDED** once the listener chains to the later Root, ' +
          'promptly and without STS-WORKER-0060 (the third review of #3103)',
          out.staleMs + ' ms, ' + JSON.stringify({
            superseded: out.staleSuperseded, runOut: out.staleRunOut,
            chains: out.staleChains }));
  t.check(out.runsOut === 'ran-out',
          'C14. a wait for a Root that never comes runs out');
  t.check(out.stalledRunOut === 1 && out.stalledMs >= 350 &&
          out.stalledMs < 1500,
          'C15. **A STORE READ THAT NEVER SETTLES STILL FORWARDS AT THE ' +
          'BUDGET**, counted as run out (STS-WORKER-0060)',
          out.stalledMs + ' ms');
  t.check(!!out.overlap && out.overlap.aReplaced && out.overlap.bReplaced,
          'C15a. **TWO OVERLAPPING BUILD-ROOTS EACH NAME THE ROOT THEY ' +
          'REPLACED**: the second, queued behind the first, names the ' +
          'Root the first made, read under the build\'s claim, not the ' +
          'Root held when it was asked (the review of #3139)',
          JSON.stringify(out.overlap));
  t.check(out.behindHeldChains === true && out.behindSuperseded === 0 &&
          out.behindRunOut === 1 && out.behindMs >= 600,
          'C16b. **A COPY TWO ROOTS BEHIND IS NOT A LATER ROOT**: with the ' +
          'answer naming R2;R1, this process holding R0 and keys not ' +
          'persisted (the real applyStoredChange() reads nothing), the ' +
          'wait is not ended as superseded; it runs out at its budget ' +
          '(the re-review of #3139)',
          JSON.stringify({ ms: out.behindMs,
                           superseded: out.behindSuperseded,
                           runOut: out.behindRunOut,
                           heldChains: out.behindHeldChains }));
  t.check(out.earlySuperseded === 0 && out.earlyRunOut === 1 &&
          out.earlyChains === true && out.earlyMs >= 500,
          'C16. **WHERE NOTHING IS READ, NOTHING SUPERSEDES**: keys not ' +
          'persisted, a later Root that arrived before the wait began is ' +
          'not taken for proof, and the answer waits its budget with ' +
          'STS-WORKER-0060 (the re-review of #3139; the persisted path is ' +
          'P1 below)',
          out.earlyMs + ' ms, ' + JSON.stringify({
            superseded: out.earlySuperseded, runOut: out.earlyRunOut,
            chains: out.earlyChains }));
  t.check(!!out.cut && !out.cut.hung &&
          out.cut.status !== HttpStatus.BAD_GATEWAY &&
          !!out.cut.reset && out.cutInFlight === 0,
          'C17. **A HELD ANSWER WHOSE WORKER CONNECTION IS CUT ENDS AS A ' +
          'TRUNCATION**: no 502 for an act that was done, no client left ' +
          'waiting, and the request finished',
          JSON.stringify({ cut: out.cut, inFlight: out.cutInFlight }));
  t.check(!!out.left && out.left.left === true && out.leftInFlight === 0 &&
          out.served === 2,
          'C18. a client that goes while its answer is held finishes the ' +
          'request once, and nothing is forwarded after',
          JSON.stringify({ inFlight: out.leftInFlight,
                           served: out.served }));
  t.check(Array.isArray(out.rejections) && out.rejections.length === 0 &&
          Array.isArray(out.uncaught) && out.uncaught.length === 0,
          'C19. and neither raises an unhandled rejection or an uncaught ' +
          'exception in the front process',
          JSON.stringify({ rejections: out.rejections,
                           uncaught: out.uncaught }));
  log.debug("Leaving checkChild().");
}

// THE PERSISTED PATH, IN A CHILD OF ITS OWN (the re-review of #3139): keys
// persisted (`keys.source=persisted`, product's path) over a store in
// memory that answers as a merging driver, so `applyStoredChange()` really
// reads the row. Code in a child is data here and keeps its own shape.
const PERSISTED_CHILD = `'use strict';
delete process.env.CONFIG_FILE;
const ROOT = process.argv[2];
const MARKER = process.argv[3];
const tls = require(ROOT + '/tls/tls_server.js');
const pki = require(ROOT + '/common/pki.js');
const keystore = require(ROOT + '/common/keystore.js');
const stsCrypto = require(ROOT + '/common/crypto.js');
const pool = require(ROOT + '/common/request_pool.js');
const H = pool.LISTENER_ROOT_HEADER;
const SERVICE = 'pki:' + pki.SERVICE_SCOPE;
const PROCESS = 'pki:' + pki.PROCESS_SCOPE;
function answer(what) {
  process.stdout.write('\\n' + MARKER + JSON.stringify(what) + '\\n');
}
function rootFp() {
  return stsCrypto.parseCertificate(pki.serviceRoot().certificatePem)
    .fingerprint256;
}
function tick(ms) {
  return new Promise(function (r) { setTimeout(r, ms || 20); });
}
// The store, in memory, as a merging driver answers: one row per key.
// failNext makes the next reads throw.
const rows = new Map();
let failNext = 0;
let reads = 0;
const store = {
  loadKeys: function () {
    return Promise.resolve(Array.from(rows.entries()).map(function (pair) {
      return { realm: pair[0], material: pair[1] };
    }));
  },
  saveKeys: function (realm, material) {
    rows.set(realm, material);
    return Promise.resolve();
  },
  deleteKeys: function (realm) {
    rows.delete(realm);
    return Promise.resolve();
  },
  loadKey: function (realm) {
    reads++;
    if (failNext > 0) {
      failNext--;
      return Promise.reject(new Error('the store is down (test)'));
    }
    return Promise.resolve(rows.has(realm) ? rows.get(realm) : null);
  },
  mergeKeys: function (realm, cipher, merge) {
    const current = rows.has(realm) ? rows.get(realm) : null;
    const next = merge(current);
    if (!next || next === current) {
      return Promise.resolve({ written: false, inserted: false,
                               material: current });
    }
    rows.set(realm, next);
    return Promise.resolve({ written: true, inserted: current === null,
                             material: next });
  }
};
async function newRoot() {
  await pki.buildRoot({ organisation: 'iya-sts' });
  await pki.buildScope(pki.PROCESS_SCOPE, {});
  await tick(100);
  await tls.reconcileWithHierarchy({ buildBranch: false });
  return rootFp();
}
function hold(header, budgetMs) {
  const marked = {};
  marked[H] = header;
  const before = pool.listenerHoldCounts();
  const started = Date.now();
  return new Promise(function (resolve) {
    pool.holdForListener({ name: 'p', headers: marked }, function () {
      const after = pool.listenerHoldCounts();
      resolve({ ms: Date.now() - started,
                superseded: after.superseded - before.superseded,
                runOut: after.runOut - before.runOut });
    }, '/admin-api/pki/build-root', { budgetMs: budgetMs });
  });
}
(async function () {
  const out = {};
  keystore.setStore(store);
  await keystore.start();
  await pki.start();
  await tls.reconcileWithHierarchy({ buildBranch: false });
  out.merges = keystore.mergesPkiRows();
  const probe = await keystore.applyStoredChange(SERVICE);
  out.readsTheRow = !!probe && probe.read === true;

  // P1. A later Root that arrived before the wait began: read whole, and
  // the Root held is the store's, not the one the answer named.
  const fpBefore = rootFp();
  const fpLater = await newRoot();
  out.p1 = await hold('AB:CD;' + fpBefore, 4000);
  out.p1.chains = tls.listenerChainsTo(fpLater);

  // P2. Two Roots behind, and the first read fails: the store holds R2
  // while this process holds R0 and chains to it.
  const fp0 = rootFp();
  const s0 = { service: rows.get(SERVICE), process: rows.get(PROCESS) };
  const fp1 = await newRoot();
  const fp2 = await newRoot();
  const s2 = { service: rows.get(SERVICE), process: rows.get(PROCESS) };
  rows.set(SERVICE, s0.service);
  rows.set(PROCESS, s0.process);
  await keystore.applyStoredChange(SERVICE);
  await keystore.applyStoredChange(PROCESS);
  await tls.reconcileWithHierarchy({ buildBranch: false });
  out.p2Behind = rootFp() === fp0 && tls.listenerChainsTo(fp0);
  rows.set(SERVICE, s2.service);
  rows.set(PROCESS, s2.process);
  failNext = 1;
  out.p2 = await hold(fp2 + ';' + fp1, 6000);
  out.p2.chains = tls.listenerChainsTo(fp2);
  out.p2.onR0 = tls.listenerChainsTo(fp0);
  out.p2.reads = reads;
  answer(out);
  process.exit(0);
})().catch(function (e) {
  answer({ error: e.stack || e.message });
  process.exit(1);
});`;

function runThePersistedChild() {
  log.debug("Entering runThePersistedChild().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-hold-persisted-'));
  const file = path.join(dir, 'child.js');
  const kekFile = path.join(dir, 'kek');
  fs.writeFileSync(file, PERSISTED_CHILD);
  fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                   { mode: 0o600 });
  const env = Object.assign({}, process.env, {
    LOG_LEVEL: 'fatal',
    STS_KEYS_SOURCE: 'persisted',
    STS_KEYS_KEK_PROVIDER: 'file',
    STS_KEYS_KEK_FILE: kekFile,
    STS_SECRETS_ALLOW_LOCAL_SECRETS: 'true'
  });
  delete env.CONFIG_FILE;
  try {
    const run = childProcess.spawnSync(process.execPath,
      [file, ROOT, MARKER],
      { cwd: ROOT, env: env, encoding: 'utf8', timeout: 240000,
        maxBuffer: 32 * 1024 * 1024 });
    const line = String(run.stdout || '').split('\n')
      .filter(function (one) {
        return one.indexOf(MARKER) === 0;
      })
      .pop();
    if (!line) {
      log.debug("Leaving runThePersistedChild(). No answer.");
      return { error: 'the child exited ' + run.status +
                      ' without answering. stderr: ' +
                      String(run.stderr || '').slice(-1500) };
    }
    log.debug("Leaving runThePersistedChild().");
    return JSON.parse(line.slice(MARKER.length));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function checkPersistedChild(t, out) {
  log.debug("Entering checkPersistedChild().");
  const flat = JSON.stringify(out);
  t.check(out.merges === true && out.readsTheRow === true,
          'P0. with keys persisted the keystore merges the row and the ' +
          'listener hold\'s reads are real ones (read: true)', flat);
  const p1 = out.p1 || {};
  t.check(p1.superseded === 1 && p1.runOut === 0 && p1.chains === true &&
          p1.ms < 3000,
          'P1. **A LATER ROOT THAT ARRIVED BEFORE THE WAIT BEGAN STILL ' +
          'SUPERSEDES WHERE THE ROW IS READ**: the Root held is the ' +
          'store\'s and not the answer\'s, so two build-roots back to back ' +
          'are not held the whole budget (the fourth review of #3103)',
          flat);
  const p2 = out.p2 || {};
  t.check(out.p2Behind === true && p2.superseded === 0 &&
          p2.runOut === 0 && p2.chains === true && p2.onR0 === false,
          'P2. **TWO ROOTS BEHIND, THE FIRST READ FAILING**: the answer ' +
          'naming R2;R1 while this process holds R0 is not ended as ' +
          'superseded; it waits, reads the row, and is forwarded once the ' +
          'listener chains to R2 (the re-review of #3139)', flat);
  log.debug("Leaving checkPersistedChild().");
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
  const persisted = runThePersistedChild();
  if (persisted.error) {
    t.bad('the persisted child process answered', persisted.error);
    log.debug("Leaving run(). The persisted child failed.");
    return;
  }
  checkPersistedChild(t, persisted);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'front_listener_hold',
  describe: 'an answer that replaced the service Root is forwarded by the ' +
            'front process only once its own listener presents a chain ' +
            'under that Root (#3102)',
  run: run
};
