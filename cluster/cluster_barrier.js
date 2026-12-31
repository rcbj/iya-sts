// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cluster/cluster_barrier.js
//
// ===========================================================================
// READ-YOUR-WRITE BETWEEN NODES (2026-09-14, #46).
//
// Inside one container, `workers.readYourWrite` works because the front process
// sees every request: it hands out a ticket per request, a worker announces the
// tickets its commit covered, and a reader waits for the tickets below it
// (`common/request_pool.js`). No process sees another CONTAINER's requests, so
// none of that crosses a node boundary — and issue #46 section 5 is what it
// costs: a code minted on A and redeemed on B is "unknown", a sign-in on A is a
// sign-in B has not heard of, an acknowledged SET is delivered again by B.
//
// Two rules close it, and only in active-active mode, because only there does a
// second node answer requests at all:
//
//   1. **A REQUEST IS SERVED AFTER ITS NODE HAS APPLIED EVERYTHING COMMITTED
//      BEFORE IT ARRIVED.** The serving process waits, through the same
//      `syncNow()` the in-container barrier uses, for a pull of the change log
//      that STARTED after the request arrived: such a pull reads with
//      snapshots taken after it, so it applies every row committed before it.
//      There is no read of the log's head since 2026-09-14 — the pull is the
//      proof (`persistence/persistence_replication.js`, `syncNow()`).
//      Concurrent requests share one pull when they arrived before it
//      started — a pull begun before a request arrived cannot stand in for
//      one begun after.
//   2. **A REQUEST THAT WROTE IS ANSWERED ONLY ONCE ITS WRITES HAVE COMMITTED.**
//      Without this rule 1 is a race: A answers the redirect, the browser is at
//      B before A's flush lands, and B's read of the head does not include it.
//      `res.end()` is held until the directory flush and the minted flush have
//      both committed.
//
// **RULE 2 IS THE ONE `request_worker.js` REJECTED FOR ONE CONTAINER, AND THE
// REASON IT CAN BE TAKEN BACK HERE IS WORTH HAVING.** Awaiting the flush before
// answering was "correct and unaffordable" on 2026-09-07 because the flush then
// diffed the whole directory per request. The journalled flush (2026-09-08)
// names the DNs that moved, so a commit is the cost of the rows written, and
// that is the price of a second node being able to see them.
//
// **AND SINCE 2026-09-29 (#351) RULE 2 IS NOT A CLUSTER RULE.** It holds in
// every process whose store is a database (`persistence.answersAfterCommit()`),
// one node or many, and a commit that FAILS is answered 503 with Retry-After
// in place of the success — never the 2xx the handler wrote. A worker on
// testidp answered ~600 SCIM deletes 204 while their write was deferred
// (STS-STORE-0002), exited on a lost origin before the retry, and the people
// came back from the database; a response sent before its commit is an
// acknowledgement the process can lose, whatever the node count. Rule 1 —
// catching up with other nodes — is still active-active only, because only
// there does another node write. The same rule reaches an LDAP operation
// through `answerAfterCommit()` below, which `ldap/ldap_server.js` wraps
// every handler in at registration.
//
// **WHAT IT DOES NOT DO.** It does not make two CONCURRENT requests
// serialisable: two redemptions of one code racing on two nodes both see the
// code. That is `cluster_claims.js`'s job. This is what makes a SEQUENTIAL flow
// — mint here, use there — behave as it does on one node.
//
// A LIBRARY with a middleware, installed by `common/app.js` directly below the
// request pool's, so it runs in whichever process SERVES the request and never
// in a front process that only proxies it. `persistence.js` is required lazily:
// app.js is #2 in the require order and must not pull the store module ahead of
// #4a.
// ===========================================================================

const http2 = require('http2');
const bunyan = require('bunyan');
const config = require('../common/config');
const errorCodes = require('../common/error_codes');
const capabilities = require('./cluster_capabilities');
// A LEAF: where a dispatched request's time goes (#820).
const requestPhases = require('../common/request_phases');
const workerThreads = require('worker_threads');
const asyncHooks = require('async_hooks');
const HttpStatus = require('../common/http_status');

const log = bunyan.createLogger({ name: 'sts-cluster-barrier' });
config.registerLogger(log);

// The next barrier NOT YET STARTED, which every request arriving before it
// starts may share. See rule 1.
let pending = null;

// Counters for /admin/cluster.
// The write position a request arrived at, on its response.
const ARRIVAL = Symbol('sts.clusterBarrier.arrival');
// A barrier this request has already been through, on the request: the realm
// middleware runs one for a path naming a realm not yet here (common/app.js).
const SYNCED = Symbol('sts.clusterBarrier.synced');

const stats = { requests: 0, caughtUp: 0, gaveUp: 0, heldForCommit: 0,
                answeredUnheld: 0, commitFailures: 0, totalWaitMs: 0,
                totalHoldMs: 0, refusedForCommit: 0, heldForBacklog: 0,
                ldapHeldForCommit: 0, ldapRefusedForCommit: 0,
                checkRefusals: 0 };
// The units this barrier decided (#1590 P1). Apart from `stats`, whose
// members `/admin-api/cluster`'s model lists closed; read by a test.
const unitCounts = { rolledBack: 0, refused: 0, closedUnanswered: 0 };

// ---------------------------------------------------------------------------
// WHAT A REFUSED COMMIT IS ANSWERED WITH (#351).
//
// 503 and `Retry-After`: RFC 9110 section 15.6.4 — "temporarily unable to
// handle the request … likely to be alleviated after some delay" — which is
// exactly a store that refused one transaction. RETRY_AFTER_S is the pool's
// own connection wait (`persistence_postgres.js`, `connectionTimeoutMillis`),
// the shortest time in which a starved pool can be expected to have a
// connection again; the store's own retry of the write starts sooner.
//
// **THE HANDLER'S RESPONSE IS DISCARDED WHOLE**: its body, its `Location`,
// its `Set-Cookie`, its `Content-*` — a redirect to a page that assumes the
// write, or a session cookie for a session the store does not hold, is a
// success by another name. What survives is the headers every response
// carries for its own safety (the CSP and its companions, HSTS, CORS so a
// page's script can read the 503 at all). The body is RFC 6749's
// `temporarily_unavailable`, the one error code a family here already
// defines for this condition, and harmless to every other client; it names
// no error code — codes are recorded, never sent.
//
// **A RESPONSE WHOSE HEADERS ALREADY LEFT CANNOT BE TURNED INTO A 503**: a
// handler that streamed (`res.write()`) or called `writeHead()` itself. Four
// routes write, and none of them writes to the store; for one that ever
// does, the connection is DESTROYED rather than completed, so the client
// sees a failed exchange and never a finished success.
// ---------------------------------------------------------------------------
const ClusterProperties = require('./properties');
const RETRY_AFTER_S = ClusterProperties.RETRY_AFTER_S;
const SLOW_PASS_MS = ClusterProperties.SLOW_PASS_MS;
const KEPT_ON_REFUSAL = /^(content-security-policy|x-content-type-options|x-frame-options|referrer-policy|strict-transport-security|access-control-.*|vary|cross-origin-.*|permissions-policy)$/i;
const REFUSED_BODY = JSON.stringify({
  error: 'temporarily_unavailable',
  error_description: 'The change could not be committed to the store. ' +
    'Nothing was confirmed; try again.'
});
// The call log's hook, per response: `common/app.js` records the refusal as
// the row the operator reads, because the row it recorded a moment earlier
// carried the handler's status.
const ON_REFUSED = Symbol('sts.clusterBarrier.onRefused');
// A VALUE THE STORE DROPPED (#1590's smaller option, rcbj's decision of
// 2026-12-01) is a PERMANENT failure: answered 500 with no `Retry-After`,
// because a client that resent the same change would find it already in
// this process's memory and be told 200 while the store holds nothing. 500
// rather than a 4xx: the value is one this service accepted and then could
// not store, which is the service's failure to report, not the client's.
const LOST_BODY = JSON.stringify({
  error: 'server_error',
  error_description: 'The change could not be stored, and it will not be ' +
    'by retrying it. Nothing was confirmed.'
});
// The record of the keys this request wrote (persistence/write_scope.js),
// on the response, made where the request enters the barrier.
const WRITES = Symbol('sts.clusterBarrier.writes');
const writeScope = require('../persistence/write_scope');

// ---------------------------------------------------------------------------
// ONE OPERATION IS ONE UNIT (ASVS 5.0.0 2.3.3, #1590 P1; rcbj's Q1).
//
// The record above becomes a UNIT (`persistence/write_scope.js`) in EVERY
// mode, not only where rule 2 holds, and the barrier decides it when the
// answer is handed over:
//
// * **It is ROLLED BACK** when the operation failed: an exception or a
//   `next(err)` that reached an error handler (`noteFailure()`, from
//   `common/app.js`'s body handler and the marker `failureMarker()` the
//   composition root installs after every route), any 5xx answer, an LDAP
//   result in `LDAP_FAILURES`, a KDC `KRB_ERR_GENERIC`. Every key it wrote
//   goes back, in memory; the answer is the handler's own.
// * **It COMMITS** on a success or a deliberate refusal: a 4xx whose
//   handler wrote (a lockout counter, a consumed one-time code) is a
//   business outcome.
// * **It may not commit before a unit it wrote on top of has** (rcbj's
//   Q3). The answer waits, at most `persistence.unitDependencyWaitMs`; if
//   that unit was rolled back, or the wait runs out, or the write closed a
//   cycle, this one is rolled back too and answered 503 with Retry-After
//   (STS-STORE-0194, -0195, -0196): RFC 9110's "temporarily unable",
//   which a retry from the restored state cures.
//
// Where rule 2 holds, the unit ends after the commit it was held for: a
// value the store dropped rolls it back (the flush already put its keys
// back), and a transient failure keeps it, as #351 does, until #1590 P4.
// `persistence.atomicUnits` off (rcbj's Q9) is #2454: a record only where
// rule 2 holds, and nothing decided here.
// ---------------------------------------------------------------------------
const UNIT = Symbol('sts.clusterBarrier.unit');
// Why an operation failed, set by an error handler on its response.
const FAILED = Symbol('sts.clusterBarrier.failed');
// A 5xx the PROTOCOL requires for a refusal (a SOAP Sender fault): what the
// operation wrote about the refusal commits, as a 4xx's does.
const REFUSAL = Symbol('sts.clusterBarrier.refusal');
// Set once the answer was handed over, so a `close` does not end the unit.
const ANSWERED = Symbol('sts.clusterBarrier.answered');
// The LDAP results that are a FAILURE of the operation rather than its
// answer (RFC 4511 section 4.1.9): operationsError, busy, unavailable and
// other. A refusal the operation chose — noSuchObject, invalidCredentials,
// insufficientAccessRights, unwillingToPerform — commits, as a 4xx does.
const LDAP_FAILURES = [1, 51, 52, 80];

// ---------------------------------------------------------------------------
// A CHECK THAT RIDES ON THE RESPONSE'S OWN COMMIT (#884's review,
// 2026-11-13).
//
// A library that wrote a row whose fate only the commit can tell — an
// access-token status index published under a block claim's fence lock,
// which the flush drops when the lock is gone — had to wait for that
// commit itself before it could hand its answer on, and that was a commit
// of its own, before the response's: two synchronous commits for a
// refresh, where #886 had made it one. `deferUntilCommitted(check)` hands
// the check to the response this code is running for instead. The held
// `end()` below waits for the response's commit as it always did, then
// runs every check, and a check that answers a reason refuses the
// response 503 exactly as a failed commit does (STS-CLUSTER-0166): the
// handler's body, with the token in it, is discarded, so nothing the check
// could not vouch for leaves.
//
// The response is found through an AsyncLocalStorage entered by the
// middleware, because the caller is several modules below the handler and
// a response object threaded down to it would change every signature on
// the way. Where there is none — not a request, rule 2 not in force, a
// response already ended — `deferUntilCommitted()` answers false and the
// caller waits for its commit itself, as before. A check runs ONCE: the
// held end runs it, or the response's `close` does when `end()` never ran,
// so a hold the check releases is never left behind.
// ---------------------------------------------------------------------------
const heldResponse = new asyncHooks.AsyncLocalStorage();
const CHECKS = Symbol('sts.clusterBarrier.checks');
// Set once the held `end()` has taken the checks; a later one is refused.
const CHECKS_TAKEN = Symbol('sts.clusterBarrier.checksTaken');

// Methods that change something, by RFC 9110 section 9.2.1's definition of
// safe. A request with one of them is held while a refused write is still
// waiting for its retry (`persistence.commitBacklog()`), even when it wrote
// nothing itself.
const UNSAFE_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];

function persistence() {
  log.debug("Entering persistence().");
  log.debug("Leaving persistence().");
  return require('../persistence/persistence');
}

function active() {
  log.debug("Entering active().");
  const cluster = require('./cluster');
  log.debug("Leaving active().");
  return cluster.isActiveActive() && cluster.enabled();
}

// Whether rule 2 applies in this process: active-active, or a store that a
// writing response waits for (#351).
function holds() {
  log.debug("Entering holds().");
  const store = persistence();
  const answer = active() ||
    (typeof store.answersAfterCommit === 'function' &&
     !!store.answersAfterCommit());
  log.debug("Leaving holds(). " + answer);
  return answer;
}

// The log line of an answer refused because an entry it changed had been
// deleted by another process (#3327).
function logReplaced(what, replaced, answer) {
  log.debug("Entering logReplaced().");
  stats.commitFailures += 1;
  log.warn(errorCodes.tag('STS-STORE-0216') + 'persistence: ' + what +
           ' made ' + replaced.join('; ') + '; it is answered ' + answer +
           ' instead of its result, and may be sent again.');
  log.debug("Leaving logReplaced().");
}

// The failures among a commit's answers.
function failuresOf(results) {
  log.debug("Entering failuresOf().");
  log.debug("Leaving failuresOf().");
  return (results || []).filter(function (one) {
    return one && one.error;
  });
}

// The commit a held answer waits for, as a promise of `{ failed, lost }` —
// the failures' texts, and what the store's isolation of a value it can never
// hold DROPPED of this work's writes (ASVS 5.0.0 2.3.3, #1590's smaller
// option; `persistence.commitThrough()`) — never a rejection. `now` is the
// position to commit through, or null for a
// persistence module without positions (a test double). `arrival`, where the
// caller has it, is the position when the work arrived: a minted save taken
// at or below it holds nothing this work wrote and is not waited for, while
// one taken after it is, even when a later save covers `now` (#1923).
function commitFailures(store, now, arrival, writes) {
  log.debug("Entering commitFailures().");
  const committing = now
    ? Promise.resolve().then(function () {
      return store.commitThrough(now, arrival || null, writes || null);
    })
    : Promise.all([
      Promise.resolve().then(function () { return store.flush(); }),
      Promise.resolve().then(function () { return store.flushMinted(); })
    ]);
  log.debug("Leaving commitFailures().");
  return committing.then(function (results) {
    const lost = [];
    const replaced = [];
    (results || []).forEach(function (one) {
      Array.prototype.push.apply(replaced, (one && one.replaced) || []);
      ((one && one.lost) || []).forEach(function (what) {
        if (lost.indexOf(what) < 0) {
          lost.push(String(what));
        }
      });
    });
    return {
      failed: failuresOf(results).map(function (one) {
        return String(one.error);
      }),
      lost: lost,
      replaced: replaced
    };
  }, function (e) {
    log.debug("Caught in commitFailures(): " + ((e && e.message) || e));
    return { failed: [String((e && e.message) || e)], lost: [],
             replaced: [] };
  });
}

/**
 * Answers a held response with 503 in place of what its handler wrote, or
 * destroys it when its headers have already gone.
 *
 * @param res - the response
 * @param end - the response's own `end()`
 * @param code - the code to mark; STS-STORE-0066 when omitted, and
 *   STS-STORE-0183 answers the PERMANENT refusal (500, no Retry-After)
 * @returns the response
 */
function refuseForCommit(res, end, code) {
  log.debug("Entering refuseForCommit().");
  const permanent = code === 'STS-STORE-0183';
  errorCodes.mark(res, code || 'STS-STORE-0066');
  stats.refusedForCommit += 1;
  if (res.headersSent) {
    log.debug("Leaving refuseForCommit(). Headers gone; destroyed.");
    res.destroy();
    return res;
  }
  res.getHeaderNames().forEach(function (name) {
    if (!KEPT_ON_REFUSAL.test(name)) {
      res.removeHeader(name);
    }
  });
  res.statusCode = permanent ? HttpStatus.INTERNAL_SERVER_ERROR :
    HttpStatus.SERVICE_UNAVAILABLE;
  // HTTP/2 has no reason phrase (RFC 9113 section 8.3.2), and node warns on
  // every response that sets one (#407); HTTP/1.1 gets it as before.
  if (!(res instanceof http2.Http2ServerResponse)) {
    res.statusMessage = permanent ? 'Internal Server Error'
                                  : 'Service Unavailable';
  }
  if (!permanent) {
    res.setHeader('Retry-After', String(RETRY_AFTER_S));
  }
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  const hook = res[ON_REFUSED];
  if (typeof hook === 'function') {
    try {
      hook();
    } catch (e) {
      // The row is the operator's; the refusal is the client's, and a row
      // that could not be written must not cost the client its answer. The
      // log line above carries the code either way.
      log.debug("Caught in refuseForCommit(): " + ((e && e.message) || e));
    }
  }
  const head = res.req && res.req.method === 'HEAD';
  const body = permanent ? LOST_BODY : REFUSED_BODY;
  res.setHeader('Content-Length', head ? '0'
    : String(Buffer.byteLength(body)));
  log.debug("Leaving refuseForCommit().");
  return head ? end.call(res) : end.call(res, body);
}

/**
 * Installs the call log's hook for a refused commit on one response: it is
 * called after the status is 503 and the code is marked, so the row it
 * records says what the client was answered.
 *
 * @param res - the response
 * @param fn - the hook
 */
function onCommitRefused(res, fn) {
  log.debug("Entering onCommitRefused().");
  if (res && typeof fn === 'function') {
    res[ON_REFUSED] = fn;
  }
  log.debug("Leaving onCommitRefused().");
}

// ---------------------------------------------------------------------------
// WHAT A REQUEST'S PASS THROUGH RULE 1 WAS, SAID ON THE LOG (#2101).
//
// Seen once in the cluster mode: a sign-in finished on node A, and 36 ms
// later node B read the session as the arrival it had been
// (STS-AUTHN-0346). The two nodes' logs could not say whether B's barrier
// was met by a pull that should have carried A's change, by one that could
// not have, or by none at all — the pass was not logged. rcbj, 2026-12-19:
// keep #2101 open and log it, so the next occurrence leaves evidence.
//
// So every pass is recorded on its request (`req[PASS]`) and said:
//
//   * at DEBUG for every pass, guarded, beside
//     `persistence_replication.js`'s per-row "applied seq" line, so a run at
//     STS_LOG_LEVEL=debug shows which rows each pull applied;
//   * at INFO only for what is rare and is the evidence: a pass that waited
//     SLOW_PASS_MS or more, one met by a pull that STARTED BEFORE the
//     request arrived (rule 1 says that cannot happen), and one met with no
//     pull because the store does not coordinate;
//   * on the WARN a pass that gave up already wrote (STS-CLUSTER-0018);
//   * and by `describePass()` on any refusal that wants to say what the
//     barrier did for its request — STS-AUTHN-0346 first.
//
// Nothing here decides anything, and nothing a client sent is logged: the
// node and thread, the pool's ticket NUMBER, pull numbers, instants,
// change-log positions. A key is said only as `keyTag()`, a digest.
// ---------------------------------------------------------------------------
const PASS = Symbol('sts.clusterBarrier.pass');
// AT MOST ONE INFO LINE PER OUTCOME PER SECOND, the rest counted onto the
// next (`request_pool.js`'s barrier timeouts do the same): a burst of rows
// being applied makes every waiting request slow at once, and one line with
// a count says that. A refusal's own line carries its request's pass
// whatever was dropped here (`describePass()`).
const PASS_LINE_EVERY_MS = ClusterProperties.PASS_LINE_EVERY_MS;
const passLines = { quiet: { until: 0, dropped: 0 },
                    early: { until: 0, dropped: 0 },
                    waited: { until: 0, dropped: 0 } };

// Says an info line for one outcome, or counts it toward the next.
function passLine(outcome, text) {
  log.debug("Entering passLine().");
  const slot = passLines[outcome];
  const now = Date.now();
  if (now < slot.until) {
    slot.dropped += 1;
    log.debug("Leaving passLine(). Counted.");
    return;
  }
  const dropped = slot.dropped;
  slot.until = now + PASS_LINE_EVERY_MS;
  slot.dropped = 0;
  log.info(text + (dropped ? ' (' + dropped + ' more like it in the ' +
                   'last second not logged)' : ''));
  log.debug("Leaving passLine().");
}

/**
 * A short digest standing for a store key or a session id on a log line,
 * so two lines can be matched without either holding the value (#2101).
 *
 * @param value - the key
 * @returns `#` and twelve characters of the value's base64url SHA-256
 */
function keyTag(value) {
  log.debug("Entering keyTag().");
  const digest = require('../common/crypto')
    .credentialDigest(String(value === undefined || value === null
      ? '' : value));
  log.debug("Leaving keyTag().");
  return '#' + digest.slice(0, 12);
}

// The node and the thread, for every line below: a node's front process
// and each of its request workers pull the change log for themselves.
function nodeLabel() {
  log.debug("Entering nodeLabel().");
  const cluster = require('./cluster');
  const id = typeof cluster.nodeId === 'function'
    ? String(cluster.nodeId() || '') : '';
  log.debug("Leaving nodeLabel().");
  return 'node ' + (id || '(none)') + ' ' +
    (workerThreads.isMainThread ? 'front'
      : 'worker thread ' + workerThreads.threadId);
}

// Where this process's copy of the change log stands NOW.
function appliedNow() {
  log.debug("Entering appliedNow().");
  const store = persistence();
  let status = null;
  try {
    status = typeof store.replicationStatus === 'function'
      ? store.replicationStatus() : null;
  } catch (e) {
    // A line about the barrier must not fail the request it describes;
    // the position is then said to be unknown.
    log.debug("Caught in appliedNow(): " + ((e && e.message) || e));
  }
  log.debug("Leaving appliedNow().");
  if (!status) {
    return 'position unknown';
  }
  return 'applied ' + status.appliedSeq + ' of ' + status.highestSeq +
    ', ' + status.holes + ' hole(s), coordinating ' + status.coordinating;
}

// The pool's ticket this request was dispatched under, or why there is
// none: the front's own read barrier is per node, and names no other
// node's write.
function poolTicketText(req) {
  log.debug("Entering poolTicketText().");
  const ticket = req && req.stsPoolTicket;
  log.debug("Leaving poolTicketText().");
  if (ticket) {
    return 'pool ticket ' + ticket;
  }
  return workerThreads.isMainThread ? 'pool ticket none (not dispatched)'
    : 'pool ticket none';
}

// One pass, as the words every line below uses.
function passText(pass) {
  log.debug("Entering passText().");
  const startedAfter = pass.byPullStartedAt
    ? (pass.byPullStartedAt - pass.arrivedAt) + ' ms after the request ' +
      'reached the barrier'
    : 'at no recorded instant';
  log.debug("Leaving passText().");
  return 'waited ' + pass.waitedMs + ' ms' +
    (pass.shared ? ' (the pull was the realm middleware\'s)' : '') +
    '; needed a pull above #' + pass.needPull + ', met by #' + pass.byPull +
    ' started ' + startedAfter + '; caughtUp ' + pass.caughtUp +
    ', coordinating ' + pass.coordinating + '; applied ' + pass.applied +
    ' of ' + pass.target + ' at the pass';
}

/**
 * Records a request's pass through rule 1 and says it on the log: every
 * pass at debug, a rare one at info (#2101).
 *
 * @param req - the request
 * @param began - when it reached the barrier, ms since the epoch
 * @param answer - the pull's answer (`syncNow()`'s, or a give-up)
 * @param shared - true when the realm middleware's pull was taken
 * @returns the record
 */
function notePass(req, began, answer, shared) {
  log.debug("Entering notePass().");
  const a = answer || {};
  const pass = {
    arrivedAt: began,
    waitedMs: Date.now() - began,
    shared: !!shared,
    caughtUp: !!a.caughtUp,
    coordinating: a.coordinating !== false,
    needPull: a.needPull === undefined ? '?' : a.needPull,
    byPull: a.byPull === undefined ? '?' : a.byPull,
    byPullStartedAt: Number(a.byPullStartedAt) || 0,
    askedAt: Number(a.askedAt) || 0,
    applied: a.applied === undefined ? '?' : a.applied,
    target: a.target === undefined ? '?' : a.target
  };
  if (req) {
    req[PASS] = pass;
  }
  // RULE 1 SAYS THIS CANNOT HAPPEN: a pull that met the barrier started
  // after the barrier was asked. A pull the realm middleware asked for was
  // asked before this middleware ran, so its own asking is the bound.
  const bound = pass.shared ? pass.askedAt : pass.arrivedAt;
  const early = pass.caughtUp && pass.byPullStartedAt > 0 && bound > 0 &&
    pass.byPullStartedAt < bound;
  const what = req ? req.method + ' ' +
    require('../common/audit').requestPath(req) : 'an operation';
  if (!pass.coordinating) {
    passLine('quiet', 'cluster barrier pass: ' + what + ' on ' +
             nodeLabel() + ', ' + poolTicketText(req) + ', was served ' +
             'with no pull: the store does not coordinate (' +
             passText(pass) + ').');
  } else if (early) {
    passLine('early', 'cluster barrier pass: ' + what + ' on ' +
             nodeLabel() + ', ' + poolTicketText(req) + ', was met by a ' +
             'pull that started before it arrived (' + passText(pass) +
             ').');
  } else if (pass.caughtUp && pass.waitedMs >= SLOW_PASS_MS) {
    passLine('waited', 'cluster barrier pass: ' + what + ' on ' +
             nodeLabel() + ', ' + poolTicketText(req) + ', waited (' +
             passText(pass) + ').');
  } else if (log.debug()) {
    log.debug('cluster barrier pass: ' + what + ' on ' + nodeLabel() +
              ', ' + poolTicketText(req) + ' (' + passText(pass) + ').');
  }
  log.debug("Leaving notePass().");
  return pass;
}

/**
 * Says what the barrier did for a request, for a refusal's log line that
 * wants to tell "the change never reached this node" from "the barrier
 * passed too early" from "no barrier ran" (#2101): the node and thread, the
 * pool's ticket, the request's pass or why there was none, and where this
 * process's copy of the change log stands now.
 *
 * @param req - the request
 * @returns the words, beginning `cluster barrier:`
 */
function describePass(req) {
  log.debug("Entering describePass().");
  const pass = req ? req[PASS] : null;
  const head = 'cluster barrier: ' + nodeLabel() + ', ' +
    poolTicketText(req) + '; ';
  let body = '';
  if (pass) {
    body = passText(pass) + ', ' + (Date.now() - pass.arrivedAt) +
      ' ms ago';
  } else if (!active()) {
    body = 'no pass: rule 1 does not run here (not active-active)';
  } else {
    body = 'no pass recorded on this request';
  }
  log.debug("Leaving describePass().");
  return head + body + '; now ' + appliedNow();
}

/**
 * Forgets which pass outcomes were said in the last second (#2101), so a
 * test can drive each outcome to its line in turn.
 */
function resetPassLines() {
  log.debug("Entering resetPassLines().");
  Object.keys(passLines).forEach(function (outcome) {
    passLines[outcome].until = 0;
    passLines[outcome].dropped = 0;
  });
  log.debug("Leaving resetPassLines().");
}

/**
 * The record of a request's pass through rule 1, or null (#2101). For a
 * test, and for a caller that wants the fields rather than the words.
 *
 * @param req - the request
 * @returns the record
 */
function passOf(req) {
  log.debug("Entering passOf().");
  log.debug("Leaving passOf().");
  return (req && req[PASS]) || null;
}

// One barrier for every request that arrived before it started.
/**
 * Pulls the change log until this process has applied everything committed
 * before the call; every caller arriving before the pull starts shares it.
 *
 * @returns a promise of the `syncNow()` answer, or `{ caughtUp: false,
 *   error }`; it never rejects
 */
function syncShared() {
  log.debug("Entering syncShared().");
  if (pending && !pending.started) {
    log.debug("Leaving syncShared(). Sharing one not yet started.");
    return pending.promise;
  }
  const next = { started: false, promise: null };
  next.promise = new Promise(function (resolve) {
    setImmediate(function () {
      next.started = true;
      if (pending === next) {
        pending = null;
      }
      Promise.resolve().then(function () {
        return persistence().syncNow();
      }).then(resolve, function (e) {
        log.debug("Caught in syncShared(): " + ((e && e.message) || e));
        resolve({ caughtUp: false, error: (e && e.message) || String(e) });
      });
    });
  });
  pending = next;
  log.debug("Leaving syncShared(). A new barrier.");
  return next.promise;
}

// ---------------------------------------------------------------------------
// RULE 2: hold `res.end()` until THIS REQUEST'S writes commit.
//
// **IT HELD FOR ANY WRITE THE PROCESS HAD PENDING, AND THAT WAS NEARLY EVERY
// REQUEST (2026-09-14).** The test was `pendingWrites()` — a dirty bit, a
// journal, a flush timer or a flush in flight, anywhere in the process — and
// the call log records each request's statistics and audit row from its
// `finish` event, AFTER the response, so the flush they schedule was still in
// flight when the NEXT request answered. Measured on one active-active node:
// 1,705 of 1,706 requests held, a discovery document that answers in 1ms
// taking 23ms to 66ms, each waiting for the previous request's audit ring.
//
// So a request reads the store's write position when it arrives and again
// when it answers. Unchanged: nothing was written while it was handled, and it
// is answered at once. Moved: it is held until everything up to the second
// reading has committed — `persistence.commitThrough()`, which waits for the
// one flush in flight that covers it rather than whatever is queued behind.
// The position is process-wide, so a request that merely overlapped another's
// write waits for that too: conservative, never wrong, and cheap when the
// write is already in the flush.
//
// A persistence module without positions (a test double) gets the old rule.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// THE CALL LOG'S OWN ROWS (2026-09-14, #46).
//
// `common/app.js` records every call — a statistics tally and an audit row —
// in `end()`, just before this module's `end()` runs, and tells this module
// where the store's write position was before it did (`callLogStarts`) and
// whether the row it recorded is a REFUSAL (`callLogRecorded`). The barrier
// then asks two questions rather than one:
//
//   * DID THE REQUEST WRITE, the call log apart? Held, and its call-log rows
//     ride the same commit at no extra cost — they are in the journal the
//     flush takes.
//   * IF NOT, IS ITS ROW A REFUSAL? Held for that row's commit, so a refusal
//     answered by node A is in the audit log node B serves next: the
//     `admin_api` job's refused `POST /healthcheck`, read back from the other
//     node, which failed when the row was recorded after the response.
//
// **A SUCCESSFUL CALL THAT WROTE NOTHING ELSE IS NOT HELD FOR ITS ROW**, and
// that is the cost argument. Nearly every request has an audit row, so holding
// for it would make every read in the service pay a transaction — measured,
// that was the difference between a discovery document at 3ms and at 23-66ms
// on active-active nodes, and a read at 7ms and at 65ms. The row still commits
// within one flush and still reaches every node's next pull, and the counters
// beside it were never waited for (see the driver's latestBlockingChangeSeq
// note on 224 barrier timeouts). What a success row does not get is rule 2's
// promise, and it is the one row nobody acts on: a refusal is the row a person
// or a job goes to the other node to find.
// ---------------------------------------------------------------------------
const CALL_LOG = Symbol('sts.clusterBarrier.callLog');

/**
 * Records the store's write position before `common/app.js` writes the call
 * log's rows, so those rows can be told apart from the request's own writes.
 *
 * @param res - the response, if this barrier holds it
 */
function callLogStarts(res) {
  log.debug("Entering callLogStarts().");
  if (!res || !res[ARRIVAL]) {
    log.debug("Leaving callLogStarts(). Not held by this barrier.");
    return;
  }
  const store = persistence();
  res[CALL_LOG] = { before: store.writeGeneration(), mustCommit: false };
  log.debug("Leaving callLogStarts().");
}

/**
 * Says whether the call-log row just recorded is a refusal, which holds the
 * response for that row's commit.
 *
 * @param res - the response
 * @param refused - true for a refusal
 */
function callLogRecorded(res, refused) {
  log.debug("Entering callLogRecorded().");
  if (res && res[CALL_LOG]) {
    res[CALL_LOG].mustCommit = !!refused;
  }
  log.debug("Leaving callLogRecorded().");
}

// ---------------------------------------------------------------------------
// A DECISION COUNTED IS NOT A WRITE (2026-09-15, #46).
//
// The minted position less the keys journalled into a store declared
// `observation: true` — `xacml_monitor.js`'s counters, which the access PEP
// moves on every console, portal and `/admin-api` request. Those rows are
// journalled and flushed so every node's monitor adds up (they were not, and
// the suite's `cluster` mode read two totals for one service), but a request
// whose only row is a tally is answered at once, exactly as the call log's
// success row is: rcbj's decision 6. A request that wrote anything else is held
// and `commitThrough(now)` below takes its tallies in the same commit, because
// `now` is the whole position. The count is process-wide, like the position:
// two overlapping requests can only make this hold MORE, never less.
// ---------------------------------------------------------------------------
function mintedWrites(position) {
  log.debug("Entering mintedWrites().");
  log.debug("Leaving mintedWrites().");
  return (Number(position.minted) || 0) - (Number(position.observed) || 0);
}

// The front's question about this request (#820): when it reached the
// middleware, and how long the loop had been blocked by then.
const PHASES_STAMP = Symbol('sts.requestPhases');

/**
 * Notes when a dispatched request reached this middleware, when the front
 * asked where its time goes (#820). Only in a request worker: the front
 * takes the question off what a client sent, and a process answering by
 * itself has no front to tell.
 *
 * @param req - the request
 * @param res - its response, which `holdUntilCommitted()` reports on
 */
// Hot path: every request. No Entering/Leaving pair.
function stampPhases(req, res) {
  if (!workerThreads.isMainThread && req && req.headers &&
      req.headers[requestPhases.ASK_HEADER]) {
    res[PHASES_STAMP] = { at: Date.now(),
                          blocked: requestPhases.blockedTotal() };
  }
}

// Puts the worker's half of a dispatched request's phases on its answer,
// when the front asked: the handler's time, the hold for its commit, the
// time the loop was blocked in synchronous store reads meanwhile, and the
// instant this middleware started (#887), so the front can tell a socket
// wait from a loop wait.
// Hot path: every dispatched response. No Entering/Leaving pair.
function reportPhases(res, handledAt) {
  const stamp = res[PHASES_STAMP];
  if (!stamp || res.headersSent) {
    return;
  }
  const now = Date.now();
  res.setHeader(requestPhases.PHASES_HEADER,
                requestPhases.encode(handledAt - stamp.at, now - handledAt,
                                     requestPhases.blockedTotal() -
                                       stamp.blocked, stamp.at));
}

/**
 * Hands a check to the response this code is running for, to be run after
 * that response's commit and before it is sent. The check is called once,
 * with `{ committed }` (false when the response's own commit failed or the
 * response closed unsent), and answers a promise of '' or null to let the
 * response go, or a reason to refuse it 503 (STS-CLUSTER-0166).
 *
 * @param {(state: { committed: boolean }) => Promise<string | null>} check
 * @returns {boolean} true when a held response took it; false when the
 *   caller must settle what it wrote itself
 */
function deferUntilCommitted(check) {
  log.debug("Entering deferUntilCommitted().");
  /** @type {any} */
  const res = heldResponse.getStore();
  if (!res || typeof check !== 'function' || res[CHECKS_TAKEN] ||
      res.writableEnded || res.headersSent) {
    log.debug("Leaving deferUntilCommitted(). No held response.");
    return false;
  }
  /** @type {Promise<string> | null} */
  let ran = null;
  /** @param {{ committed: boolean }} state */
  const once = function (state) {
    log.debug("Entering once().");
    if (!ran) {
      ran = Promise.resolve().then(function () {
        return check(state);
      }).then(function (reason) {
        return reason ? String(reason) : '';
      }, function (e) {
        log.debug("Caught in deferUntilCommitted(): " +
                  ((e && e.message) || e));
        // A check that throws vouches for nothing: refuse.
        return String((e && e.message) || e || 'the check failed');
      });
    }
    log.debug("Leaving once().");
    return ran;
  };
  if (!res[CHECKS]) {
    res[CHECKS] = [];
    // A response that closes without its held end running (the client
    // went away before the handler answered) still runs its checks, for
    // what they release; there is nobody to refuse.
    res.once('close', function () {
      if (!res[CHECKS_TAKEN]) {
        res[CHECKS_TAKEN] = true;
        (res[CHECKS] || []).forEach(function (one) {
          one({ committed: false });
        });
      }
    });
  }
  res[CHECKS].push(once);
  log.debug("Leaving deferUntilCommitted(). Held.");
  return true;
}

/**
 * The checks deferred onto a response, run once; their reasons, '' left
 * out. Never rejects.
 *
 * @param {any} res - the response
 * @param {boolean} committed - whether the response's own commit held
 * @returns {Promise<string[]>} the refusals
 */
function runChecks(res, committed) {
  log.debug("Entering runChecks().");
  if (res[CHECKS_TAKEN] || !res[CHECKS] || !res[CHECKS].length) {
    res[CHECKS_TAKEN] = true;
    log.debug("Leaving runChecks(). None.");
    return Promise.resolve([]);
  }
  res[CHECKS_TAKEN] = true;
  const checks = res[CHECKS];
  log.debug("Leaving runChecks(). " + checks.length + ".");
  return Promise.all(checks.map(function (/** @type {any} */ one) {
    return one({ committed: committed });
  })).then(function (reasons) {
    return reasons.filter(function (reason) {
      return !!reason;
    });
  });
}

/**
 * Records that an operation failed: an error handler saw its exception or
 * its `next(err)`. Its unit is rolled back when the answer is handed over,
 * whatever status the answer carries (#1590 P1, rcbj's Q1).
 *
 * @param res - the response
 * @param err - what failed
 */
function noteFailure(res, err) {
  log.debug("Entering noteFailure().");
  if (res && !res[FAILED]) {
    res[FAILED] = 'it failed (' +
      String((err && (err.message || err.type)) || err || 'an error') + ')';
  }
  log.debug("Leaving noteFailure().");
}

/**
 * Records that a 5xx answer is a REFUSAL, not a failure (#1590 P1): a
 * protocol that answers a refusal with 500 (WS-Trust's SOAP Sender faults,
 * WS-Trust 1.4 section 11) commits what it wrote about it — the delegation
 * act, a failure count — as a 4xx would (rcbj's Q1). An exception or a
 * `next(err)` on the same response still makes it a failure.
 *
 * @param res - the response
 * @param why - what was refused, for the log
 */
function noteRefusal(res, why) {
  log.debug("Entering noteRefusal().");
  if (res) {
    res[REFUSAL] = String(why || 'a refusal');
  }
  log.debug("Leaving noteRefusal().");
}

/**
 * The error middleware the composition root installs after every route, so
 * an exception or a `next(err)` from any of them marks its response before
 * anything answers it. It answers nothing itself.
 *
 * @returns the middleware
 */
function failureMarker() {
  log.debug("Entering failureMarker().");
  log.debug("Leaving failureMarker().");
  return function markFailure(err, req, res, next) {
    log.debug("Entering markFailure().");
    noteFailure(res, err);
    log.debug("Leaving markFailure().");
    next(err);
  };
}

// Why an HTTP answer is a failure of its operation, or ''.
function failedAnswer(res) {
  log.debug("Entering failedAnswer().");
  const why = res[FAILED] ||
    (Number(res.statusCode) >= HttpStatus.INTERNAL_SERVER_ERROR && !res[REFUSAL]
      ? 'it was answered ' + res.statusCode : '');
  log.debug("Leaving failedAnswer(). " + (why ? 'Failed.' : 'Not failed.'));
  return why;
}

// What a unit is called in the log: the method and the path, no query.
function unitName(req) {
  log.debug("Entering unitName().");
  log.debug("Leaving unitName().");
  return req ? String(req.method || '') + ' ' +
    require('../common/audit').requestPath(req) : 'a request';
}

// Ends a unit and counts a rollback. Never throws.
function endUnit(u, outcome, why) {
  log.debug("Entering endUnit(). " + outcome);
  // Every door's answer, the LDAP's and the KDC's too: a unit closed for a
  // remote call it is not waiting for is not opened again behind it (#1590).
  writeScope.answered(u);
  let ended = { state: '', doom: null };
  try {
    ended = writeScope.end(u, outcome, why);
  } catch (e) {
    // A unit that cannot be ended is left as it is; the answer still goes.
    log.debug("Caught in endUnit(): " + ((e && e.message) || e));
  }
  if (ended.state === 'rolledBack' && outcome !== 'commit') {
    unitCounts.rolledBack += 1;
  }
  log.debug("Leaving endUnit(). " + ended.state);
  return ended;
}

// The log line of a unit refused because of another one.
function logUnitRefusal(u, doom, answer) {
  log.debug("Entering logUnitRefusal().");
  unitCounts.refused += 1;
  // error-code: none — the code is the doom's own, STS-STORE-0194, -0195
  // or -0196 from write_scope.js's DOOMS, tagged here.
  log.error(errorCodes.tag(doom.code) + 'persistence: ' + u.name +
            ' was rolled back because ' + doom.why + '; it is answered ' +
            answer + ' instead of its result, and a retry starts from the ' +
            'state before both. #1590.' +
            (doom.cause ? ' Cause: ' + doom.cause + '.' : ''));
  log.debug("Leaving logUnitRefusal().");
}

/**
 * Decides a request's unit when its answer is handed over (#1590 P1), then
 * calls `go()` to send it, or answers 503 itself.
 *
 * A failed answer rolls the unit back and goes. Otherwise the unit waits
 * for every unit it wrote on top of; doomed by one of them, it is rolled
 * back and refused 503 with Retry-After; aborted by its own operation, it
 * is rolled back and its answer goes. The commit itself is `go`'s to make:
 * after the store's commit where rule 2 holds, at once where it does not.
 *
 * @param res - the response
 * @param end - the response's own `end()`
 * @param go - sends the answer
 * @returns what `end()` returns to the handler
 */
function settleThen(res, end, go) {
  log.debug("Entering settleThen().");
  const u = res[UNIT];
  res[ANSWERED] = true;
  // Closed for a remote call it is not waiting for: not opened again.
  writeScope.answered(u);
  if (!u) {
    log.debug("Leaving settleThen(). No unit.");
    return go();
  }
  const failed = failedAnswer(res);
  if (failed) {
    endUnit(u, 'abort', failed);
    log.debug("Leaving settleThen(). Rolled back: " + failed);
    return go();
  }
  const decide = function (doom) {
    if (doom && doom.refuse) {
      endUnit(u, 'abort', doom.why);
      logUnitRefusal(u, doom, '503');
      refuseForCommit(res, end, doom.code);
      return res;
    }
    if (doom) {
      endUnit(u, 'abort', doom.why);
    }
    return go();
  };
  if (!writeScope.waiting(u)) {
    log.debug("Leaving settleThen(). Nothing to wait for.");
    return decide(writeScope.refusal(u));
  }
  writeScope.ready(u).then(decide).then(null, function (e) {
    // `go` is the barrier's own; a throw there is a bug, and the answer
    // it was sending is lost with the connection.
    log.debug("Caught in settleThen(): " + ((e && e.message) || e));
    if (!res.writableEnded) {
      res.destroy();
    }
  });
  log.debug("Leaving settleThen(). Waiting for the units it wrote on.");
  return res;
}

/**
 * Where rule 2 does not hold: the request's unit is decided when its
 * answer is handed over, and the answer goes at once unless it waits for a
 * unit it wrote on top of (#1590 P1).
 *
 * @param res - the response
 */
function settleOnEnd(res) {
  log.debug("Entering settleOnEnd().");
  const end = res.end;
  res.end = function () {
    log.debug("Entering the unit's end().");
    const args = arguments;
    res.end = end;
    log.debug("Leaving the unit's end().");
    return settleThen(res, end, function () {
      endUnit(res[UNIT], 'commit');
      return end.apply(res, args);
    });
  };
  log.debug("Leaving settleOnEnd().");
}

/**
 * A response that closes before its answer was handed over (the client
 * went away, and the handler never answered) ends its unit as committed,
 * which is what #2454 did with what it wrote: a unit left open would hold
 * its keys, and every operation that wrote one would wait for it and be
 * refused. What the handler writes after this is no operation's
 * (STS-STORE-0193).
 *
 * @param res - the response
 */
function endOnClose(res) {
  log.debug("Entering endOnClose().");
  if (!res || typeof res.once !== 'function') {
    // A response with no events (a test's stand-in) has no close to end
    // its unit on; its end decides it.
    log.debug("Leaving endOnClose(). Not an emitter.");
    return;
  }
  res.once('close', function () {
    const u = res[UNIT];
    writeScope.answered(u);
    if (u && !res[ANSWERED] && u.state === 'open') {
      unitCounts.closedUnanswered += 1;
      endUnit(u, 'commit');
    }
  });
  log.debug("Leaving endOnClose().");
}

/**
 * Wraps `res.end()` so that a response whose request wrote anything is sent
 * only once those writes have committed; one that wrote nothing is sent at
 * once, and one whose commit FAILED is answered 503 instead (#351).
 *
 * @param res - the response
 * @param arrival - the store's write position when the request arrived, or
 *   null for a persistence module without positions
 * @param req - the request, whose method decides whether a refused write
 *   still waiting for its retry holds it too; optional
 */
function holdUntilCommitted(res, arrival, req) {
  log.debug("Entering holdUntilCommitted().");
  const end = res.end;
  const method = String((req && req.method) || '').toUpperCase();
  res.end = function () {
    log.debug("Entering end().");
    const args = arguments;
    res.end = end;
    log.debug("Leaving end(). Deciding its unit.");
    return settleThen(res, end, function () {
      return answerHeld(args);
    });
  };
  // The answer once its unit may commit: held for the commit where it
  // wrote, and the unit ended by what the commit says.
  const answerHeld = function (args) {
    log.debug("Entering answerHeld().");
    const unit = res[UNIT] || null;
    const handledAt = Date.now();
    // ITS ROWS ARE RELEASED TO THE STORE NOW (#1590 P4a), before the
    // generation is read: the flush held them while the unit could still
    // be rolled back, and the wait below must cover them.
    writeScope.handOver(unit);
    const store = persistence();
    const positioned = arrival && typeof store.writeGeneration === 'function' &&
                       typeof store.commitThrough === 'function';
    const now = positioned ? store.writeGeneration() : null;
    const logged = positioned ? res[CALL_LOG] : null;
    // The position before the call log recorded, where it did: what moved
    // after it is the call log's own rows, held only for a refusal.
    const handled = logged ? logged.before : now;
    // A WRITING METHOD WHILE A REFUSED WRITE WAITS FOR ITS RETRY (#351) is
    // held for it: see `persistence.commitBacklog()`.
    const backlog = positioned && UNSAFE_METHODS.indexOf(method) >= 0 &&
      typeof store.commitBacklog === 'function' && !!store.commitBacklog();
    // A check deferred onto this response is a write whose fate the commit
    // decides, so it holds the response whatever the positions say.
    const checked = !!(res[CHECKS] && res[CHECKS].length);
    const wrote = checked || (positioned
      ? (handled.directory !== arrival.directory ||
         mintedWrites(handled) !== mintedWrites(arrival) ||
         (logged && logged.mustCommit) ||
         (typeof store.keysPending === 'function' && store.keysPending()) ||
         backlog)
      : store.pendingWrites());
    if (!wrote) {
      stats.answeredUnheld += 1;
      reportPhases(res, handledAt);
      endUnit(unit, 'commit');
      log.debug("Leaving answerHeld(). Nothing written while it was handled.");
      return end.apply(res, args);
    }
    const began = Date.now();
    stats.heldForCommit += 1;
    if (backlog) {
      stats.heldForBacklog += 1;
    }
    commitFailures(store, now, arrival, res[WRITES]).then(function (committed) {
      const failed = committed.failed;
      return runChecks(res, !failed.length && !committed.lost.length &&
                            !committed.replaced.length)
        .then(function (refusals) {
          return { failed: failed, lost: committed.lost,
                   replaced: committed.replaced, refusals: refusals };
        });
    }).then(function (outcome) {
      const failed = outcome.failed;
      stats.totalHoldMs += Date.now() - began;
      if (!failed.length && !outcome.lost.length &&
          !outcome.replaced.length && !outcome.refusals.length) {
        reportPhases(res, handledAt);
        endUnit(unit, 'commit');
        end.apply(res, args);
        return;
      }
      if (outcome.lost.length) {
        // The flush already put its keys back; what it wrote in an earlier
        // save goes back now (#1590 P1).
        endUnit(unit, 'abort', 'the store dropped a value it wrote');
        // ITS WRITE WAS DROPPED, NOT DELAYED (#1590's smaller option): the
        // store can never hold a value it wrote, the rest committed, and
        // nothing will retry it. Said with the request and what it lost,
        // and ahead of a transient failure beside it: retrying cannot bring
        // the dropped value back.
        const which = res.req ? res.req.method + ' ' +
          require('../common/audit').requestPath(res.req)
          : '';
        log.error(errorCodes.tag('STS-STORE-0183') + 'persistence: ' +
                  (which || 'a response') + ' wrote a value the store can ' +
                  'never hold, which was dropped (' +
                  outcome.lost.join('; ') + '); it is answered 500, ' +
                  'with no Retry-After, instead of its success. The value ' +
                  'stays in this process\'s memory and is not retried.');
        refuseForCommit(res, end, 'STS-STORE-0183');
        return;
      }
      if (outcome.replaced.length) {
        // What it changed was deleted by another process meanwhile (#3327),
        // so the change is nowhere. The rest it wrote goes back, and the
        // same request sent again meets what is there now.
        endUnit(unit, 'abort', 'an entry it changed is no longer there');
        logReplaced(res.req ? res.req.method + ' ' +
          String(res.req.originalUrl || res.req.url || '').split('?')[0]
          : 'a response', outcome.replaced, '503');
        refuseForCommit(res, end, 'STS-STORE-0216');
        return;
      }
      if (!failed.length) {
        stats.checkRefusals += 1;
        const what = res.req ? res.req.method + ' ' +
          require('../common/audit').requestPath(res.req)
          : '';
        log.error(errorCodes.tag('STS-CLUSTER-0166') + 'persistence: ' +
                  (what || 'a response') + ' committed, and a check it ' +
                  'carried refused it (' + outcome.refusals.join('; ') +
                  '); it is answered 503 instead of its success.');
        endUnit(unit, 'commit');
        refuseForCommit(res, end);
        return;
      }
      // A transient failure keeps the change in memory and retries it
      // (#351), so the unit stands until #1590 P4 makes it roll back.
      endUnit(unit, 'commit');
      stats.commitFailures += 1;
      const url = res.req ? res.req.method + ' ' +
        require('../common/audit').requestPath(res.req) : '';
      log.error(errorCodes.tag('STS-STORE-0066') + 'persistence: ' +
                (url || 'a response') + ' changed the store and the commit ' +
                'of that change failed (' + failed.join('; ') + '); it is ' +
                'answered 503 instead of its success. The change is still ' +
                'in memory and its write is retried.');
      refuseForCommit(res, end);
    });
    log.debug("Leaving answerHeld(). Held for the commit.");
    return res;
  };
  log.debug("Leaving holdUntilCommitted().");
}

// ---------------------------------------------------------------------------
// RULE 2 FOR AN LDAP OPERATION (2026-09-29, #351).
//
// `ldap/ldap_server.js` wraps every handler in this at registration, INSIDE
// what `LOCAL_HANDLERS` holds, so it runs wherever the handler runs — the
// process holding the socket, or the request worker the operation was
// dispatched to — and holds that process's writes, which are the ones the
// operation made.
//
// An LDAP response is `res.end()` and a handler's `next()`, and both are
// held: `end()` until the commit, and a `next()` the handler called after
// it until the result has gone, so the worker's `performOperation()` (which
// reads the outcome when `next()` is called) sees the held result and not an
// operation that "ended nothing". `req.stsAsyncOperation` says so, as the
// asynchronous bind does. A handler that never calls `next()` gets one call
// once the result has gone, which is ldapjs's no-op past the last handler.
//
// **A FAILED COMMIT IS `unavailable` (52), NOT `busy` (51).** RFC 4511
// section 4.1.9: busy is "too busy to perform the request"; unavailable is
// "a subsystem necessary to complete the operation is offline" — and the
// store that refused the transaction is exactly that subsystem, whatever
// refused it (a starved pool, a fence, a database that went away). A worker
// that dies mid-operation is already answered 52 (`ldap/CLAUDE.md`, *A
// rejection is a refusal and never a second attempt*), so a client sees one
// result code for "the change may not have landed". Both are transient to
// every LDAP client that retries; 52 is the one that is true.
//
// **READS ARE HELD ONLY FOR WHAT THEY CHANGED IN THE DIRECTORY OR THE KEYS**,
// never for the audit and counter rows a search or compare leaves: the HTTP
// call log's success row, which is not held either (see above), for the
// same cost argument — a transaction on every read. A bind is held for all
// it wrote: a sign-in's rows are the ones somebody goes looking for.
//
// **EVERY WAY AN OPERATION FINISHES ENDS ITS UNIT, ONCE** (2026-12-30): a
// result, a refusal through `next(err)`, a throw and a rejected promise. A
// refusal is decided by its result code as a result is (`LDAP_FAILURES`
// rolls back, any other keeps what it wrote, rcbj's Q1 on #1590), wherever
// the handler runs; a throw or a rejection rolls back. A client that goes
// away or abandons changes nothing here: the handler still finishes, and
// that ends it. `tests/ldap_unit_ends.js` holds each.
// ---------------------------------------------------------------------------
const LDAP_WRITES = ['add', 'del', 'delete', 'modify', 'modifyDN'];
const LDAP_READS = ['search', 'compare'];

/**
 * Wraps an LDAP handler so that its result is sent only once the writes it
 * made have committed, and an error made by `refusal` is sent instead when
 * that commit fails.
 *
 * @param operation - the operation's name (`add`, `search`, …)
 * @param handler - the ldapjs handler
 * @param refusal - builds the error sent in place of a result whose commit
 *   failed, from a message and whether the failure is PERMANENT (a value the
 *   store dropped, #1590: unwillingToPerform) rather than transient
 *   (unavailable), and the code to mark when it is not STS-STORE-0067 (an
 *   operation rolled back with another, #1590 P1)
 * @returns the wrapped handler
 */
function answerAfterCommit(operation, handler, refusal) {
  log.debug("Entering answerAfterCommit(). " + operation);
  const writing = LDAP_WRITES.indexOf(operation) >= 0;
  const reading = LDAP_READS.indexOf(operation) >= 0;
  log.debug("Leaving answerAfterCommit().");
  return function answeredAfterCommit(req, res, next) {
    log.debug("Entering answeredAfterCommit(). " + operation);
    const store = persistence();
    const units = writeScope.atomicUnits();
    const held = typeof store.answersAfterCommit === 'function' &&
      !!store.answersAfterCommit() &&
      typeof store.writeGeneration === 'function' &&
      typeof store.commitThrough === 'function';
    if (!held && !units) {
      log.debug("Leaving answeredAfterCommit(). Not held here.");
      return handler(req, res, next);
    }
    const arrival = held ? store.writeGeneration() : null;
    // ONE LDAP OPERATION IS ONE UNIT (#1590 P1), in every mode.
    const writes = units ? writeScope.begin('LDAP ' + operation, null)
      : writeScope.record();
    const unit = units ? writes : null;
    const end = res.end;
    let ended = false;
    let parked = false;
    let nextArgs = null;
    // What the handler refused with through `next(err)`, or null.
    let refusedWith = null;
    // Sends the result; once the result was parked, then the `next()` the
    // handler called after it, or one call where it never did. A refusal is
    // sent by its own `next(err)`, which makes the result of it.
    const send = function (args) {
      if (refusedWith) {
        return next.apply(null, refusedWith);
      }
      if (!parked) {
        return end.apply(res, args);
      }
      end.apply(res, args);
      next.apply(null, nextArgs || []);
      return undefined;
    };
    // Parks the result: the handler's `next()` waits for it, and a request
    // worker reads the outcome only when it comes (`stsAsyncOperation`).
    const park = function () {
      parked = true;
      req.stsAsyncOperation = true;
    };
    // The result once its unit may commit: at once where rule 2 does not
    // hold or nothing was written, after the commit where it was.
    const answer = function (args) {
      log.debug("Entering answer(). " + operation);
      if (!held) {
        endUnit(unit, 'commit');
        log.debug("Leaving answer(). Not held.");
        return send(args);
      }
      // Released to the store before the generation is read (#1590 P4a).
      writeScope.handOver(unit);
      const now = store.writeGeneration();
      const backlog = writing && typeof store.commitBacklog === 'function' &&
        !!store.commitBacklog();
      const wrote = now.directory !== arrival.directory ||
        (!reading && mintedWrites(now) !== mintedWrites(arrival)) ||
        (typeof store.keysPending === 'function' && store.keysPending()) ||
        backlog;
      if (!wrote) {
        endUnit(unit, 'commit');
        log.debug("Leaving answer(). Nothing written.");
        return send(args);
      }
      park();
      stats.ldapHeldForCommit += 1;
      if (backlog) {
        stats.heldForBacklog += 1;
      }
      commitFailures(store, now, arrival, writes).then(function (committed) {
        const failed = committed.failed;
        if (!failed.length && !committed.lost.length &&
            !committed.replaced.length) {
          endUnit(unit, 'commit');
          send(args);
          return;
        }
        stats.ldapRefusedForCommit += 1;
        if (committed.lost.length) {
          // A dropped value (#1590's smaller option): see the HTTP half.
          // unwillingToPerform (53), which no client retries, where a
          // transient failure is unavailable (52). The flush put its keys
          // back; an earlier save's go back now (#1590 P1).
          endUnit(unit, 'abort', 'the store dropped a value it wrote');
          log.error(errorCodes.tag('STS-STORE-0183') + 'persistence: an ' +
                    'LDAP ' + operation + ' wrote a value the store can ' +
                    'never hold, which was dropped (' +
                    committed.lost.join('; ') + '); it is answered ' +
                    'unwillingToPerform (53) instead of its result.');
          next(refusal('The change could not be stored, and it will not ' +
                       'be by retrying it. Nothing was confirmed.', true));
          return;
        }
        if (committed.replaced.length) {
          // See the HTTP half (#3327).
          endUnit(unit, 'abort', 'an entry it changed is no longer there');
          logReplaced('an LDAP ' + operation, committed.replaced,
                      'unavailable (52)');
          next(refusal('The change could not be committed to the store. ' +
                       'Nothing was confirmed; try again.', false,
                       'STS-STORE-0216'));
          return;
        }
        // Kept in memory and retried (#351) until #1590 P4.
        endUnit(unit, 'commit');
        stats.commitFailures += 1;
        log.error(errorCodes.tag('STS-STORE-0067') + 'persistence: an LDAP ' +
                  operation + ' changed the store and the commit of that ' +
                  'change failed (' + failed.join('; ') + '); it is ' +
                  'answered unavailable (52) instead of its result. The ' +
                  'change is still in memory and its write is retried.');
        next(refusal('The change could not be committed to the store. ' +
                     'Nothing was confirmed; try again.'));
      });
      log.debug("Leaving answer(). Held for the commit.");
      return undefined;
    };
    // Decides the unit by the result code, once, and answers.
    const finish = function (status, args) {
      log.debug("Entering finish(). " + operation + " " + status);
      res.end = end;
      ended = true;
      if (unit && LDAP_FAILURES.indexOf(status) >= 0) {
        endUnit(unit, 'abort', 'LDAP result ' + status);
      } else if (unit && (writeScope.waiting(unit) ||
                          writeScope.refusal(unit))) {
        // Decided on a later turn, so a refusal never answers inside the
        // handler's own `res.end()`.
        park();
        writeScope.ready(unit).then(function (doom) {
          if (doom && doom.refuse) {
            endUnit(unit, 'abort', doom.why);
            logUnitRefusal(unit, doom, 'unavailable (52)');
            next(refusal('The change could not be committed to the ' +
                         'store. Nothing was confirmed; try again.', false,
                         doom.code));
            return;
          }
          if (doom) {
            endUnit(unit, 'abort', doom.why);
          }
          answer(args);
        }).then(null, function (e) {
          log.debug("Caught in finish(): " + ((e && e.message) || e));
        });
        log.debug("Leaving finish(). Waiting for its units.");
        return undefined;
      }
      log.debug("Leaving finish().");
      return answer(args);
    };
    res.end = function () {
      log.debug("Entering the held end(). " + operation);
      log.debug("Leaving the held end().");
      return finish(Number(res.status) || 0, arguments);
    };
    // A handler that threw, or whose promise was rejected, before it
    // answered: what it wrote is rolled back, and the error goes on.
    const failed = function (e) {
      log.debug("Entering failed(). " + operation);
      if (!ended) {
        res.end = end;
        ended = true;
        endUnit(unit, 'abort', 'its handler failed: ' +
                ((e && e.message) || e));
      }
      log.debug("Leaving failed().");
      return e;
    };
    const work = function () {
      return handler(req, res, function () {
        if (parked) {
          nextArgs = Array.prototype.slice.call(arguments);
          return undefined;
        }
        if (!ended && arguments[0]) {
          // A REFUSAL IS A RESULT, and is decided here by its own code. The
          // socket makes one of it with `res.end()`; a request worker reads
          // the error and calls no `end()`, so this is the one place both
          // pass.
          refusedWith = Array.prototype.slice.call(arguments);
          return finish(Number(arguments[0].code) || 1, []);
        }
        if (!ended && unit) {
          // A handler that went on without a result of its own: what it
          // wrote stands, as it did.
          endUnit(unit, 'commit');
        }
        return next.apply(null, arguments);
      });
    };
    let out;
    try {
      out = writeScope.run(writes, work);
    } catch (e) {
      log.debug("Leaving answeredAfterCommit(). It threw.");
      throw failed(e);
    }
    log.debug("Leaving answeredAfterCommit().");
    return out && typeof out.then === 'function'
      ? out.then(null, function (e) {
        throw failed(e);
      })
      : out;
  };
}

// RULE 2 FOR A MESSAGE THIS NODE SENDS (2026-09-27). What rule 2 does for a
// response, for an outbound delivery: in active-active mode it resolves once
// everything this process has written so far has committed. A Command Token
// carries a `callback_token` minted in memory a moment earlier; sent before
// that commit, the relying party's callback could reach the OTHER node, whose
// barrier caught it up to the change log's head — which did not include the
// token — and was refused 401 (`sts_provider_commands` in the cluster mode).
// Outside active-active it resolves at once. It never rejects: a commit that
// fails is logged and the message goes, as a held response does.
/**
 * Waits, in active-active mode, until everything this process has written so
 * far has committed, so an outbound message cannot reach another node first.
 *
 * @returns a promise of true when a commit was waited for, false outside
 *   active-active mode; it never rejects
 */
function commitBeforeSending() {
  log.debug("Entering commitBeforeSending().");
  if (!active()) {
    log.debug("Leaving commitBeforeSending(). Not active-active.");
    return Promise.resolve(false);
  }
  const store = persistence();
  if (typeof store.commitThrough !== 'function' ||
      typeof store.writeGeneration !== 'function') {
    log.debug("Leaving commitBeforeSending(). No positioned commit.");
    return Promise.resolve(false);
  }
  const target = store.writeGeneration();
  log.debug("Leaving commitBeforeSending(). Committing.");
  return Promise.resolve().then(function () {
    return store.commitThrough(target);
  }).then(function (results) {
    const failed = (results || []).filter(function (one) {
      return one && one.error;
    });
    if (failed.length) {
      stats.commitFailures += 1;
      log.error(errorCodes.tag('STS-CLUSTER-0019') + 'cluster barrier: a ' +
                'message held for this node\'s writes could not commit them (' +
                failed.map(function (one) { return one.error; }).join('; ') +
                '); it is sent, and another node may not see them until ' +
                'the retry lands.');
    }
    return true;
  }, function (e) {
    stats.commitFailures += 1;
    log.error(errorCodes.tag('STS-CLUSTER-0019') + 'cluster barrier: the ' +
              'commit a message was held for failed: ' +
              ((e && e.message) || e) + '; it is sent anyway.');
    return true;
  });
}

// ---------------------------------------------------------------------------
// RULE 2 FOR AN ANSWER NEITHER `app.js` NOR LDAPJS SENDS (2026-11-19, GitHub
// run #569, cluster mode).
//
// `holdUntilCommitted()` holds an HTTP response and `answerAfterCommit()` an
// LDAP result; a Kerberos reply on TCP or UDP 88 is neither, and nothing
// held it. Samba's `fast_tests.test_fast_ad_fx_fast_armor` made an AS-REQ for
// a name nobody had configured, answered on node A at 04:01:38.567 — the
// development KDC creates that principal on first sight, a row of
// `krb5.principals` — and the TGS-REQ the test made 22 ms later with that
// TGT was balanced to node B, whose copy of the table did not have the name
// yet: "not in the principal table; issuing a service ticket with NO PAC",
// and the test's assertion that the ticket carries a PAC failed. The AS-REP
// had gone before its row committed, so no pull B could have made would
// have found it.
//
// So the caller reads `writePosition()` when the message arrives and hands
// it to `commitAnswered()` once its answer is built, and sends that answer
// only when the promise resolves. The test of whether it wrote is
// `answerAfterCommit()`'s for a write: the directory's position, the minted
// position less the tallies (`mintedWrites()`), and keys pending. Where rule
// 2 does not hold (`holds()`: no database, not active-active) it resolves at
// once. It never rejects: it resolves the commit's failures, and the caller
// answers its own protocol's "unavailable" for any — a reply sent before a
// commit that failed is an acknowledgement this process can lose (#351).
// ---------------------------------------------------------------------------
/**
 * Reads the store's write position for `commitAnswered()`, or null where
 * rule 2 does not hold or the persistence module has no positions.
 *
 * @param name - what the work is, for the log; a KDC exchange by default
 * @returns the position, or null
 */
//
// SINCE #1590 P1 IT ALSO OPENS THE EXCHANGE'S UNIT, in every mode: where
// rule 2 does not hold the answer carries only `{ writes, unheld: true }`,
// and `commitAnswered()` ends the unit without a commit. `settleAnswered()`
// decides it first, and `abandon()` rolls it back when the work threw.
function writePosition(name) {
  log.debug("Entering writePosition().");
  const what = name || 'a KDC exchange';
  const units = writeScope.atomicUnits();
  const store = persistence();
  if (!holds() || typeof store.writeGeneration !== 'function' ||
      typeof store.commitThrough !== 'function') {
    log.debug("Leaving writePosition(). Rule 2 does not hold here.");
    return units ? { writes: writeScope.begin(what, null),
                     unheld: true } : null;
  }
  log.debug("Leaving writePosition().");
  // With the record the work's writes are noted in (`tracked()`).
  return Object.assign({}, store.writeGeneration(), {
    writes: units ? writeScope.begin(what, null)
      : writeScope.record()
  });
}

// The unit `writePosition()` opened, or null for #2454's record.
function unitOf(arrival) {
  log.debug("Entering unitOf().");
  const w = arrival && arrival.writes;
  log.debug("Leaving unitOf().");
  return w && w.deps ? w : null;
}

/**
 * Rolls back the unit of work that threw (#1590 P1).
 *
 * @param arrival - `writePosition()`, or null
 * @param err - what it threw
 */
function abandon(arrival, err) {
  log.debug("Entering abandon().");
  const u = unitOf(arrival);
  if (u) {
    endUnit(u, 'abort', 'it threw (' +
            String((err && err.message) || err || 'an error') + ')');
  }
  log.debug("Leaving abandon().");
}

/**
 * Decides the unit of a piece of work once its answer is built (#1590 P1):
 * a failed answer rolls it back; otherwise it waits for the units it wrote
 * on top of, and is rolled back and refused when one of them was. The
 * commit is `commitAnswered()`'s, which ends a unit still open.
 *
 * @param arrival - `writePosition()`, or null
 * @param failed - true when the answer is a failure of the work (a KDC's
 *   KRB_ERR_GENERIC)
 * @returns a promise of null, or of the doom to answer as unavailable:
 *   `{ code, why }`; it never rejects
 */
function settleAnswered(arrival, failed) {
  log.debug("Entering settleAnswered().");
  const u = unitOf(arrival);
  if (!u) {
    log.debug("Leaving settleAnswered(). No unit.");
    return Promise.resolve(null);
  }
  if (failed) {
    endUnit(u, 'abort', 'its answer was a failure');
    log.debug("Leaving settleAnswered(). Rolled back.");
    return Promise.resolve(null);
  }
  log.debug("Leaving settleAnswered(). Waiting for the units it wrote on.");
  return writeScope.ready(u).then(function (doom) {
    if (doom && doom.refuse) {
      endUnit(u, 'abort', doom.why);
      logUnitRefusal(u, doom, 'as unavailable');
      return doom;
    }
    if (doom) {
      endUnit(u, 'abort', doom.why);
    }
    return null;
  });
}

/**
 * Runs `fn` with its writes recorded on `arrival`, so that `commitAnswered()`
 * can tell what the store dropped of THEM (#1590's smaller option).
 *
 * @param arrival - `writePosition()`, or null
 * @param fn - the work
 * @returns what `fn` returns
 */
function tracked(arrival, fn) {
  log.debug("Entering tracked().");
  log.debug("Leaving tracked().");
  return writeScope.run((arrival && arrival.writes) || null, fn);
}

/**
 * Waits, where rule 2 holds, until what this process wrote since `arrival`
 * has committed, so an answer cannot reach a client before its writes can
 * reach another node.
 *
 * @param arrival - `writePosition()` when the work arrived, or null
 * @param opts - `{ rollBackOnFailure }`: a transient failure rolls the unit
 *   back too, for a caller whose retry is not idempotent (#1590)
 * @returns a promise of the commit's transient failures as texts, empty
 *   when nothing was written or it committed, carrying `lost`: what the
 *   store dropped of the work's own writes (#1590); it never rejects
 */
function commitAnswered(arrival, opts) {
  log.debug("Entering commitAnswered().");
  const unit = unitOf(arrival);
  if (!arrival || arrival.unheld) {
    endUnit(unit, 'commit');
    log.debug("Leaving commitAnswered(). Not held.");
    return Promise.resolve(Object.assign([], { lost: [] }));
  }
  const store = persistence();
  // Released to the store before the generation is read (#1590 P4a).
  writeScope.handOver(unit);
  const now = store.writeGeneration();
  const wrote = now.directory !== arrival.directory ||
    mintedWrites(now) !== mintedWrites(arrival) ||
    (typeof store.keysPending === 'function' && !!store.keysPending());
  if (!wrote) {
    stats.answeredUnheld += 1;
    endUnit(unit, 'commit');
    log.debug("Leaving commitAnswered(). Nothing written.");
    return Promise.resolve([]);
  }
  stats.heldForCommit += 1;
  const began = Date.now();
  log.debug("Leaving commitAnswered(). Held for the commit.");
  return commitFailures(store, now, arrival,
                        arrival.writes || null).then(function (committed) {
    stats.totalHoldMs += Date.now() - began;
    if (committed.failed.length) {
      stats.commitFailures += 1;
    }
    // A dropped value rolls the unit back (the flush put its keys back); a
    // transient failure keeps it, as #351 does, unless the caller asked
    // for the rollback: a caller whose client retries a call that is not
    // idempotent (a join token spent, an entry made) must leave nothing
    // behind an UNAVAILABLE (#1590, the review of #2911). The rollback
    // puts memory back and the next flush brings the store to match.
    const rollBack = committed.lost.length || committed.replaced.length ||
      (opts && opts.rollBackOnFailure && committed.failed.length);
    endUnit(unit, rollBack ? 'abort' : 'commit',
            committed.lost.length ? 'the store dropped a value it wrote'
              : committed.replaced.length
                ? 'an entry it changed is no longer there'
                : 'its commit failed, and its caller cannot retry it twice');
    // A value the store dropped (#1590's smaller option) is carried apart,
    // as `lost`, so the caller answers it as the PERMANENT failure it is;
    // the texts are the transient failures only.
    log.debug("Leaving commitAnswered()'s wait. " + committed.lost.length +
              " lost.");
    return Object.assign(committed.failed.concat(committed.replaced),
                         { lost: committed.lost });
  });
}

// ---------------------------------------------------------------------------
// RULE 1 FOR SOMETHING THAT IS NOT AN HTTP REQUEST (2026-11-18, run #510).
//
// The middleware below is the only caller of rule 1 that `app.js` installs,
// and an LDAP operation never passes through `app.js`: the socket is the
// front process's and the operation runs there or in the request worker it
// was dispatched to. So a change committed on one node reached an LDAP
// operation on the other only at that node's next change pull. GitHub run
// #510 (cluster mode, 2026-11-19): `/admin-api/users/require-mfa` was
// answered on node A at 03:17:50.496, after its commit (rule 2), and the
// LDAPS simple bind the job made next was balanced to node B at 50.522 and
// ACCEPTED Alice's password alone — the second-factor requirement had not
// reached B's copy of her entry. A door that must refuse a password let one
// through. `spiffe/spiffe_grpc.ts`'s `fromCaller()` closed the same gap for
// gRPC on 2026-09-24 by asking `syncShared()` itself; this is that call,
// with the middleware's counters and its warning, for any caller outside
// `app.js` that serves something a client sent.
//
// It never rejects. A pull that could not catch up is counted and logged
// under STS-CLUSTER-0018 and the caller goes on from this process's copy —
// the middleware's own rule, so an LDAP operation and an HTTP request behind
// one balancer are answered by the same standard.
// ---------------------------------------------------------------------------
/**
 * Waits, in active-active mode, for a change-log pull that started after
 * the call, so what the caller serves next includes everything another node
 * committed before it arrived (rule 1, for a caller outside `app.js`).
 *
 * @param what - names the work being caught up for, for the log line
 * @returns a promise of the pull's answer, or null where the barrier is
 *   not active; it never rejects
 */
function catchUp(what) {
  log.debug("Entering catchUp().");
  if (!active()) {
    log.debug("Leaving catchUp(). Not active-active.");
    return Promise.resolve(null);
  }
  stats.requests += 1;
  const began = Date.now();
  log.debug("Leaving catchUp(). Pulling.");
  return syncShared().then(function (answer) {
    stats.totalWaitMs += Date.now() - began;
    if (answer && answer.caughtUp) {
      stats.caughtUp += 1;
    } else if (answer && answer.coordinating !== false) {
      stats.gaveUp += 1;
      log.warn(errorCodes.tag('STS-CLUSTER-0018') + 'cluster barrier: ' +
               String(what || 'an operation') + ' is served before this ' +
               'node caught up with the others (' + JSON.stringify(answer) +
               ').');
    }
    return answer;
  });
}

// For common/app.js's realm middleware, which runs above this one.
/**
 * Says whether the barrier applies: active-active mode with clustering on.
 *
 * @returns true when requests are held to the barrier
 */
function isActive() {
  log.debug("Entering isActive().");
  log.debug("Leaving isActive().");
  return active();
}

// That middleware caught this request up already: rule 1 is met by the barrier
// it ran — it started after the request arrived — so this one does not run
// another.
/**
 * Records that a request has already been caught up (by the realm middleware),
 * so the barrier does not run another pull for it.
 *
 * @param req - the request
 * @param answer - the pull's answer
 */
function markSynced(req, answer) {
  log.debug("Entering markSynced().");
  if (req) {
    req[SYNCED] = answer || { caughtUp: false };
  }
  log.debug("Leaving markSynced().");
}

/**
 * Builds the express middleware that applies both rules to every request in
 * active-active mode: catch up with the change log before serving, and hold
 * the answer until the request's writes commit.
 *
 * @returns the middleware
 */
function middleware() {
  log.debug("Entering middleware().");
  log.debug("Leaving middleware().");
  return function clusterBarrier(req, res, next) {
    log.debug("Entering clusterBarrier().");
    // ONCE PER REQUEST (#1590 P1, full run 48882837985). A handler that
    // runs this middleware again — `tls_server.js`'s certificate sign-in
    // has since #46, from before it was installed above every route — is
    // already inside the request's unit and its hold. A second unit of the
    // same request then wrote a key the first one owned, waited for the
    // first to end, and the first could not end until the second
    // answered: POST /tls/sign-in waited 5000 ms on itself, STS-STORE-0196.
    // With units off and rule 2 not holding nothing was set, and a second
    // pass did nothing then either.
    if (res[WRITES]) {
      log.debug("Leaving clusterBarrier(). This request is already in.");
      next();
      return;
    }
    const units = writeScope.atomicUnits();
    if (!holds()) {
      if (!units) {
        log.debug("Leaving clusterBarrier(). Neither rule applies.");
        next();
        return;
      }
      // ONE UNIT IN EVERY MODE (#1590 P1): memory and ldif too, decided
      // when the answer is handed over, with no commit to wait for.
      const own = writeScope.begin(unitName(req), null);
      res[UNIT] = own;
      res[WRITES] = own;
      settleOnEnd(res);
      endOnClose(res);
      log.debug("Leaving clusterBarrier(). A unit, rule 2 does not hold.");
      writeScope.run(own, next);
      return;
    }
    const store = persistence();
    const arrival = typeof store.writeGeneration === 'function'
      ? store.writeGeneration() : null;
    res[ARRIVAL] = arrival;
    // The keys THIS request writes, recorded in its own context below: a
    // unit (#1590 P1), or #2454's record with units off.
    const writes = units ? writeScope.begin(unitName(req), null)
      : writeScope.record();
    res[WRITES] = writes;
    if (units) {
      res[UNIT] = writes;
      endOnClose(res);
    }
    // THE FRONT ASKED WHERE THIS REQUEST'S TIME GOES (#820): stamped here,
    // reported by the response's end below.
    stampPhases(req, res);
    holdUntilCommitted(res, arrival, req);
    // The rest of the chain runs with this response findable, for a check
    // deferred onto its commit (`deferUntilCommitted()`).
    const held = function () {
      log.debug("Entering held().");
      writeScope.run(writes, function () {
        heldResponse.run(res, next);
      });
      log.debug("Leaving held().");
    };
    // RULE 1 IS STILL A CLUSTER RULE: one node has nobody to catch up with.
    if (!active()) {
      log.debug("Leaving clusterBarrier(). Rule 2 only.");
      held();
      return;
    }
    stats.requests += 1;
    const began = Date.now();
    const synced = req[SYNCED]
      ? Promise.resolve(req[SYNCED]) : syncShared();
    const shared = !!req[SYNCED];
    synced.then(function (answer) {
      stats.totalWaitMs += Date.now() - began;
      if (answer && answer.caughtUp) {
        stats.caughtUp += 1;
        notePass(req, began, answer, shared);
      } else if (answer && answer.coordinating !== false) {
        stats.gaveUp += 1;
        notePass(req, began, answer, shared);
        log.warn(errorCodes.tag('STS-CLUSTER-0018') + 'cluster barrier: ' +
                 req.method + ' ' +
                 require('../common/audit').requestPath(req) +
                 ' is served before this node caught up with the ' +
                 'others (' + JSON.stringify(answer) + '); ' +
                 describePass(req) + '.');
      } else {
        notePass(req, began, answer, shared);
      }
      log.debug("Leaving clusterBarrier().");
      held();
    });
  };
}

/**
 * What the barrier did with the units it decided (#1590 P1): rolled back,
 * refused for another unit, and ended by a close with no answer.
 *
 * @returns the counts
 */
function unitReport() {
  log.debug("Entering unitReport().");
  log.debug("Leaving unitReport().");
  return Object.assign({}, unitCounts);
}

/**
 * Reports the barrier's counters for `/admin/cluster`.
 *
 * @returns whether it is active, the counts, and the mean wait and hold times
 */
function report() {
  log.debug("Entering report().");
  log.debug("Leaving report().");
  return Object.assign({ active: active(), holds: holds() }, stats, {
    meanWaitMs: stats.requests ? stats.totalWaitMs / stats.requests : 0,
    meanHoldMs: stats.heldForCommit
      ? stats.totalHoldMs / stats.heldForCommit : 0
  });
}

// At require time; see cluster.js's note on why a capability is the code.
capabilities.provide('cluster.read-barrier');

/**
 * Read-your-write between nodes (#46): in active-active mode a request is
 * served only after its node has applied everything committed before it
 * arrived, and answered only once its own writes have committed.
 *
 * Installed by `common/app.js` below the request pool's middleware.
 * @namespace
 */
module.exports = {
  middleware: middleware,
  syncShared: syncShared,
  catchUp: catchUp,
  holdUntilCommitted: holdUntilCommitted,
  deferUntilCommitted: deferUntilCommitted,
  heldResponse: heldResponse,
  stampPhases: stampPhases,
  answerAfterCommit: answerAfterCommit,
  onCommitRefused: onCommitRefused,
  commitBeforeSending: commitBeforeSending,
  writePosition: writePosition,
  commitAnswered: commitAnswered,
  settleAnswered: settleAnswered,
  abandon: abandon,
  noteFailure: noteFailure,
  noteRefusal: noteRefusal,
  failureMarker: failureMarker,
  unitReport: unitReport,
  tracked: tracked,
  callLogStarts: callLogStarts,
  isActive: isActive,
  markSynced: markSynced,
  keyTag: keyTag,
  describePass: describePass,
  passOf: passOf,
  resetPassLines: resetPassLines,
  callLogRecorded: callLogRecorded,
  report: report
};
