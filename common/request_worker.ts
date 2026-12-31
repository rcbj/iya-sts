// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: request_worker.ts
//
// ---------------------------------------------------------------------------
// ONE WORKER THAT HANDLES REQUESTS: A THREAD OF THE FRONT PROCESS (#364).
//
// This runs the SERVICE. It loads the same protocol stack the front process
// loads, in the same order, and answers HTTP. Since #364 (2026-09-30) it runs
// as a `worker_threads` Worker of the front process — its own V8 isolate,
// heap and event loop, and the process's pid — and it was a forked process
// until then. It speaks to the front through `common/worker_channel.ts`
// (`parentPort`), is known by its `threadId`, receives no signal, and ends
// with `process.exit()`, which ends the thread and nothing else. (A second
// kind of worker, `worker.js`, computed post-quantum signatures until #363
// moved them to libuv's thread pool.)
//
// The goal it serves is one sentence: **the front process should be doing
// request/response I/O and nothing else.** This is the machinery for moving
// the handlers.
//
// ---------------------------------------------------------------------------
// IT SPEAKS REAL HTTP OVER A UNIX SOCKET, AND THAT IS THE DECISION IN THIS FILE
// WORTH ARGUING.
//
// The obvious implementation is to serialize the request into the IPC channel
// this repository already has, rebuild a fake `req`/`res` pair in the worker,
// and hand it to `app.handle()`. It was rejected, and not on taste:
//
//   * **A fake `res` is a second implementation of `http.ServerResponse`**, and
//     the handlers here use the real one's whole surface — `res.write()` in
//     chunks, `res.end()` with and without a body, `res.set()`, `res.status()`,
//     `res.redirect()`, `res.sendFile()`, and a `res.send()` OVERRIDE in
//     app.js that rewrites HTML and re-checks the CSP as the response is
//     flushed. Every one of those would have to be reproduced exactly, and the
//     ones that were reproduced NEARLY exactly would be the bugs.
//   * **A fake `req` is a second HTTP parser.** Chunked bodies, a
//     `content-type` with parameters, repeated headers, a `HEAD` that must send
//     no body, `Expect: 100-continue`, an upgrade — node already implements all
//     of it and there is no version of hand-rolling it that is not worse.
//   * **The response-flush CSP re-check is the one that decides it.** The root
//     CLAUDE.md records that Express's own 404 handler REPLACES the security
//     header, which nothing in this service could see, because the header this
//     service set was correct and something else overwrote it. That check hangs
//     off the real response object. A fake one would have removed a control
//     while every test went on passing — which is precisely the class of defect
//     this repository writes its tests to catch.
//
// So a worker binds an `http.Server` on a **Unix domain socket** and the front
// process proxies to it. Both ends use node's own parser, the handlers get the
// objects they were written against, and **a handler behaves identically in a
// worker and in the front process BY CONSTRUCTION** rather than because a
// compatibility shim was kept up to date.
//
// A unix socket rather than a TCP port because it is not a port: it cannot
// collide with a protocol listener, it is not reachable from off the machine,
// and it needs no free-port dance. It is created under the directory
// `workers.socketDir` names (the system temporary directory by default) and
// unlinked on the way out.
//
// ---------------------------------------------------------------------------
// A WORKER BINDS NO PROTOCOL PORT, AND THAT IS WHY N OF THEM CAN EXIST.
//
// `protocol_stack.ts` requires every module and registers every route (by
// `registerRoutes(app)` for the converted ones, at the require for the
// JavaScript ones) and starts nothing: the Kerberos KDC's two sockets, the LDAP
// directory's two, SPIFFE's gRPC sockets and the embedded debugger's listener
// are all bound from `listen()` in `server.js`, which a worker never calls (the
// two TLS endpoints were on that list until they were deleted on 2026-09-16).
// That separation predates this file by a fortnight and was made for a
// different reason — binding can fail, and a `require` that throws takes the
// process down where a route cannot — which is the ordinary way a good boundary
// pays twice.
//
// **A WORKER SERVES MORE THAN HTTP, AND THIS PARAGRAPH SAID OTHERWISE FOR AN
// HOUR.** It read "what a worker does not serve is anything that is not HTTP —
// a Kerberos AS-REQ on UDP 88, an LDAP bind on 389, a gRPC call on the Workload
// API arrive on sockets only the front process holds, and they are handled
// there." The first half is true and the conclusion does not follow: the front
// process holds the SOCKET, and that is a reason for it to do the framing, not
// a reason for it to do the WORK.
//
// An LDAP search has exactly the same reason to leave this thread as a
// `/scim/v2` POST does. So the front process accepts the connection, decodes
// the BER and writes the reply, and hands the OPERATION over — see the
// operation table at the foot of this file. The transport a request arrived on
// is not a property of the work it asks for.
//
// ---------------------------------------------------------------------------
// THE STATE PROBLEM IS REAL, AND THIS BLOCK NAMED A FILE THAT WAS NEVER
// WRITTEN (corrected 2026-09-12).
//
// Requiring the protocol stack gives this worker its OWN directory, its own
// session map, its own token registry and its own realm table — seeded at
// require time exactly as the front process's were. Two workers would then
// disagree about everything that is written by one request and read by
// another, which `worker.js`'s header lists at length: replay detection that
// stops detecting, an introspection 404 for a token that exists, a config
// change that lands on one worker of four.
//
// **IT SAID: *this file is the TRANSPORT and `state_channel.js` is the other
// half* — and there is no `state_channel.js`.** It was the name the other half
// was going to have, written down before it was built, and what was actually
// built is a different shape with a better argument behind it: a worker is
// ANOTHER PROCESS AGAINST THE STORE, so it runs `common/service_state.ts` —
// the same four startup steps `server.js` runs, from the same file — and the
// stores are reconciled by `persistence/persistence_replication.js`'s change
// log. `common/CLAUDE.md` (*A WORKER IS ANOTHER PROCESS AGAINST THE STORE*)
// argues why that was not a second mechanism.
//
// **SO THE CONDITION FOR DISPATCHING A PATH IS NOW STATED AND CHECKED RATHER
// THAN PENDING.** `request_pool.js`'s `start()` REFUSES to bring the pool up
// unless this process is coordinating, and the list it checks covers the
// operation kinds below as well as the paths. A store is reachable from a
// worker exactly when its changes are rows in `sts_changes`; the directory's
// are, which is why `ldap/ldap_server.js` was the first family to fill the
// operation table.

// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50, 2026-09-17) — and A PROCESS ENTRY POINT, NOT A
// MODULE THE COMPOSITION ROOT BUILDS.
//
//   * **`RequestWorker` is this process's own object.** It takes the logger,
//     the settings, a loader for `service_state` and the error-code table
//     through its constructor and holds what were module-level `let`s — the
//     server, the start timer, the socket path, the two counters and the
//     operation hook.
//     It is built ONCE, at the bottom of this file, the way `server.js` is the
//     front process's shell: a forked worker has exactly one of it, and
//     nothing else constructs one. So it has NO `InstanceSlot` and no line in
//     `common/protocol_stack.ts`, which this process loads rather than being
//     loaded by.
//   * **`CommitAnnouncer`** is the commit-announcement state `start()` used to
//     keep in closure variables, built at the same point `start()` built them
//     — in `common/commit_announcer.ts` since #620.
//   * **`WorkerWire`** is a static utility class for the one pure helper, the
//     forwarded certificate's decoding.
//   * **The exports keep every name and shape**: `LDAP_DROP_HEADER`,
//     `PROTOCOL_WORKER_HEADER`, `installDirectoryMirror`, `start`, `stop`,
//     `register` and the `OPERATIONS` map itself.
//   * **THE LOAD ORDER.** `import x = require(...)` compiles to a `require`
//     in the same place, so the bare `config_file` call below still runs
//     before anything else is loaded; every require that was lazy (`./app`,
//     `./protocol_stack`, the store, the keystore, `../tls/tls_server`,
//     `../ldap/ldap_server`) is still a bare `require(...)` inside the method
//     that needs it — and `./service_state` has JOINED them (see below).
//     `request_pool.js` still forks `request_worker.js` — the compiled file,
//     which is the only one inside the image.
// ---------------------------------------------------------------------------

// FIRST, and for the reason server.js gives: this process was forked, so it
// inherited a CONFIG_FILE that may still be the relative path the operator
// typed, and a relative require resolves against the directory of the module
// doing the requiring. Idempotent, so the parent having done it costs nothing.
require('./config_file').resolveConfigFile();

// ---------------------------------------------------------------------------
// NOTHING THE COMPOSITION ROOT BUILDS IS LOADED BEFORE THE STACK (#50, R2),
// WHICH IS WHY `service_state` IS NOT REQUIRED HERE.
//
// At load this file requires `config_file`, `config` and `error_codes` and
// nothing else of the service; `start()` then requires `./app`,
// `./protocol_stack` and — only after the stack — `./service_state`, and
// runs `serviceState.start()`.
//
// **2026-09-17, THE FIRST FAILURE.** `service_state` was a require at the top
// of this file, and it requires converted modules the root builds
// (`cluster/cluster_secrets` among them). Loaded before the stack, each built
// its own default instance, the root's install was then refused, and every
// worker failed to start in dispatch mode — with memory and postgres modes
// green, because `server.js` requires nothing the root builds ahead of the
// stack.
//
// **THE FIRST FIX, AND WHY IT WAS REPLACED.** It called
// `instance_slot.deferToRoot()` here, before `service_state`. That flag is
// PROCESS-WIDE, and `tests/run.js` runs every in-process file in one
// process: `tests/ldap_logout.js` and others require this file, so every
// converted module loaded after them built and wired nothing, and
// `tests/spiffe_operations.js` failed with `no handler registered for the
// SPIFFE method` — only in the suite, never alone. A lazy require needs no
// flag: the stack is loaded first, and the root has built everything by the
// time `service_state` is asked for.
// ---------------------------------------------------------------------------

import http = require('http');
import fs = require('fs');
import bunyan = require('bunyan');
import config = require('./config');
// A LEAF with no requires: the failure codes on the log lines below.
import errorCodes = require('./error_codes');
// Requires only bunyan and `config`, both already loaded above: every
// dispatched request's close lingers (the server's request handler below).
import lingeringClose = require('./lingering_close');
// THE CHANNEL TO THE FRONT PROCESS (#364): `parentPort`, since a worker is a
// thread. A leaf; see common/worker_channel.ts.
import WorkerChannel = require('./worker_channel');
// The commit announcements, a class of their own since #620 so that a test can
// drive them without building a worker. See its header.
import CommitAnnouncer = require('./commit_announcer');
// Requires only the error-code table above: an unexpected error in this
// worker is logged and contained rather than ending it (#355).
import faultBoundary = require('./fault_boundary');
// Requires only node's `v8` and `vm`: Monitoring → Node Health's Collect
// buttons run a full garbage collection of this thread's isolate (#611).
import HeapCollector = require('./heap_collector');
import HttpStatus = require('./http_status');
// Header contributors and error handlers. bunyan and config are loaded above.
import ResponseHandler = require('./response_handler');

let logLevelProblem = null;
const log = bunyan.createLogger({
  name: 'request_worker',
  level: (function () {
    try {
      return config.value('global.logLevel') || 'info';
    } catch (e) {
      logLevelProblem = e;
      return 'info';
    }
  })()
});
if (logLevelProblem) {
  log.debug('No log level could be read, so info: ' +
            logLevelProblem.message);
}

// ---------------------------------------------------------------------------
// HOW LONG A WORKER HAS TO COME UP, AND IT COVERS THE STATE AND NOT THE SOCKET.
//
// It was 15 seconds and named BIND_TIMEOUT_MS, on the reasoning that binding a
// unix socket is a filesystem operation that does not contend for a port. That
// was true and it stopped being the thing being timed the moment
// `service_state.start()` moved ahead of the bind: a worker now opens a
// database, restores the directory, the realms, the settings, the signing keys
// and the minted rows, and takes the change log's high-water mark — before it
// listens.
//
// **THE 15 SECONDS THEN FIRED ON HEALTHY WORKERS**, and the failure was
// quiet in the worst way: each worker reported `ready: false`, the pool wrote
// off all three, the front process announced "0 of 3 request worker(s) are
// serving" AND BOUND THE LISTENER ANYWAY — and then the workers finished
// starting and reported ready after all, so requests were served correctly
// while the log said there was nothing to serve them. A window at startup
// where a dispatched path answers 503 is the part that is not merely cosmetic.
//
// Sixty seconds is what a cold postgres restore takes room for. It is a
// backstop against a worker that will never come up rather than a tuned value,
// and the front process waits for the message rather than for the clock.
// ---------------------------------------------------------------------------
//
// **A SETTING SINCE 2026-09-28 (#311), `workers.startTimeoutMs`, default the
// same sixty seconds.** On the 3-node testidp cluster every request worker of
// every node took longer than that — each re-certifies the realm's signing
// keys and writes the certificate authority at start, and the key set had
// grown with every suite run's rotations — and after three in a row the pool
// gave up, leaving each node on its front process alone until it restarted
// (a cool-down retries one worker now, `workers.giveUpRetryMs`, #333). The
// root cause (a start should not re-certify unchanged keys) is its own
// issue; this is the room to start in, which a deployment can widen.
const START_TIMEOUT_MS = Math.max(5000,
  Number(config.value('workers.startTimeoutMs')));

// ---------------------------------------------------------------------------
// **PAST THE LIMIT A WORKER IS SLOW, NOT FAILED (2026-10-21, #820).** It used
// to report that it could not start, and the front process ended it — a
// `terminate()` of a thread in the middle of restoring a million rows — and
// forked a replacement that restored the same rows beside it. On 8081 that
// doubled the start's memory at its worst moment and the process ran out of
// heap twice. Now the limit says the worker is SLOW: the front process stops
// waiting for it and lets it finish, and it joins the pool when it reports
// ready. A worker still not up after `START_GIVE_UP_FACTOR` times the limit
// is one that will not come up, and is reported as failed — ended and
// replaced, as before.
// ---------------------------------------------------------------------------
import CommonProperties = require('./properties');
const START_GIVE_UP_FACTOR = CommonProperties.START_GIVE_UP_FACTOR;

// ---------------------------------------------------------------------------
// THE RESPONSE THIS WORKER IS CURRENTLY WRITING (2026-09-09), AND THE ONE
// THING THAT NEEDS IT.
//
// `ldap_server.js` in a worker cannot close a directory connection: the socket
// belongs to the front process. What it can do is say so ON THIS REQUEST'S
// ANSWER, which the front process reads before it forwards a byte — see
// `request_pool.js`'s LDAP_DROP_HEADER for why the answer and not the IPC
// channel beside it.
//
// **AN AsyncLocalStorage AND NOT A MODULE-LEVEL `let`**, which is the whole
// reason this block exists rather than a variable. Two sign-outs can be in
// flight in one worker; a `let` would hand the second request's response to the
// first one's handler, and the symptom would be a logout that reported a
// connection closed while the header rode away on somebody else's answer —
// intermittent, load-dependent, and identical to the bug this mechanism fixes.
// The realm is ambient for the same class of reason (see `common/realms.js`),
// and this is a second store rather than a field on that one because the realm
// context is entered by `app.js` for EVERY process and this exists only in a
// worker.
// ---------------------------------------------------------------------------
import asyncHooks = require('async_hooks');
const currentResponse = new asyncHooks.AsyncLocalStorage<http.ServerResponse>();

// The header the front process acts on. Named here and in `request_pool.js`,
// and those two spellings must agree — the pool's copy carries the argument.
/**
 * The response header on which a worker asks the front process to end a
 * person's directory connections: percent-encoded keys, comma-separated.
 */
const LDAP_DROP_HEADER = 'x-sts-ldap-drop';

// How long a stopping worker gives its origin's release before it exits
// anyway (#617): well inside the front process's 8 s drain
// (`request_pool.js`, `stop()`), and a claim left behind only costs the
// successor the wait it always had.
const RELEASE_WAIT_MS = CommonProperties.RELEASE_WAIT_MS;

// How long a new key generation waits for the front process to decide it
// (#1392's review) before it is refused and nothing changes.
const KEY_PROPOSAL_WAIT_MS = CommonProperties.KEY_PROPOSAL_WAIT_MS;

// The header the front process TELLS a hosted-surface worker on, at module
// scope rather than beside the three in start() so that it can be exported and
// compared with the pool's spelling, as LDAP_DROP_HEADER is.
/**
 * The request header on which the front process tells a hosted-surface worker
 * the pid of the protocol worker that holds this browser, for
 * `common/oidc_rp.ts`'s back channel.
 */
const PROTOCOL_WORKER_HEADER = 'x-sts-pool-protocol-worker';

// The header a worker marks a revoking answer with (the review of #879).
// `common/revoking_writes.ts` names it and `request_pool.js` spells it too;
// `tests/revoking_writes.js` compares the three.
const REVOKING_HEADER = 'x-sts-pool-revoking';
// The header a worker marks an answer with when a realm row or a setting
// changed while it was being answered, so the front process catches up on
// its own copy before forwarding it (persistence.js, THE SETTINGS
// GENERATION). `request_pool.js` spells it too, and
// `tests/front_settings_catch_up.js` compares the two.
const SETTINGS_HEADER = 'x-sts-pool-settings';
// The header a worker marks an answer with when this worker saved the
// service Root's or the process branch's hierarchy row while answering it,
// carrying the SHA-256 fingerprint of the Root it holds then, so the front
// process forwards it only once its own listener presents a chain under that
// Root (#3102; `request_pool.js`, `holdForListener()`). `request_pool.js`
// spells it too, and `tests/front_listener_hold.js` compares the two.
const LISTENER_ROOT_HEADER = 'x-sts-pool-listener-root';
// The property an answer carries when its request saved a new service Root.
const LISTENER_ROOT_FLAG = Symbol('stsListenerRoot');
// The fingerprint of the Root the flagged act replaced (#3102's fourth
// review), sent after the new one in LISTENER_ROOT_HEADER as `NEW;REPLACED`
// so the front can tell a later act's Root from it.
const LISTENER_REPLACED_ROOT = Symbol('stsListenerReplacedRoot');
// How many revocations came after their answer's headers had gone.
let lateRevocations = 0;

// An operation handler: a value or a promise, both answered the same way.
// Its second argument, `emit`, sends a PART of the answer ahead of the rest
// (#616: an LDAP search streaming the entries it finds while it reads the
// next page of the store); a handler that never calls it answers whole.
type OperationHandler = (args: any, emit: (part: any) => void) => any;

// What a `RequestWorker` needs from the rest of the service, each named for
// the module that supplies it.
interface RequestWorkerDeps {
  log: {
    debug(message: string): void;
    info(message: string): void;
    warn(message: string): void;
    error(message: string): void;
  };
  config: { value(key: string): any };
  // `common/service_state.ts`, required only when start() asks — after the
  // stack. See the block below the `config_file` call.
  loadServiceState(): { start(): Promise<any> };
  errorCodes: { tag(code: string): string };
}

// ---------------------------------------------------------------------------
// THE SMALL PURE HELPER, AS A STATIC UTILITY CLASS (#50).
// ---------------------------------------------------------------------------
class WorkerWire {
  // The forwarded certificate, back into the shape node's own
  // `getPeerCertificate()` returns — which is what every reader here expects,
  // including the `raw` Buffer that RFC 8705 thumbprints.
  static decodePeer(encoded: unknown): Record<string, any> | null {
    log.debug('Entering WorkerWire.decodePeer().');
    let flat: Record<string, any>;
    try {
      flat = JSON.parse(
        Buffer.from(String(encoded), 'base64').toString('utf8'));
    } catch (e) {
      // A header this process could not read. Treated as no certificate
      // rather than as an error: the alternative is refusing a request over
      // what is, from the caller's point of view, something they never sent.
      log.warn(errorCodes.tag('STS-WORKER-0033') +
               'request_worker: a forwarded client certificate could not be ' +
               'read and is being treated as absent: ' + e.message);
      log.debug('Leaving WorkerWire.decodePeer(). Unreadable.');
      return null;
    }
    Object.keys(flat).forEach(function (name) {
      const value = flat[name];
      if (value && typeof value === 'object' &&
          typeof value.__buffer === 'string') {
        flat[name] = Buffer.from(value.__buffer, 'base64');
      }
    });
    log.debug('Leaving WorkerWire.decodePeer().');
    return flat;
  }
}

/**
 * A request worker: a forked process that loads the whole protocol stack and
 * answers HTTP proxied to it by the front process over a Unix socket, plus
 * the non-HTTP operations its modules register.
 *
 * It binds no protocol port; every listener is the front process's.
 */
class RequestWorker {
  /**
   * The header a worker asks the front process to drop directory connections
   * on.
   */
  static readonly LDAP_DROP_HEADER = LDAP_DROP_HEADER;
  /**
   * The header naming the protocol worker that holds a browser.
   */
  static readonly PROTOCOL_WORKER_HEADER = PROTOCOL_WORKER_HEADER;

  private server: http.Server | null = null;
  // An instance field because start() arms it and bindSocket() clears it, and
  // those became two functions when the state startup moved ahead of the
  // bind. It was a `const` inside start() for an hour after that split, so
  // every worker threw `ReferenceError: timer is not defined` from its own
  // `listening` handler — AFTER reporting that its state was up, which is why
  // the log read as three healthy workers and the pool counted none.
  private startTimer: NodeJS.Timeout | null = null;
  private giveUpTimer: NodeJS.Timeout | null = null;
  private socketPath = '';
  private inFlight = 0;
  private served = 0;
  // Filled by start(), which is where the store handle the announcement needs
  // lives. Null in a process that never started — and an operation cannot
  // reach one of those, because the front process only sends to a worker it
  // has had a ready report from.
  private announcer: CommitAnnouncer | null = null;
  // ---------------------------------------------------------------------
  // THE DIRECTORY ROWS AN OPERATION WAS HANDED IN PLACE OF A PULL (#626),
  // still being applied: every operation that arrives after one that carried
  // `staleKeys` waits for them, whether or not it carried any itself. The
  // front process counts this worker current for those keys from the moment
  // it SENDS them, so a later operation on any connection may arrive with
  // none — and must not run against the copies they were sent to replace.
  // Null when nothing is being applied.
  // ---------------------------------------------------------------------
  private applyingStaleKeys: Promise<void> | null = null;

  // ---------------------------------------------------------------------------
  // THE OPERATION TABLE: what a worker will do that is not an HTTP request.
  //
  // The front process owns every listener family, and only the main port's HTTP
  // is dispatched as requests. An LDAP search, a Kerberos AS-REQ and a gRPC
  // call all have the same reason to leave that process as a `/scim/v2` POST
  // does, and the transport they arrive on is not a reason to keep them there
  // — so the front process keeps the socket and the framing, and hands over
  // the OPERATION.
  //
  // **THE TABLE IS FILLED BY THE MODULE THAT OWNS THE OPERATION**, through
  // `register()`, rather than being written out here. This file must not
  // require `ldap_server.js`: it would be a route-order edge (rule 1) and,
  // worse, it would make this module know about one protocol family when the
  // whole point is that it knows about none. A family registers what it will
  // answer to when it loads, exactly as a protocol module registered its
  // routes before #50's R1 (and a JavaScript one still does).
  //
  // A handler may return a value or a promise; both are answered the same way.
  // ---------------------------------------------------------------------------
  /**
   * The operation table: what this worker answers that is not an HTTP request,
   * by kind, filled through `register()` by the module that owns each one.
   */
  readonly operations = new Map<string, OperationHandler>();

  /**
   * Builds a worker over its dependencies; starts nothing.
   *
   * @param deps - the logger, settings, error codes and the service-state
   *   loader
   */
  constructor(private readonly deps: RequestWorkerDeps) {
    deps.log.debug("Entering RequestWorker.constructor().");
    deps.log.debug("Leaving RequestWorker.constructor().");
  }

  // When the last refusal line was written, and how many since (#349).
  private static lastRefusalLine = 0;
  private static refusedSinceLine = 0;

  // THE ERROR MIDDLEWARE FOR A DIRECTORY THE STORE COULD NOT ANSWER FOR (#349):
  // see where start() registers it. A 503 with Retry-After, the code marked
  // for the call log and at the front of one warning line; the body says the
  // directory could not be read and nothing about the store. Any other error
  // goes on to Express's own handler, unchanged.
  /**
   * Refuses a request whose directory read the store did not answer
   * (STS-LDAP-0130, STS-LDAP-0131, STS-LDAP-0175) with a 503; passes
   * anything else on.
   *
   * @param err - the error a handler threw
   * @param req - the request
   * @param res - the response
   * @param next - the next error handler
   */
  static directoryUnavailable(err: any, req: http.IncomingMessage,
                              res: any, next: (e?: any) => void): void {
    log.debug("Entering RequestWorker.directoryUnavailable().");
    if (res.headersSent) {
      log.debug("Leaving RequestWorker.directoryUnavailable(). Too late.");
      next(err);
      return;
    }
    // Plug-ins registered for `route` run first. The function below is the
    // built-in 503, and only for the three directory codes.
    if (ResponseHandler.offer('route', err, req, res, function () {
      const code = errorCodes.codeOf(err);
      if (code !== 'STS-LDAP-0130' && code !== 'STS-LDAP-0131' &&
          code !== 'STS-LDAP-0175') {
        return false;
      }
      // ONE LINE A MINUTE, with how many were refused since the last one: a
      // database outage refuses every request that misses, and a line per
      // request is the flood the no-per-event-failure-logs rule forbids.
      RequestWorker.refusedSinceLine += 1;
      const now = Date.now();
      if (now - RequestWorker.lastRefusalLine >= 60000) {
        log.warn(errorCodes.tag(code) + 'request_worker: ' +
                 RequestWorker.refusedSinceLine +
                 ' request(s) refused because the directory could not be ' +
                 'read, the latest ' + req.method + ' ' +
                 require('./audit').requestPath(req) + ': ' +
                 ((err && err.message) || err));
        RequestWorker.lastRefusalLine = now;
        RequestWorker.refusedSinceLine = 0;
      }
      errorCodes.mark(res, code);
      res.statusCode = HttpStatus.SERVICE_UNAVAILABLE;
      res.setHeader('Retry-After', '5');
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.end('The directory could not be read. Try again shortly.\n');
      return true;
    })) {
      log.debug("Leaving RequestWorker.directoryUnavailable().");
      return;
    }
    log.debug("Leaving RequestWorker.directoryUnavailable(). Not ours.");
    next(err);
  }

  // What the bottom of this file passes, from the real modules.
  /**
   * Answers the dependencies built from the real modules.
   *
   * @returns the logger, settings, error codes and a lazy service-state loader
   */
  static defaultDeps(): RequestWorkerDeps {
    log.debug("Entering RequestWorker.defaultDeps().");
    log.debug("Leaving RequestWorker.defaultDeps().");
    return {
      log: log,
      config: config,
      errorCodes: errorCodes,
      loadServiceState: function () {
        return require('./service_state');
      }
    };
  }

  // ---------------------------------------------------------------------------
  // A REVOCATION, SAID ON THE ANSWER IT RIDES OUT ON (the review of #879).
  //
  // `common/revoking_writes.ts` is told by the funnels that end a session, a
  // token, a refresh family, a grant or an account. In a worker that becomes
  // `x-sts-pool-revoking` on the response in flight, which the front process
  // reads before it forwards a byte and files the request's ticket under the
  // key every refresh grant waits for (`request_pool.js`, THE WRITES A
  // REFRESH MUST NOT ANSWER AHEAD OF). The header and not the channel, for
  // `LDAP_DROP_HEADER`'s reason: the answer is what the client sees, so the
  // filing must come before it, and the header is read before it goes out.
  //
  // No response: a cluster job's body run here (#408) — the session sweep,
  // a rotation. Nobody is waiting on an answer, and a refresh reads an
  // expired session as ended whatever any worker has applied. Headers
  // already sent: the front process can no longer be told in time, and that
  // is logged under STS-WORKER-0052, sparingly, so a door that revokes after
  // it has begun to answer is found rather than guessed at.
  // ---------------------------------------------------------------------------
  /**
   * Marks the answer in flight as a revoking write, for the front process.
   *
   * @param res - the response this request is answering, or undefined
   * @param what - what was ended, for the log
   * @returns whether the answer was marked
   */
  static markRevokingAnswer(res: http.ServerResponse | undefined,
                            what: string): boolean {
    log.debug('Entering RequestWorker.markRevokingAnswer(). ' + what);
    if (!res) {
      log.debug('Leaving RequestWorker.markRevokingAnswer(). No answer in ' +
                'flight.');
      return false;
    }
    if (res.headersSent) {
      lateRevocations++;
      if (lateRevocations === 1 || lateRevocations % 100 === 0) {
        log.warn(errorCodes.tag('STS-WORKER-0052') + 'request_worker: ' +
                 what + ' after this answer\'s headers had gone, so the ' +
                 'front process could not file it for the refresh grant ' +
                 'in time (' + lateRevocations + ' so far).');
      }
      log.debug('Leaving RequestWorker.markRevokingAnswer(). Too late.');
      return false;
    }
    res.setHeader(REVOKING_HEADER, '1');
    log.debug('Leaving RequestWorker.markRevokingAnswer(). Marked.');
    return true;
  }

  // ---------------------------------------------------------------------------
  // THE FRONT PROCESS'S DECISION ON A KEY GENERATION THIS WORKER OFFERED
  // (#1392's review). A decision for an offer still waiting settles it, and
  // the keystore adopts the set it names (`proposeToFront()`). A decision
  // that arrives AFTER the wait gave up is not dropped: the front process
  // has already taken that set and told every other worker, and told this
  // one only through this answer, so this worker adopts it here or goes on
  // signing with a set no other process holds until the next publish.
  // ---------------------------------------------------------------------------
  /**
   * Settles a key proposal with the front process's decision, or adopts the
   * set it names when the proposal has already given up waiting.
   *
   * @param proposals - the offers waiting, by id
   * @param decision - `{ id, realm, won, blob, why }` from the front process
   * @param keys - the keystore (`adoptShared()`)
   * @returns 'settled', 'adopted' (a late decision) or 'ignored'
   */
  static settleKeysDecision(proposals: Map<number, (answer: any) => void>,
                            decision: any, keys: any): string {
    log.debug('Entering RequestWorker.settleKeysDecision().');
    const id = Number(decision && decision.id);
    const settle = proposals.get(id);
    if (settle) {
      proposals.delete(id);
      settle(decision);
      log.debug('Leaving RequestWorker.settleKeysDecision(). Settled.');
      return 'settled';
    }
    // Never behind what this worker holds now: a set it adopted since, from
    // a broadcast or a publish of its own, is not rolled back.
    const offered = decision && decision.blob;
    const held = offered && decision.realm !== undefined &&
                 decision.realm !== null
      ? keys.sharedBlobFor(String(decision.realm)) : null;
    const offeredGeneration = Number(offered && offered.generations &&
                                     offered.generations.generation) || 0;
    const heldGeneration = Number(held && held.generations &&
                                  held.generations.generation) || 0;
    if (offered && decision.realm !== undefined && decision.realm !== null &&
        offeredGeneration > heldGeneration) {
      log.warn('request_worker: the front process decided key proposal ' +
               id + ' for the "' + String(decision.realm) + '" realm ' +
               'after this worker had stopped waiting; adopting the set ' +
               'it holds.');
      keys.adoptShared(String(decision.realm), decision.blob);
      log.debug('Leaving RequestWorker.settleKeysDecision(). Adopted late.');
      return 'adopted';
    }
    log.debug('Leaving RequestWorker.settleKeysDecision(). Nothing to do.');
    return 'ignored';
  }

  // ---------------------------------------------------------------------------
  // A SETTINGS WRITE, SAID ON ITS ANSWER (found in #2019; rcbj, 2026-11-23:
  // "catch up on change"). The settings generation is read as the request
  // arrives and again as the answer's headers are written — `writeHead()`,
  // which `res.end()` calls too, and which on a database store runs after
  // the commit (`cluster/cluster_barrier.js` rule 2) — and an answer during
  // which it moved is marked SETTINGS_HEADER. The front process catches up
  // on the realm and settings logs before it forwards a byte of it, so the
  // client's next request is decided in the front on the value it just
  // wrote. The generation is process-wide, so an answer that overlapped
  // another request's settings write is marked too: one more catch-up,
  // never a wrong one. persistence.js, THE SETTINGS GENERATION, argues it.
  // A HOT PATH (every dispatched request): no Entering/Leaving pair in
  // markSettingsAnswer() or its writeHead() wrapper, which would drown the
  // log.
  // ---------------------------------------------------------------------------
  /**
   * Wraps one answer's `writeHead()` so that it carries SETTINGS_HEADER when
   * a realm row or a setting changed while it was being answered.
   *
   * @param res - the answer
   * @param store - `persistence/persistence` (its `settingsGeneration()`)
   */
  static markSettingsAnswer(res: http.ServerResponse, store: any): void {
    if (!store || typeof store.settingsGeneration !== 'function') {
      return;
    }
    const at = store.settingsGeneration();
    const writeHead = res.writeHead;
    (res as any).writeHead = function (this: any, ...args: any[]): any {
      if (store.settingsGeneration() !== at && !res.headersSent) {
        res.setHeader(SETTINGS_HEADER, '1');
      }
      return (writeHead as any).apply(res, args);
    };
  }

  // ---------------------------------------------------------------------------
  // A NEW SERVICE ROOT, SAID ON THE ANSWER OF THE REQUEST THAT MADE IT
  // (#3102, 2026-12-20). The act that replaces the Root and rebuilds the
  // process branch under it (`pki_admin.ts`, `rebuildEveryScope()`) tells
  // `installListenerRootMarker()`'s observer, inside that request's own
  // context; the observer flags THAT answer (`currentResponse`, the revoking
  // marker's arrangement), and its `writeHead()` carries
  // LISTENER_ROOT_HEADER with the fingerprint of the Root this worker holds
  // then. The front process owns the socket and re-issues its certificate
  // when the branch reaches it, which on MariaDB took nine seconds after
  // `build-root` had answered (run 50660909304); it holds the answer until
  // its listener chains to that Root. A request in flight beside it carries
  // no flag, a rollback of the service row clears it, and an error answer
  // is never marked (the two reviews of #3103).
  // A HOT PATH (every dispatched request): no Entering/Leaving pair in
  // markListenerAnswer() or its writeHead() wrapper, which would drown the
  // log.
  // ---------------------------------------------------------------------------
  /**
   * Wraps one answer's `writeHead()` so that it carries LISTENER_ROOT_HEADER
   * when the request it answers saved a new service Root
   * (`flagListenerRoot()`).
   *
   * @param res - the answer
   * @param rootFingerprint - answers the fingerprint of the service Root this
   *   process holds, or '' when it holds none
   */
  static markListenerAnswer(res: http.ServerResponse,
                            rootFingerprint: () => string): void {
    const writeHead = res.writeHead;
    (res as any).writeHead = function (this: any, ...args: any[]): any {
      // A FAILED ACT IS ANSWERED AT ONCE (the second review of #3103): an
      // error answer replaced nothing a client needs to verify.
      const status = Number(args[0]) || res.statusCode;
      if ((res as any)[LISTENER_ROOT_FLAG] && !res.headersSent &&
          status < HttpStatus.BAD_REQUEST) {
        const fingerprint = rootFingerprint();
        if (fingerprint) {
          // `NEW;REPLACED` when the act said which Root it replaced: a
          // fingerprint is hex and colons, so `;` cannot occur in one.
          const replacedRoot = String((res as any)[LISTENER_REPLACED_ROOT] ||
                                      '');
          res.setHeader(LISTENER_ROOT_HEADER,
                        replacedRoot && replacedRoot !== fingerprint
                          ? fingerprint + ';' + replacedRoot
                          : fingerprint);
        }
      }
      return (writeHead as any).apply(res, args);
    };
  }

  /**
   * Flags the answer in flight in this context, if there is one, as the
   * answer of a request whose act replaced the service Root and rebuilt the
   * process branch, or clears that flag after a rollback. Outside a request
   * (a job's body) there is no answer, and nothing is flagged.
   *
   * @param res - the answer in flight; `currentResponse`'s when omitted
   * @param replaced - false to clear the flag (a rollback); true otherwise
   * @param replacedRoot - the fingerprint of the Root the act replaced, or
   *   '' when it is not known
   * @returns whether an answer was flagged
   */
  static flagListenerRoot(res?: http.ServerResponse,
                          replaced?: boolean,
                          replacedRoot?: string): boolean {
    log.debug('Entering RequestWorker.flagListenerRoot().');
    const answer = res || currentResponse.getStore();
    if (!answer || answer.headersSent) {
      log.debug('Leaving RequestWorker.flagListenerRoot(). No answer to ' +
                'flag.');
      return false;
    }
    // `replaced === false` is a rollback of the service row: the mark goes.
    (answer as any)[LISTENER_ROOT_FLAG] = replaced !== false;
    if (replaced !== false && replacedRoot) {
      (answer as any)[LISTENER_REPLACED_ROOT] = String(replacedRoot);
    }
    log.debug('Leaving RequestWorker.flagListenerRoot(). ' +
              (replaced !== false ? 'Flagged.' : 'Cleared.'));
    return true;
  }

  /**
   * Installs the keystore's observer of a new service Root in this worker.
   * Called once, after the protocol stack is loaded.
   */
  installListenerRootMarker(): void {
    const { log } = this.deps;
    log.debug('Entering RequestWorker.installListenerRootMarker().');
    require('./keystore').onListenerRootSaved(function (
      replaced: boolean, replacedRoot?: string): void {
      RequestWorker.flagListenerRoot(undefined, replaced, replacedRoot);
    });
    log.debug('Leaving RequestWorker.installListenerRootMarker().');
  }

  /**
   * The SHA-256 fingerprint of the service Root this process holds, or ''.
   *
   * @returns the fingerprint, colon-separated hex as node spells it
   */
  static heldRootFingerprint(): string {
    log.debug('Entering RequestWorker.heldRootFingerprint().');
    let fingerprint = '';
    try {
      const root = require('./pki').serviceRoot();
      if (root && root.certificatePem) {
        // Through the one crypto door (#2647), as every certificate read is.
        fingerprint = String(require('./crypto')
          .parseCertificate(root.certificatePem).fingerprint256 || '');
      }
    } catch (e) {
      // No Root, or one that will not parse: the answer goes unmarked and is
      // forwarded at once, as every answer was before #3102.
      log.debug('Caught in RequestWorker.heldRootFingerprint(): ' +
                ((e && (e as Error).message) || e));
      fingerprint = '';
    }
    log.debug('Leaving RequestWorker.heldRootFingerprint().');
    return fingerprint;
  }

  /**
   * Installs the marker `common/revoking_writes.ts` answers with in this
   * worker. Called once, after the protocol stack is loaded, which is when
   * the funnels that call it exist.
   */
  installRevokingMarker(): void {
    const { log } = this.deps;
    log.debug('Entering RequestWorker.installRevokingMarker().');
    const RevokingWrites = require('./revoking_writes');
    RevokingWrites.install(function (what: string): void {
      RequestWorker.markRevokingAnswer(currentResponse.getStore(), what);
    });
    log.debug('Leaving RequestWorker.installRevokingMarker().');
  }

  // ---------------------------------------------------------------------------
  // WHAT THIS WORKER KNOWS ABOUT DIRECTORY CONNECTIONS, AND WHAT IT ASKS FOR.
  //
  // Called once, after the protocol stack is loaded. The two halves are the two
  // ways a process with no listener is wrong about LDAP: it cannot SEE a bound
  // connection (so a sign-out finds nothing to end) and it cannot CLOSE one (so
  // saying it did would be a lie). `ldap_server.js` argues both at the block
  // above its boundConnections().
  // ---------------------------------------------------------------------------
  /**
   * Installs this worker's view of the front process's directory connections,
   * and a dropper that asks the front process (through `LDAP_DROP_HEADER` on
   * the response in flight) to end a person's connections.
   *
   * Called once, after the protocol stack is loaded.
   * @param seed - the connections the front process held when it forked this
   *   worker; none when absent
   */
  installDirectoryMirror(seed?: unknown[]): void {
    const { log } = this.deps;
    log.debug('Entering RequestWorker.installDirectoryMirror().');
    const ldapServer = require('../ldap/ldap_server');
    ldapServer.setConnectionMirror(seed || []);
    ldapServer.setRemoteDropper(function (key: unknown, holder: unknown) {
      // WHO, AND NOT ONLY THE NAME: the front process may not be able to ask
      // the entry any more, or may find somebody else under the name.
      const wire = encodeURIComponent(JSON.stringify(
        holder || { key: String(key || '') }));
      const res = currentResponse.getStore();
      if (!res) {
        // A SIGN-OUT THAT DID NOT ARRIVE OVER HTTP, which since #408 is a
        // cluster job's body run here for the leader — the session sweep, a
        // rotation that ends sessions. There is no response to ride out on
        // and none is needed: the ordering the header buys (the front closes
        // before the client reads the answer) has no client here. So the
        // instruction goes on the channel, which the front reads in order.
        WorkerChannel.send({
          ldapDrop: wire
        });
        log.debug('installDirectoryMirror(): asked the front process, over ' +
                  'the channel, to sign ' + key + ' out of the directory.');
        return;
      }
      if (res.headersSent) {
        throw new Error('this request\'s headers have already gone to the ' +
                        'client, so the front process cannot be asked in time');
      }
      // APPENDED, because one sign-out can end more than one person's
      // connections — `/admin/logout` acts on a key that is not the caller's —
      // and because the header is the only channel. Percent-encoded: it
      // holds usernames and a header is bytes, and a comma in one would
      // otherwise become two people.
      const had = String(res.getHeader(LDAP_DROP_HEADER) || '');
      const all = had ? had.split(',') : [];
      if (all.indexOf(wire) < 0) {
        all.push(wire);
      }
      res.setHeader(LDAP_DROP_HEADER, all.join(','));
      log.debug('installDirectoryMirror(): asked the front process to sign ' +
                key + ' out of the directory.');
    });
    log.debug('Leaving RequestWorker.installDirectoryMirror().');
  }

  // ---------------------------------------------------------------------------
  // Load the service and answer on the socket.
  //
  // The app is required AFTER the socket path is known but BEFORE the socket
  // is bound, so that a worker never accepts a request it is not yet able to
  // answer. Loading the stack is the expensive part of starting a worker — it
  // seeds a directory and generates a realm's keys — and the front process
  // waits for the `ready` message rather than assuming a duration.
  // ---------------------------------------------------------------------------
  /**
   * Loads the service and binds its HTTP server on the given Unix socket,
   * removing a stale socket file first; reports `ready` to the front process
   * once bound.
   *
   * @param path - the socket path the front process assigned
   * @throws an Error when no socket path is given
   */
  start(path?: string): void {
    const { log, config, loadServiceState, errorCodes } = this.deps;
    log.debug('Entering RequestWorker.start(). socket=' + path);
    this.socketPath = String(path || '');
    if (!this.socketPath) {
      throw new Error('request_worker: no socket path was given. The front ' +
        'process passes one in the fork arguments; this file is not meant ' +
        'to be run by hand.');
    }
    // A socket left behind by a worker that was killed rather than drained.
    // Removed rather than treated as an error: the front process gave us this
    // path and nothing else may be listening on it.
    try {
      fs.unlinkSync(this.socketPath);
      log.debug('start(): removed a stale socket at ' + this.socketPath);
    } catch (e) {
      // ENOENT is the ordinary case — there was nothing there, which is what
      // we want. Anything else is reported when the bind fails, with a better
      // message than this one could give.
      log.debug("Caught in RequestWorker.start(): " +
                ((e && e.message) || e));
    }

    // THE WHOLE SERVICE, in the one order there is. See protocol_stack.ts.
    const app = require('./app');
    // A rejected `async` handler is a 500 and not this worker's end (#355),
    // guarded before the socket can take a request. See fault_boundary.ts.
    faultBoundary.guardExpress(log);

    // -------------------------------------------------------------------------
    // THE FRONT PROCESS IS A TRUSTED PROXY, AND SAYING SO IS NOT OPTIONAL.
    //
    // A request reaches this worker over a unix socket, which is not TLS, so
    // express computes `req.protocol` as `http` and `req.secure` as false —
    // and it IGNORES the `x-forwarded-proto` the front process sends, because
    // by default express trusts no proxy at all.
    //
    // **WHAT THAT BREAKS IS EVERY ABSOLUTE URL THIS SERVICE BUILDS.** The
    // console's own sign-in was the first casualty: `/admin/tokens` redirected
    // to `http://localhost:8081/oauth2/authorize` on a service listening for
    // TLS, and the browser — or the suite — dialled plain HTTP at a TLS port
    // and got a dropped socket. The error is `UND_ERR_SOCKET` and it names
    // nothing; it took tracing every hop of a console sign-in to see that one
    // redirect had the wrong scheme. The issuer in a token, a SAML endpoint in
    // metadata and every `redirect_uri` check are the same computation.
    //
    // Trusting the proxy here is safe for a reason that is structural rather
    // than conventional: this server listens on a UNIX SOCKET in an owner-only
    // directory, so the only thing that can reach it is the front process,
    // which sets these headers itself after stripping whatever the client
    // sent. If this worker ever gains a second listener, this line has to be
    // revisited with it.
    // -------------------------------------------------------------------------
    app.set('trust proxy', true);

    require('./protocol_stack');

    // A DIRECTORY THIS WORKER COULD NOT READ (#349). With
    // `ldap.workerDirectory=postgres-lru` a directory read this worker's
    // window does not hold asks the store synchronously, and a store that
    // does not answer throws STS-LDAP-0130, -0131 or -0175 out of whatever
    // handler asked. Express hands a thrown error to the error middleware,
    // and this
    // is the last one: the request is refused as unavailable, with a
    // Retry-After, rather than answered out of a window that cannot say what
    // it is missing. Registered after every route, which is what an error
    // middleware must be, and only in a worker. Anything else is passed on.
    app.use(RequestWorker.directoryUnavailable);

    // The four startup steps, shared with server.js — the store, the keys, the
    // minted rows and COORDINATION. See service_state.ts. Required HERE, after
    // the stack, and not at the top of this file: see the block below the
    // `config_file` call for the failure that put it here.
    const serviceState = loadServiceState();

    // -------------------------------------------------------------------------
    // THE CLIENT CERTIFICATE, PUT BACK ON THE REQUEST BEFORE THE APP SEES IT.
    //
    // A proxied request arrives on a unix socket, which has no peer
    // certificate, and three surfaces here decide on one: RFC 8705's token
    // binding, SCIM's certificate scheme, and `/xacml/pep/*`, which admits a
    // remote PEP only on a certificate this service VERIFIED. The front
    // process forwards what it saw; this puts it back where `mtls.js`,
    // `scim_auth.js` and `xacml.js` look for it, so not one of them needed
    // changing.
    //
    // **A PER-REQUEST OBJECT AND NOT A MUTATED SOCKET.** The obvious version
    // assigns `getPeerCertificate` onto the socket itself, and it is wrong for
    // a reason that would be found late and rarely: this server keeps
    // connections ALIVE, so one socket carries many requests, and a
    // certificate written onto it would still be there for the next request
    // on the same connection — handing request B the certificate request A
    // presented. So the shim is made per request with
    // `Object.create(socket)`, which shadows the two members and delegates
    // everything else — `remoteAddress`, `encrypted` and the rest — to the
    // real socket.
    //
    // **AND ONLY WHEN A CERTIFICATE WAS FORWARDED.** With no header the
    // request is left completely alone, so the shim exists only on the
    // requests that need it and the ordinary path is untouched.
    //
    // The headers are TRUSTED HERE, and that is safe for exactly one reason:
    // this server listens on a unix socket in an owner-only directory, so the
    // only thing that can reach it is the front process — which strips these
    // headers off whatever the client sent before writing the real ones. If
    // this server ever gains a second listener, that reasoning goes with it.
    // -------------------------------------------------------------------------
    const PEER_CERT_HEADER = 'x-sts-peer-certificate';
    // The ticket the front process dispatched this request under. Read once,
    // off the request, and stripped before the app sees it — see below.
    const POOL_TICKET_HEADER = 'x-sts-pool-ticket';
    const PEER_AUTHORIZED_HEADER = 'x-sts-peer-authorized';
    // The JA4 reader (#62 P0), required here for persistence's reason below:
    // by this line the stack is loaded and it is a cache hit.
    const clientHello = require('../tls/client_hello');

    // The store, for the commit-before-answer block in the handler below.
    // Required HERE rather than at the top of this file for the reason every
    // other require in `start()` is: nothing of the service is loaded until
    // the `begin` message arrives, which is this module's whole shape. By this
    // line the stack is loaded and it is a cache hit.
    const persistence = require('../persistence/persistence');

    // The announcement's state — the tickets, the finished count and the last
    // committed count announced — built here, where it always was, so the
    // count it starts from is read after the store is loaded. See
    // CommitAnnouncer.
    const announcer = new CommitAnnouncer({ log: log, config: config,
                                            errorCodes: errorCodes,
                                            persistence: persistence });
    // AND THE OPERATION HOOK, FILLED HERE: after the store is open and before
    // any operation can arrive. See CommitAnnouncer.noteOperationFinished().
    this.announcer = announcer;

    // THE FRONT PROCESS DECIDED WHAT A REQUEST MAY CARRY (#3235): it parsed
    // the headers against the listener's own bound, or against HTTP/2's, and
    // adds its own to them. Node's 16 KiB here would answer 431 to a request
    // the listener accepted.
    const server = http.createServer({
      maxHeaderSize: CommonProperties.WORKER_REQUEST_MAX_HEADER_BYTES
    }, function (req, res) {
      // -------------------------------------------------------------------
      // EVERY DISPATCHED REQUEST'S CLOSE LINGERS (2026-09-27, CI run
      // 36369109378).
      //
      // The front process asks for `Connection: close` on every request (#77),
      // so node's server here closes the socket the moment an answer is
      // flushed. When that answer went out before the front process had
      // finished writing the request — a refusal, a 404, a sign-out with no
      // session — its next write met a closed socket, node reported `write
      // EPIPE` before it had parsed the answer, and the front process sent
      // the person a 502 in place of the answer this worker gave (nine in the
      // single-node run: eight Shared Signals deliveries to this service's
      // own receivers, and an RP-initiated logout). Measured with node alone:
      // 17 of 2000 such races lost the answer, and none with the close
      // armed. `arm()` lingers only when the body has not all arrived and
      // closes a finished request the ordinary way; the `Connection: close`
      // it sets is what this answer said already.
      // -------------------------------------------------------------------
      lingeringClose.arm(req, res);
      // WHICH LISTENER IT ARRIVED ON (#472), as the front process saw it —
      // `request_pool.js`'s LISTENER_HEADER, set there after the client's
      // own was stripped — put on the request for `app.js`'s
      // `enterListener()` and `helpers.baseUrlOf()`, and stripped before the
      // app sees the headers.
      const listener = req.headers['x-sts-listener'];
      if (listener) {
        (req as any).stsListener = String(listener);
        delete req.headers['x-sts-listener'];
      }
      // THE CLIENT'S JA4 FINGERPRINT (#62 P0), forwarded beside the
      // certificate and put on the REQUEST, for the keep-alive reason above.
      // Stripped whether or not it is well formed; see
      // tls/client_hello.ts's adoptForwarded().
      clientHello.adoptForwarded(req);
      const encoded = req.headers[PEER_CERT_HEADER];
      if (encoded) {
        const cert = WorkerWire.decodePeer(encoded);
        if (cert) {
          const authorized = req.headers[PEER_AUTHORIZED_HEADER] === 'yes';
          const shim = Object.create(req.socket);
          shim.authorized = authorized;
          shim.getPeerCertificate = function () {
            log.debug("Entering getPeerCertificate().");
            log.debug("Leaving getPeerCertificate().");
            return cert;
          };
          // Both names, because this codebase reads both: `mtls.js` and
          // `xacml.js` use `req.socket`, and `ldap_server.js` and the call log
          // use `req.connection`.
          req.socket = shim;
          req.connection = shim;
        }
        // NOT passed on to the app either way. Nothing downstream reads them,
        // and a header that names a certificate is the kind of thing that ends
        // up echoed into a debug page.
        delete req.headers[PEER_CERT_HEADER];
        delete req.headers[PEER_AUTHORIZED_HEADER];
      }
      // THE DISPATCH TICKET: stashed on the request, then stripped for the same
      // reason the two above are — nothing downstream has any business seeing
      // a routing detail, and a header echoed onto a debug page is how one
      // becomes load-bearing. Stashed rather than read where it is used,
      // because this handler runs BEFORE the `request` listener below that
      // hangs the finish handlers, so reading the header from there would find
      // it already gone.
      req.stsPoolTicket = Number(req.headers[POOL_TICKET_HEADER]) || 0;
      delete req.headers[POOL_TICKET_HEADER];
      // AND WHICH PROTOCOL WORKER THIS BROWSER IS HELD BY, which the front
      // process sends a hosted-surface worker only: `common/oidc_rp.ts`'s back
      // channel reads it off the request to reach the worker holding the code.
      // Stashed and stripped for the ticket's reasons. See `request_pool.js`'s
      // PROTOCOL_WORKER_HEADER, whose spelling this must match.
      req.stsProtocolWorker =
        Number(req.headers[PROTOCOL_WORKER_HEADER]) || 0;
      delete req.headers[PROTOCOL_WORKER_HEADER];
      // -------------------------------------------------------------------
      // A WRITE IS ANNOUNCED WHEN IT COMMITS, AND THE ANSWER DOES NOT WAIT FOR
      // IT (2026-09-07).
      //
      // `request_pool.js`'s proxy() bumps the read-your-write generation when a
      // write-method request finishes, on the premise that "the write is
      // committed to the change log by the time the answer goes out". That was
      // not true — `persistence.js` schedules its flush with
      // `setTimeout(…, 0)`, so it runs a tick after the response — and the
      // first fix here was to AWAIT the flush before answering.
      //
      // **THAT WAS CORRECT AND UNAFFORDABLE.** `persistence.flush()` computes
      // the directory diff by walking every entry in every realm, which is fine
      // debounced (a burst coalesces into one walk) and quadratic per request:
      // a 5,000-user SCIM load measured 50.9ms per create at the 500th and
      // 75.4ms at the 1,500th, against 3.3ms in a single process.
      //
      // So the wait moved to the side that was already waiting. This worker
      // answers immediately and, when its flush has actually committed, tells
      // the front process the sequence it reached. (**Since #351, 2026-09-29,
      // a worker on a postgres store answers a WRITE only after its commit**
      // — `cluster/cluster_barrier.js`, rule 2, in the app below — because an
      // answer sent first is one the process can lose; the journalled flush
      // made that cost the rows written. The announcement still runs.) The
      // pool holds the generation until that arrives, so a reader still
      // cannot be told it is current ahead of the write — the barrier it
      // already runs does the waiting, and no writer blocks on a store.
      // -------------------------------------------------------------------
      // IN THE RESPONSE'S OWN CONTEXT. Everything the handler does — including
      // a sign-out reaching `ldap_server.js` several modules down — can find
      // the answer it is going to ride out on. See currentResponse.
      RequestWorker.markSettingsAnswer(res, persistence);
      RequestWorker.markListenerAnswer(res,
                                       RequestWorker.heldRootFingerprint);
      currentResponse.run(res, function () {
        app(req, res);
      });
    });
    this.server = server;
    // Every connection is from the front process on this machine, over a
    // socket in a directory only it and this worker know. The front process
    // asks for `Connection: close` on every request (#77, request_pool.js's
    // proxy()), so a connection carries one request; the keep-alive timeout
    // is kept generous for a caller that does not.
    server.keepAliveTimeout = 65000;
    server.headersTimeout = 70000;

    server.on('request', (req, res) => {
      this.inFlight++;
      // ---------------------------------------------------------------------
      // THE ANNOUNCEMENT HANGS OFF THE RESPONSE'S TERMINAL STATES, NOT OFF
      // `res.end` (2026-09-07).
      //
      // It was a wrapper around `res.end`, and a response that is ABORTED or
      // closed by the peer never calls it — so the front process, whose own
      // `finish` handler fires either way, took a ticket for that request and
      // nothing ever cleared it. The symptom is exact and was measured as
      // such: `waiting for ticket 1188, confirmed through 1187`, one behind,
      // until the 2000ms bound gave up. 65 of those in one run, each one a
      // stale read.
      //
      // `finish` and `close` between them cover every way a response can end,
      // and announceWhenCommitted() is idempotent-by-coalescing, so being
      // called from both is not a second announcement.
      //
      // **THE ANNOUNCING HALF IS CommitAnnouncer.watchResponse() SINCE #624**,
      // so that a test can end a response the way a departed peer does and
      // see what is announced; this worker keeps only its own counts. Hung
      // AFTER these two, so `inFlight` has moved before anything is sent.
      // ---------------------------------------------------------------------
      res.on('finish', () => {
        this.inFlight--;
        this.served++;
      });
      res.on('close', () => {
        // A response the front process abandoned. Counted the same way,
        // because what this number is for is knowing whether a worker is busy.
        // `writableFinished` and not `writableEnded` (#624): a response whose
        // `end()` ran and whose peer left before the bytes were flushed never
        // emits `finish`, so testing `writableEnded` here left it counted in
        // flight for the life of the worker.
        if (!res.writableFinished) {
          this.inFlight--;
        }
      });
      announcer.watchResponse(req, res);
    });

    this.startTimer = setTimeout(() => {
      this.report({ ready: false, slow: true, error: 'the worker did not ' +
                    'finish starting within ' + START_TIMEOUT_MS + 'ms — it ' +
                    'brings its whole state up (the store, the keys, the ' +
                    'minted rows and coordination) before it listens — and ' +
                    'is still starting' });
    }, START_TIMEOUT_MS);
    this.startTimer.unref();
    this.giveUpTimer = setTimeout(() => {
      this.report({ ready: false, error: 'the worker did not finish ' +
                    'starting within ' +
                    START_GIVE_UP_FACTOR * START_TIMEOUT_MS + 'ms, ' +
                    START_GIVE_UP_FACTOR + ' times workers.startTimeoutMs' });
    }, START_GIVE_UP_FACTOR * START_TIMEOUT_MS);
    this.giveUpTimer.unref();

    server.on('error', (err) => {
      clearTimeout(this.startTimer);
      clearTimeout(this.giveUpTimer);
      log.error(errorCodes.tag('STS-WORKER-0018') +
                'request_worker: the socket ' + this.socketPath + ' failed: ' +
                err.message);
      this.report({ ready: false, error: err.message });
    });

    // ---------------------------------------------------------------------
    // THE STATE COMES UP BEFORE THE SOCKET DOES, and this is what makes a
    // worker a member of the service rather than a second copy of it.
    //
    // `service_state.start()` is the same four steps `server.js` runs, in the
    // same order and from the same file: the store, the signing keys, what
    // this process minted, and COORDINATION. The last one is the one that
    // matters here — it is what makes another process's write arrive in this
    // worker's memory, and without it this worker holds a private directory
    // and a private session map that nothing else can see.
    //
    // **THE SOCKET IS BOUND AFTERWARDS AND NOT BEFORE**, because a worker that
    // accepted a request while its store was still loading would answer it
    // out of an empty directory — correctly shaped, and wrong. The front
    // process waits for the `ready` message rather than assuming a duration,
    // so the cost is paid where nobody is waiting.
    //
    // A FAILURE HERE IS REPORTED AND FATAL TO THIS WORKER rather than to the
    // service: the front process is told, logs which worker and why, and
    // carries on with the ones that did start — or with none, handling
    // requests itself.
    // ---------------------------------------------------------------------
    serviceState.start().then((state) => {
      log.info('request_worker ' + WorkerChannel.id() + ': state is up — ' +
               'persistence ' + (state.started && state.started.mode) +
               ', coordinating ' +
               !!(state.coordinating && state.coordinating.coordinating) +
               '.');
      // THE SCHEDULER, IN PER-PROCESS MODE (#49): this worker runs the jobs
      // that clean what only it holds, and never a cluster job — those run
      // on the scheduler's leader, which is a front process. Required here
      // and not at the top, for `service_state`'s reason above: nothing of
      // the stack is loaded before the stack is.
      require('../cluster/scheduler').start('per-process');
      // STARTED: from here an uncaught exception or unhandled rejection is
      // logged and contained, and this worker keeps serving (#355). A
      // failure before this point still ends it, as it always did — the
      // front process is told and replaces it.
      faultBoundary.installProcessHandlers('request worker', log);
      this.bindSocket();
    }).catch((err) => {
      log.error(errorCodes.tag('STS-WORKER-0019') +
                'request_worker ' + WorkerChannel.id() + ': the state could ' +
                'not be brought up: ' + err.message);
      this.report({ ready: false, error: 'the state could not be brought ' +
                    'up: ' + err.message });
    });
    log.debug('Leaving RequestWorker.start().');
  }

  private bindSocket(): void {
    const { log, errorCodes } = this.deps;
    log.debug('Entering RequestWorker.bindSocket().');
    // ---------------------------------------------------------------------
    // **AN EXPLICIT BACKLOG, AND IT IS THE FIX FOR A MEASURED FAILURE
    // (2026-09-12).** `listen(path, cb)` takes node's default of 511 pending
    // connections. **EAGAIN from an AF_UNIX `connect()` is that queue being
    // full** — and the front process opens a connection per dispatched
    // request, so on a machine running the whole suite at once the queue is
    // shared by every job there is.
    //
    // It reached the suite as `sts_directory_bulk_load_scim`: `4999 of 5000
    // SCIM creates were accepted`, the one refusal `502 … connect EAGAIN
    // /tmp/sts-workers-*/w2.sock`. **Not a rejected write — a request that
    // never reached a worker**, answered with a sentence telling the caller it
    // could simply be made again, which is a thing this service could have
    // done for itself if the body were replayable and is not.
    //
    // **THE FRONT PROCESS'S BOUND IS NOT THIS**, and the two must not be
    // confused: `workers.maxSockets` caps how many connections it may have
    // OPEN at once, and that job issues its five thousand creates one at a
    // time, so no per-worker cap was ever close to being reached by it. This
    // is the queue those connections land in.
    //
    // 1024 rather than a setting: this is the depth of a queue inside one
    // machine between two processes of one service, and there is nothing an
    // operator could usefully know that would make a different number right.
    // ---------------------------------------------------------------------
    this.server.listen({ path: this.socketPath, backlog: 1024 }, () => {
      clearTimeout(this.startTimer);
      clearTimeout(this.giveUpTimer);
      // The socket is created with the process umask, which on a shared
      // machine could be world-writable. Narrowed to the owner: anything that
      // can write to this socket can make a request AS THE FRONT PROCESS,
      // bypassing every check the front process makes before it dispatches.
      try {
        fs.chmodSync(this.socketPath, 0o600);
      } catch (e) {
        // Reported rather than fatal: a filesystem that does not carry modes
        // is not a reason to refuse to serve, and the socket is in a directory
        // that is itself owner-only.
        log.warn(errorCodes.tag('STS-WORKER-0010') +
                 'request_worker: could not narrow the mode on ' +
                 this.socketPath + ', so it keeps the process umask: ' +
                 e.message);
      }
      log.info('request_worker ' + WorkerChannel.id() + ': ready on ' +
               this.socketPath + '. It holds NO protocol port — every ' +
               'listener is the front process\'s.');
      this.report({ ready: true, pid: WorkerChannel.id(),
                    socket: this.socketPath });
    });
    log.debug('Leaving RequestWorker.bindSocket().');
  }

  // One message to the front process. Wrapped because a worker whose channel
  // has gone cannot do anything about it and must not die reporting that it
  // cannot.
  /**
   * Sends one message to the front process, logging rather than throwing when
   * the channel has gone.
   *
   * @param message - the message to send
   */
  report(message: Record<string, unknown>): void {
    const { log, errorCodes } = this.deps;
    log.debug('Entering RequestWorker.report().');
    try {
      WorkerChannel.send(message);
    } catch (e) {
      log.warn(errorCodes.tag('STS-WORKER-0034') +
               'request_worker: could not reach the front process: ' +
               e.message);
    }
    log.debug('Leaving RequestWorker.report().');
  }

  // ---------------------------------------------------------------------------
  // GOING AWAY. The front process closes the channel; this worker stops
  // accepting, lets what it is holding finish, and unlinks its socket.
  //
  // The unlink matters more here than it would for a TCP port: a socket file
  // that outlives its process is a path the next worker cannot bind, and
  // `start()` above removes a stale one for exactly that reason. Both halves
  // are kept — tidy on the way out, tolerant on the way in — because a worker
  // that was KILLED never runs this at all.
  // ---------------------------------------------------------------------------
  /**
   * Stops accepting, lets requests in flight finish, unlinks the socket and
   * exits the process.
   */
  stop(): void {
    const { log } = this.deps;
    log.debug('Entering RequestWorker.stop(). inFlight=' + this.inFlight);
    if (!this.server) {
      this.cleanup();
      this.releaseThenExit();
      log.debug("Leaving RequestWorker.stop().");
      return;
    }
    this.server.close(() => {
      this.cleanup();
      log.info('request_worker ' + WorkerChannel.id() + ': served ' +
               this.served + ' request(s); exiting.');
      this.releaseThenExit();
    });
    // `close()` waits for open keep-alive connections, and the front process
    // holds them open on purpose. They are ended so that a drain finishes in
    // the time the front process is willing to wait rather than in the
    // keep-alive timeout.
    if (typeof this.server.closeIdleConnections === 'function') {
      this.server.closeIdleConnections();
    }
    log.debug('Leaving RequestWorker.stop().');
  }

  // ---------------------------------------------------------------------------
  // THE ORIGIN GIVEN BACK BEFORE THE THREAD ENDS (#617, 2026-10-14). A worker
  // held its persistence origin's claim until it lapsed, so after a container
  // restart the worker that took its slot waited for it (2 s on 8081, up to
  // 30 s). `persistence.releaseOrigin()` writes what is owed and gives the
  // claim back; it is given RELEASE_WAIT_MS and no more, because the front
  // process kills a worker that has not exited within its drain time, and a
  // claim left behind only costs the successor the wait it always had.
  // ---------------------------------------------------------------------------
  private releaseThenExit(): void {
    const { log } = this.deps;
    log.debug("Entering RequestWorker.releaseThenExit().");
    let done = false;
    const exit = (): void => {
      log.debug("Entering exit().");
      if (done) {
        log.debug("Leaving exit(). Already exiting.");
        return;
      }
      done = true;
      log.debug("Leaving exit().");
      process.exit(0);
    };
    // ITS OWN FLUSH SETTLES FIRST (#1934's follow-up). A worker retired
    // because that flush was stuck, or stopped while one was out, would
    // otherwise be gone RELEASE_WAIT_MS later with the statement still in
    // flight and the writes in it — a revocation among them — nowhere but
    // in this thread's memory. `settleOwnFlush()` waits for it to land or
    // fail, bounded by the instant persistence gives it up on, which is the
    // same instant the front process's retirement waits for; a flush that
    // fails leaves its writes dirty for releaseOrigin()'s own flush below.
    let timer: any = null;
    const persistence = require('../persistence/persistence');
    Promise.resolve().then(function (): any {
      return typeof persistence.settleOwnFlush === 'function'
        ? persistence.settleOwnFlush() : true;
    }).then(function (settled: any): void {
      if (!settled) {
        log.error(errorCodes.tag('STS-WORKER-0057') + 'request_worker ' +
                  WorkerChannel.id() + ': its own flush did not settle ' +
                  'within the bound persistence gives it, so it exits with ' +
                  'that flush still out; the writes in it may not have ' +
                  'reached the store.');
      }
    }, function (e: any): void {
      log.debug("Caught in RequestWorker.releaseThenExit(): " +
                ((e && e.message) || e));
    }).then(function (): any {
      timer = setTimeout(exit, RELEASE_WAIT_MS);
      return persistence.releaseOrigin();
    }).then(function (): void {
      clearTimeout(timer);
      exit();
    }, function (e: any): void {
      log.debug("Caught in RequestWorker.releaseThenExit(): " +
                ((e && e.message) || e));
      clearTimeout(timer);
      exit();
    });
    log.debug("Leaving RequestWorker.releaseThenExit().");
  }

  private cleanup(): void {
    const { log } = this.deps;
    log.debug("Entering RequestWorker.cleanup().");
    try {
      fs.unlinkSync(this.socketPath);
    } catch (e) {
      // Already gone, which is the ordinary case when several things tidy up.
      log.debug("Caught in RequestWorker.cleanup(): " +
                ((e && e.message) || e));
    }
    log.debug("Leaving RequestWorker.cleanup().");
  }

  /**
   * Registers the handler for one kind of operation.
   *
   * A handler may return a value or a promise.
   * @param kind - the operation's name
   * @param fn - the handler
   * @throws an Error when `fn` is not a function or the kind is already
   *   registered
   */
  register(kind: string, fn: OperationHandler): void {
    const { log } = this.deps;
    log.debug("Entering RequestWorker.register().");
    if (typeof fn !== 'function') {
      throw new Error('request_worker: the "' + kind + '" operation needs a ' +
        'function.');
    }
    if (this.operations.has(kind)) {
      // A SECOND registration is a bug rather than an override: two modules
      // answering to one kind means the answer depends on require order,
      // which is exactly the class of thing this repository writes rules to
      // prevent.
      throw new Error('request_worker: the "' + kind + '" operation is ' +
        'already registered. Two answers to one kind would be decided by ' +
        'require order.');
    }
    this.operations.set(kind, fn);
    log.debug('register(): worker ' + WorkerChannel.id() + ' answers "' + kind +
              '".');
    log.debug("Leaving RequestWorker.register().");
  }

  // The announcement, made ONCE per operation however it ended. **Including
  // when it ended in a refusal**, and that is not tidiness: a refused LDAP add
  // is a handler that ran, and a handler that ran may have written an audit
  // row — the refusal is exactly what that row records. Announcing only on
  // success would leave the ticket for a refused operation outstanding for
  // ever, which is the wedge again.
  private operationFinished(ticket: number, settled?: boolean): void {
    const { log, errorCodes } = this.deps;
    log.debug("Entering RequestWorker.operationFinished().");
    if (!this.announcer) {
      log.debug("Leaving RequestWorker.operationFinished().");
      return;
    }
    try {
      this.announcer.noteOperationFinished(ticket, settled);
    } catch (e) {
      // Bookkeeping must not fail the operation the client is waiting on —
      // the same guard publishConnections() makes on the other side of this
      // seam.
      log.warn(errorCodes.tag('STS-WORKER-0035') +
               'request_worker: an operation could not be announced: ' +
               e.message + '. A reader may wait the full barrier bound for ' +
               'it.');
    }
    log.debug("Leaving RequestWorker.operationFinished().");
  }

  // One operation, and its answer on the channel. A FAILED operation is a
  // MESSAGE and not a crash, for the reason worker.js gives about its own
  // jobs: a refusal is something the caller has to turn into a protocol
  // error, and a worker that exited instead would turn every one of those
  // into a restart plus a client waiting for ever on a raw socket.
  private handleOperation(message: any): void {
    const { log } = this.deps;
    log.debug('Entering RequestWorker.handleOperation(). kind=' +
              message.kind);
    const ticket = Number(message.ticket) || 0;
    // THE KEYS FIRST (#626), whatever the operation turns out to be: the
    // front process counted them sent. It sent this write without the read
    // barrier's pull, and named instead the windowed directory rows other
    // processes committed since this worker last caught up: they are
    // applied as the pull would apply them, and where they cannot be (no
    // window here, an unreadable store) the pull runs after all. Every
    // operation behind them waits — see `applyingStaleKeys`.
    if (Array.isArray(message.staleKeys) && message.staleKeys.length) {
      const persistence = require('../persistence/persistence');
      const keys = message.staleKeys;
      const before = this.applyingStaleKeys || Promise.resolve();
      const applying: Promise<void> = before.then(function () {
        return persistence.applyStaleKeys(keys);
      }).then(function (applied: boolean) {
        return applied ? null : persistence.syncNow();
      }).catch(function (e: any) {
        // applyStaleKeys() and syncNow() resolve rather than reject; this is
        // a defect, and the operation still runs, as it would have after a
        // pull that failed.
        log.debug("Caught in RequestWorker.handleOperation(): " +
                  ((e && e.message) || e));
      }).then(() => {
        if (this.applyingStaleKeys === applying) {
          this.applyingStaleKeys = null;
        }
      });
      this.applyingStaleKeys = applying;
    }
    const fn = this.operations.get(message.kind);
    if (!fn) {
      // NOT ANNOUNCED, and this is the one path that must not be: no handler
      // ran, so nothing was written, and the front process releases this
      // ticket rather than arming it — exactly as proxy() does for a request
      // a worker never answered. Announcing here would arm a ticket for a
      // flush that covers nothing.
      WorkerChannel.send({ operation: true, id: message.id, ok: false,
        ran: false,
        error: 'this worker does not answer to the "' + message.kind +
          '" operation. It answers to: ' +
          (Array.from(this.operations.keys()).join(', ') || '(nothing)') +
          '.',
        errorName: 'Error' });
      log.debug('Leaving RequestWorker.handleOperation(). No such ' +
                'operation.');
      return;
    }
    if (this.applyingStaleKeys) {
      const waitFor = this.applyingStaleKeys;
      log.debug('Leaving RequestWorker.handleOperation(). After the keys.');
      waitFor.then(() => {
        this.runOperation(message, fn, ticket);
      });
      return;
    }
    this.runOperation(message, fn, ticket);
    log.debug('Leaving RequestWorker.handleOperation(). Running.');
  }

  // The operation's handler, and its answer on the channel: the second half
  // of handleOperation(), run at once or once the keys it waits for are in.
  private runOperation(message: any, fn: OperationHandler,
                       ticket: number): void {
    const { log } = this.deps;
    log.debug('Entering RequestWorker.runOperation(). kind=' + message.kind);
    let result;
    // A PART, ahead of the answer, on the same channel and so in order
    // before it (#616). The front process hands it to whoever is waiting
    // for this id and keeps waiting; a part after the answer is impossible,
    // since the answer is sent last.
    const emit = (part: any): void => {
      WorkerChannel.send({ operation: true, id: message.id, partial: true,
                           result: part });
    };
    try {
      result = fn(message.args, emit);
    } catch (e) {
      // It RAN, so it is announced: a handler that threw part way through may
      // still have written.
      this.operationFinished(ticket);
      WorkerChannel.send({ operation: true, id: message.id, ok: false,
                           ran: true,
                     error: e.message, errorName: e.name || 'Error' });
      log.debug('Leaving RequestWorker.runOperation(). It threw.');
      return;
    }
    Promise.resolve(result).then((value) => {
      // SETTLED: the handler reached its answer, after any commit it was
      // held for, so the ticket is announced with it (#620).
      this.operationFinished(ticket, true);
      WorkerChannel.send({ operation: true, id: message.id, ok: true, ran: true,
                     result: value });
    }, (e) => {
      this.operationFinished(ticket);
      WorkerChannel.send({ operation: true, id: message.id, ok: false,
                           ran: true,
                     error: e.message, errorName: e.name || 'Error' });
    });
    log.debug('Leaving RequestWorker.runOperation(). Running.');
  }

  // ---------------------------------------------------------------------------
  // THE READ BARRIER, asked for by the front process before this worker serves
  // a request that must see somebody else's write.
  //
  // It is the front process that knows a write happened — it proxied it — and
  // this worker that knows whether it has caught up. So the front process asks
  // and this answers; neither could decide it alone.
  //
  // It ALWAYS replies, including when it could not catch up, because the front
  // process is holding a request open waiting for this and a silence would be
  // a hung client rather than a slow one.
  // ---------------------------------------------------------------------------
  private handleSync(message: any): void {
    const { log, errorCodes } = this.deps;
    log.debug('Entering RequestWorker.handleSync(). id=' + message.id);
    const persistence = require('../persistence/persistence');
    persistence.syncNow().then(function (state: any) {
      // `caughtUp` and `coordinating` are what the front reads (2026-11-14):
      // a round that gave up at syncNow()'s deadline is `ok` and still
      // behind, and the front asks again rather than stamping this worker
      // current (request_pool.js, A BARRIER THAT RUNS OUT IS A REFUSAL).
      WorkerChannel.send({ sync: true, id: message.id, ok: true,
                     applied: state.applied, caughtUp: state.caughtUp,
                     coordinating: state.coordinating });
      log.debug('Leaving RequestWorker.handleSync(). applied=' +
                state.applied);
    }, function (err: any) {
      // syncNow() resolves rather than rejects, so this is a defect here
      // rather than a store that is unwell. Answered anyway, for the reason
      // above.
      log.error(errorCodes.tag('STS-WORKER-0036') +
                'request_worker: the read barrier threw: ' + err.message);
      WorkerChannel.send({ sync: true, id: message.id, ok: false,
                     error: err.message });
    });
    log.debug("Leaving RequestWorker.handleSync().");
  }

  // The three process-level listeners every loader of this module installs,
  // as it always did at load: the channel's stop / sync / operation messages,
  // the channel closing, and the status signal.
  /**
   * Installs the channel's listener: the front process's stop, sync,
   * operation and status messages.
   */
  listen(): void {
    const { log } = this.deps;
    log.debug("Entering RequestWorker.listen().");
    WorkerChannel.on((message: any) => {
      if (message && message.stop) {
        this.stop();
        return;
      }
      if (message && message.sync) {
        this.handleSync(message);
        return;
      }
      if (message && message.operation) {
        this.handleOperation(message);
        return;
      }
      if (message && message.poolStatus) {
        this.reportPoolStatus(message);
        return;
      }
      if (message && message.collectGarbage) {
        this.collectGarbage(message);
        return;
      }
      if (message && message.schedulerRun) {
        this.runSchedulerJob(message);
        return;
      }
      if (message && message.schedulerFence) {
        this.fenceSchedulerJob(message);
        return;
      }
      if (message && message.schedulerRenew) {
        this.renewSchedulerJob(message);
      }
    });

    // NO 'disconnect' AND NO SIGUSR2 SINCE #364. A thread's channel does not
    // close under it — the front process ending ends the thread with it —
    // and a thread receives no signal. The front's own counters are what
    // Worker Pools reports; nothing ever sent the status signal.
    log.debug("Leaving RequestWorker.listen().");
  }

  // THIS PROCESS'S OWN MEMORY AND CPU TIME (#329, 2026-09-28), for
  // Monitoring → Worker Pools and Node Health: `process.memoryUsage()` and
  // `process.cpuUsage()`, which only the process itself can read — the heap
  // figures in particular are nowhere in `/proc`. (Until #363 the answer
  // also carried this worker's own post-quantum pool, which is gone.)
  /**
   * Answers the front process's `{ poolStatus }` question with this
   * process's `process.memoryUsage()` and `process.cpuUsage()`.
   *
   * @param message - the question, carrying the id to answer under
   */
  reportPoolStatus(message: any): void {
    const { log } = this.deps;
    log.debug("Entering RequestWorker.reportPoolStatus().");
    // IN A THREAD (#364) `rss` and the CPU time are the WHOLE PROCESS's, the
    // same in every thread; only the heap figures are this isolate's. They
    // are sent as read, and Node Health draws a thread's heap only.
    let memory: unknown = null;
    let cpu: unknown = null;
    let error = '';
    try {
      memory = process.memoryUsage();
      cpu = process.cpuUsage();
    } catch (e) {
      log.debug("Caught in RequestWorker.reportPoolStatus(): " +
                ((e && e.message) || e));
      // `memoryUsage()` reads /proc on Linux and can fail for want of a
      // file descriptor; the answer still goes back, with the reason.
      error = String((e && e.message) || e);
    }
    this.report({ poolStatus: true, id: message.id, pid: WorkerChannel.id(),
                  error: error || null, memory: memory, cpu: cpu,
                  uptimeS: Math.round(process.uptime()) });
    log.debug("Leaving RequestWorker.reportPoolStatus().");
  }

  // ---------------------------------------------------------------------------
  // A CLUSTER JOB'S BODY, RUN HERE FOR THE SCHEDULER'S LEADER (#408).
  //
  // The leader — a front process — keeps the lease, the claim, the fence and
  // the time limit, and hands this worker `{ schedulerRun, runId, jobId,
  // realm, trigger, params, clockOffsetMs, deadlineMs, grantUntilMs }`
  // (and `{ schedulerRenew }` while it runs, #1305); `cluster/scheduler.ts`'s
  // `runDelegated()` runs the job and this answers `{ schedulerRunDone,
  // runId, ok, result | error, code, why }` (or `unknownJob`, which sends the
  // job back to the front's thread).
  //
  // **THE COMMIT IS ANNOUNCED BEFORE THE ANSWER.** What the job wrote is
  // journalled like a request's write, but no request finished here to make
  // `CommitAnnouncer` say so, and until it is said the pool's read-your-write
  // generation does not move: another worker would be told it is current
  // without the job's writes. So the job's writes are flushed first and the
  // commit announced on the same channel, ahead of the answer — the leader
  // writes the outcome only after the pool has learnt there is something to
  // sync.
  // ---------------------------------------------------------------------------
  /**
   * Runs a cluster job's body for the scheduler's leader and answers it.
   *
   * @param message - the leader's request
   */
  runSchedulerJob(message: any): void {
    const { log, errorCodes } = this.deps;
    log.debug("Entering RequestWorker.runSchedulerJob(). " + message.runId);
    const scheduler = require('../cluster/scheduler');
    const persistence = require('../persistence/persistence');
    const runId = String(message.runId || '');
    const report = (answer: any): void => {
      this.report(Object.assign({ schedulerRunDone: true, runId: runId },
                                answer || {}));
    };
    // OUTSIDE ANY REQUEST'S DIRECTORY BUDGET (#692): a body is no request's,
    // and the channel's message is not delivered inside one today; said
    // here so that a later change to how messages arrive cannot hand a job
    // a console request's spent budget (`common/sync_query.ts`).
    //
    // **THIS WORKER CATCHES UP FIRST** (GitHub Actions run 43913216604,
    // mariadb mode). The run was queued after writes other workers made — an
    // administrator's setting, then "run now" — and nothing held this worker
    // to them: a request waits at the pool's read barrier, a body handed over
    // the channel did not. `sts_post_login_activities` turned a realm's mail
    // transport off, ran the reminder job 300 ms later, and the body here
    // still read the transport on and held two people back instead of saying
    // STS-AUTHN-0495. syncNow() resolves rather than rejects and gives up at
    // its own deadline, which counts against the job's time limit; a body is
    // background work and can spend it.
    const started: Promise<any> = Promise.resolve()
      .then(() => persistence.syncNow())
      .then(null, (e: any) => {
        log.debug("Caught in RequestWorker.runSchedulerJob(): " +
                  ((e && e.message) || e));
      })
      .then(() => require('./sync_query').outsideBudget(
        () => scheduler.runDelegated(message)));
    started.then((answer: any) => {
      if (answer && (answer.unknownJob || answer.unknownRealm)) {
        report(answer);
        return;
      }
      return Promise.all([
        Promise.resolve().then(() => persistence.flush()),
        Promise.resolve().then(() => persistence.flushMinted())
      ]).then(() => {
        this.announceCommitted();
      }, (e: any) => {
        // THE OUTCOME STILL GOES BACK: the run happened, and the next
        // request's announcement covers its writes. Said, because a reader
        // may be told it is current before them.
        log.warn(errorCodes.tag('STS-WORKER-0032') + 'request_worker: the ' +
                 'writes of scheduler run ' + runId + ' could not be ' +
                 'flushed before it answered: ' +
                 String((e && e.message) || e).replace(/\.+$/, '') + '.');
      }).then(() => {
        report(answer);
      });
    }).catch((e: any) => {
      // runDelegated() never rejects; a throw from report() is the channel
      // gone, which the leader learns from this worker's exit.
      log.debug("Caught in RequestWorker.runSchedulerJob(): " +
                ((e && e.message) || e));
    });
    log.debug("Leaving RequestWorker.runSchedulerJob().");
  }

  // The commit announcement a finished request would have made: at once where
  // the store holds answers for their commit (postgres), otherwise after the
  // flush the announcer runs itself.
  private announceCommitted(): void {
    const { log } = this.deps;
    log.debug("Entering RequestWorker.announceCommitted().");
    const announcer = this.announcer;
    if (announcer && !announcer.announceAnswered(0)) {
      announcer.announceWhenCommitted();
    }
    log.debug("Leaving RequestWorker.announceCommitted().");
  }

  /**
   * Tells the job running `message.runId` here that it no longer owns its
   * run: the leader timed it out, lost its lease, saw its realm removed or
   * saw another attempt take the row over.
   *
   * @param message - `{ schedulerFence, runId }`
   */
  fenceSchedulerJob(message: any): void {
    const { log } = this.deps;
    log.debug("Entering RequestWorker.fenceSchedulerJob().");
    require('../cluster/scheduler').fenceDelegated(String(message.runId ||
                                                          ''));
    log.debug("Leaving RequestWorker.fenceSchedulerJob().");
  }

  /**
   * Renews the grant of the job running `message.runId` here (#1305): the
   * leader still owns the run. Carries why its job was switched off, if it
   * was, after which the job no longer owns the run either.
   *
   * @param message - `{ schedulerRenew, runId, untilMs, off }`
   */
  renewSchedulerJob(message: any): void {
    const { log } = this.deps;
    log.debug("Entering RequestWorker.renewSchedulerJob().");
    require('../cluster/scheduler').renewDelegated(
      String(message.runId || ''), Number(message.untilMs) || 0,
      String(message.off || ''));
    log.debug("Leaving RequestWorker.renewSchedulerJob().");
  }

  // A FULL GARBAGE COLLECTION OF THIS THREAD'S ISOLATE (#611), for
  // Monitoring → Node Health's Collect buttons. A worker thread is an isolate
  // of its own, so the front process cannot collect its heap; it asks over
  // the channel, and this answers with what `common/heap_collector.ts`
  // measured — the heap before and after, and the pause. The collection is
  // synchronous: this thread serves nothing while it runs, which is what the
  // page says before the button is pressed.
  /**
   * Answers the front process's `{ collectGarbage }` question: runs a full
   * garbage collection of this thread's isolate and reports its heap before
   * and after.
   *
   * @param message - the question, carrying the id to answer under
   */
  collectGarbage(message: any): void {
    const { log, errorCodes } = this.deps;
    log.debug("Entering RequestWorker.collectGarbage().");
    const collection = HeapCollector.collect(log);
    if (!collection.ok) {
      log.error(errorCodes.tag('STS-CORE-0158') + 'request_worker: a ' +
                'garbage collection asked for by Monitoring → Node Health ' +
                'did not run: ' + collection.error);
    }
    this.report({ collectGarbage: true, id: message.id,
                  pid: WorkerChannel.id(), collection: collection });
    log.debug("Leaving RequestWorker.collectGarbage().");
  }

  // ---------------------------------------------------------------------------
  // A WORKER WAITS TO BE TOLD WHAT IT IS BEFORE IT LOADS ANYTHING.
  //
  // The socket path used to come in `process.argv` and the whole stack loaded
  // at once. It cannot any more, because the front process also has to hand
  // over the SERVER CERTIFICATE — every process in this service must present
  // and pin the same one, or `/admin` and `/portal`, which dial back in as
  // OpenID Connect relying parties, fail TLS against themselves. See
  // tls_server.js.
  //
  // The material arrives over IPC rather than in the fork's environment on
  // purpose: a private key in the environment is readable from
  // `/proc/<pid>/environ` by anything running as this user, and an assignment
  // made after start is not. It is put in `process.env` HERE, before the first
  // require of the stack, because that is the one channel a module read at
  // load time can be reached through without every module learning about the
  // pool.
  // ---------------------------------------------------------------------------
  /**
   * Waits for the front process's `begin` message, which carries the socket
   * path and the server certificate, before loading anything.
   */
  waitForBegin(): void {
    const { log } = this.deps;
    log.debug("Entering RequestWorker.waitForBegin().");
    this.startListener = WorkerChannel.on(this.onStart);
    log.debug("Leaving RequestWorker.waitForBegin().");
  }

  // What WorkerChannel.on() installed for `onStart`, which is what off() takes.
  private startListener: ((message: any) => void) | null = null;

  // A PROPERTY rather than a method, so that the listener removed below is the
  // very function that was added.
  private readonly onStart = (message: any): void => {
    const { log } = this.deps;
    log.debug("Entering RequestWorker.onStart().");
    if (!message || !message.begin) {
      log.debug("Leaving RequestWorker.onStart().");
      return;
    }
    WorkerChannel.off(this.startListener);
    this.startListener = null;
    this.begin(message);
    log.debug("Leaving RequestWorker.onStart().");
  };

  private begin(message: any): void {
    const { log } = this.deps;
    log.debug("Entering RequestWorker.begin().");
    if (message.tls && message.tls.certPem && message.tls.keyPem) {
      process.env.STS_TLS_SERVER_CERT_PEM = message.tls.certPem;
      process.env.STS_TLS_SERVER_KEY_PEM = message.tls.keyPem;
      // THE CHAIN AND THE ANCHOR (2026-09-11). **PUBLIC MATERIAL**, so unlike
      // the key above there is nothing lost by their being readable in
      // `/proc/<pid>/environ` — a chain travels in every TLS handshake and an
      // anchor is published at `GET /tls/server-certificate`. They are here
      // because a worker that has the leaf alone builds no path and pins a
      // Root of its own making; see tls/tls_server.js's handedInCertificate().
      if (message.tls.chainPem && message.tls.chainPem.length) {
        // **CONCATENATED, NOT JOINED ON A SEPARATOR.** The first version used
        // a NUL between them, on the reasoning that a PEM contains newlines
        // and so a newline could not delimit one. NUL is the one byte an
        // environment variable cannot carry — it is a C string, so the value
        // is TRUNCATED at the first one — and the worker got the Issuing CA
        // and silently lost the Intermediate. It reported `1 chain
        // certificate(s)` where there were two, which is the only reason it
        // was noticed.
        //
        // Concatenated PEMs are self-delimiting: every certificate ends with
        // `-----END CERTIFICATE-----`, which is how `/tls/server-certificate`
        // already publishes a bundle and how every reader in this repository
        // already splits one. There was never a separator to choose.
        process.env.STS_TLS_SERVER_CHAIN_PEM = message.tls.chainPem.join('');
      }
      if (message.tls.trustAnchorPem) {
        process.env.STS_TLS_SERVER_ANCHOR_PEM = message.tls.trustAnchorPem;
      }
      // THE OTHER LEAVES THE SOCKET PRESENTS (#248) — an ML-DSA certificate
      // beside the RSA one — concatenated for the chain's reason, and public
      // for the same one. The SAML metadata a worker serves publishes them.
      if (message.tls.extraCertPems && message.tls.extraCertPems.length) {
        process.env.STS_TLS_SERVER_EXTRA_CERTS_PEM =
          message.tls.extraCertPems.join('');
      }
    }
    // -------------------------------------------------------------------
    // THE SIGNING KEYS, ON THE SAME CHANNEL AND FOR THE SAME REASON.
    //
    // Not through `process.env` like the certificate above: that trick works
    // because tls_server.js reads those two variables at load, and there is no
    // equivalent single read here — a realm's keys are made lazily, per realm,
    // for realms that do not exist yet. So the keystore is seeded directly and
    // the publisher is installed BEFORE `start()` requires the stack, because
    // the stack generates the default realm's keys on the way up and that
    // generation has to be able to reach the parent.
    //
    // `require` here rather than at the top of the file: nothing of the service
    // is loaded until this message arrives, which is this module's whole shape.
    // -------------------------------------------------------------------
    const keystore = require('./keystore');
    // THE KEY-ENCRYPTION KEY FIRST: `persistence_minted.js` reads
    // hasEphemeralKek() to decide whether it is on at all, and that decision is
    // made while the stack below loads.
    if (message.kek) {
      keystore.useEphemeralKek(message.kek);
    }
    // (The OID4VCI request-encryption key used to arrive here, into the
    // environment. It is a member of every realm's key set since 2026-09-12,
    // so it arrives in `message.keys` below with the rest of each set.)
    // The BBS pair used to arrive here too; it is a member of every realm's
    // key set since 2026-09-22 (#49 P5), so it arrives in `message.keys`.
    (message.keys || []).forEach(function (one: any) {
      if (one && one.realm && one.blob) {
        keystore.adoptShared(one.realm, one.blob);
      }
    });
    // THE CERTIFICATE AUTHORITIES, ON THE SAME CHANNEL AND FOR THE SAME
    // REASON. A hierarchy is built by an operator pressing a button on ONE
    // worker; without this a client assertion signed by a certificate that
    // worker issued would fail to chain on any of the others, which is the
    // shape of the signing-key defect keystore.js's shared-key block records.
    (message.pki || []).forEach(function (one: any) {
      if (one && one.realm) {
        keystore.adoptPki(one.realm, one.chain);
      }
      // Held (sealed) or refused: the bytes the message carried are zeroed
      // either way (#2361's follow-up).
      keystore.wipePkiPlain(one && one.chain);
    });
    keystore.setKeyPublisher(function (realmId: string, blob: unknown,
                                       options: any) {
      try {
        // `confirmed` (#46): the set is the store's answer, not this
        // process's offer — see request_pool.js's receivePublishedKeys().
        WorkerChannel.send({ publishKeys: { realm: realmId, blob: blob,
                                      confirmed: !!(options &&
                                                    options.confirmed) } });
      } catch (e) {
        // The parent has gone; this worker is about to be told so. Its keys
        // stay its own, which is correct for a process on its way out.
        log.debug("Caught in a callback in RequestWorker.begin(): " +
                  ((e && e.message) || e));
      }
    });
    // A NEW GENERATION IS ASKED OF THE FRONT PROCESS FIRST (#1392's review),
    // where no store arbitrates: two workers minting one set's next key at
    // once must not both publish it. The answer arrives on the listener
    // below, as `keysDecision`, after any correction the front sent. A front
    // that does not answer within the wait is a refusal (a per-request
    // timeout, not periodic work).
    const proposals = new Map<number, (answer: any) => void>();
    let proposalSeq = 0;
    keystore.setKeyProposer(function (realmId: string, blob: unknown) {
      return new Promise(function (resolve: (answer: any) => void) {
        proposalSeq += 1;
        const id = proposalSeq;
        const timer = setTimeout(function () {
          if (proposals.delete(id)) {
            resolve({ won: false, blob: null,
                      why: 'the front process did not answer' });
          }
        }, KEY_PROPOSAL_WAIT_MS);
        proposals.set(id, function (answer: any) {
          clearTimeout(timer);
          resolve(answer);
        });
        try {
          WorkerChannel.send({ proposeKeys: { id: id, realm: realmId,
                                              blob: blob } });
        } catch (e) {
          // The parent has gone: nothing can decide, so nothing changes.
          log.debug("Caught in a callback in RequestWorker.begin(): " +
                    ((e && e.message) || e));
          proposals.delete(id);
          clearTimeout(timer);
          resolve({ won: false, blob: null, why: 'no front process' });
        }
      });
    });
    keystore.setPkiPublisher(function (realmId: string, chain: unknown) {
      try {
        WorkerChannel.send({ publishPki: { realm: realmId,
                                           chain: chain || null } });
      } catch (e) {
        // Same case, same answer: the parent has gone and this worker is on
        // its way out.
        log.debug("Caught in a callback in RequestWorker.begin(): " +
                  ((e && e.message) || e));
      }
    });
    // A LATE ARRIVAL, or a correction: another process generated this realm's
    // keys first and the parent is telling us which set the service uses. It
    // replaces whatever this process holds — see receivePublishedKeys().
    //
    // THE DIRECTORY'S CONNECTION LIST ARRIVES ON THIS SAME LISTENER, and is
    // handed straight to `ldap_server.js` — see installDirectoryMirror() for
    // what it is for and why this process cannot work it out for itself.
    WorkerChannel.on(function (later: any) {
      if (later && later.adoptKeys && later.adoptKeys.realm) {
        keystore.adoptShared(later.adoptKeys.realm, later.adoptKeys.blob);
      }
      if (later && later.keysDecision) {
        RequestWorker.settleKeysDecision(proposals, later.keysDecision,
                                         keystore);
      }
      // A hierarchy built, rebuilt or thrown away somewhere else. `chain` is
      // null for the last of those, and adoptPki() reads that as a removal —
      // a worker still holding a CA the operator deleted would go on issuing
      // from it.
      if (later && later.adoptPki && later.adoptPki.realm !== undefined) {
        keystore.adoptPki(later.adoptPki.realm, later.adoptPki.chain);
        keystore.wipePkiPlain(later.adoptPki.chain);
      }
      // THE FRONT PROCESS RE-ISSUED THE LISTENER CERTIFICATE (2026-09-12).
      //
      // The one this process was handed at fork travelled in `process.env`
      // before the TLS module was loaded, which is a snapshot; when the
      // hierarchy is rebuilt — on a worker, by an operator, through
      // /admin/pki — the front process re-issues the leaf its socket presents
      // and sends the new one here. Without this a worker goes on PINNING the
      // previous certificate, and the first thing to notice is its own OpenID
      // Connect back channel failing with `unable to get local issuer
      // certificate` — which is /admin and /portal answering 400 at their own
      // callback. See common/request_pool.js's reconcileTheListener().
      //
      // No private key comes with it and none is needed: this process pins and
      // reports this certificate, and never presents it.
      if (later && later.adoptServerCertificate) {
        require('../tls/tls_server')
          .adoptServerCertificate(later.adoptServerCertificate);
      }
      if (later && later.ldapConnections) {
        require('../ldap/ldap_server').setConnectionMirror(
            later.ldapConnections);
      }
      // THE FRONT PROCESS'S SPIFFE LISTENERS (#337), after a reconcile.
      if (later && later.spiffeBindings) {
        require('../spiffe/spiffe_server').adoptBindings(later.spiffeBindings);
      }
    });
    try {
      this.start(message.socket || '');
      // AFTER start(), which is what loads the protocol stack: requiring the
      // directory before it would put this module in the position server.js
      // holds and register every `/admin/ldap/*` page at a point of this
      // file's choosing. Here it is a cache hit. The seed is the snapshot the
      // front process took when it forked this worker; every later change
      // arrives on the listener above.
      this.installDirectoryMirror(message.ldapConnections || []);
      // And the marker a revocation is said with (the review of #879), for
      // the same reason: the funnels that call it are loaded now.
      this.installRevokingMarker();
      this.installListenerRootMarker();
      // And the SPIFFE listeners as they were at fork (#337); every later
      // reconcile arrives on the listener above.
      if (message.spiffeBindings) {
        require('../spiffe/spiffe_server').adoptBindings(
          message.spiffeBindings);
      }
    } catch (e) {
      this.report({ ready: false, error: e.message });
    }
    log.debug("Leaving RequestWorker.begin().");
  }
}

// ---------------------------------------------------------------------------
// THIS PROCESS'S OWN WORKER — built here, once, because this file is an entry
// point (see the header). The process listeners are installed at load, as
// they always were, and the `begin` listener only when this file is the
// process's main module.
// ---------------------------------------------------------------------------
const worker = new RequestWorker(RequestWorker.defaultDeps());
worker.listen();
// A worker THREAD's main module (#364): `require.main === module` holds in a
// thread started on this file, and the channel exists only there.
if (require.main === module && WorkerChannel.inWorkerThread()) {
  worker.waitForBegin();
}

/**
 * A request worker's entry point: the process that runs the whole service on
 * a Unix socket behind the front process.
 *
 * Loading it builds this process's worker and installs its listeners; run as
 * the main module it also waits for `begin`.
 * @namespace
 */
export = {
  RequestWorker: RequestWorker,
  // THE HEADER THIS WORKER ASKS THE FRONT PROCESS ON, exported to be compared
  // with `request_pool.js`'s copy — see that file's export of the same name.
  LDAP_DROP_HEADER: LDAP_DROP_HEADER,
  // And the back-channel hint's, for the same comparison.
  PROTOCOL_WORKER_HEADER: PROTOCOL_WORKER_HEADER,
  // And the revoking answer's (the review of #879).
  REVOKING_HEADER: REVOKING_HEADER,
  SETTINGS_HEADER: SETTINGS_HEADER,
  LISTENER_ROOT_HEADER: LISTENER_ROOT_HEADER,
  markListenerAnswer: RequestWorker.markListenerAnswer,
  flagListenerRoot: RequestWorker.flagListenerRoot,
  // Runs `fn` as the request answered by `res` would run (#3102's test).
  runInResponse: function (res: http.ServerResponse, fn: () => any): any {
    log.debug('Entering runInResponse().');
    log.debug('Leaving runInResponse().');
    return currentResponse.run(res, fn);
  },
  installListenerRootMarker:
    worker.installListenerRootMarker.bind(worker) as
      RequestWorker['installListenerRootMarker'],
  // The marker's one decision, for a test with a response of its own.
  markRevokingAnswer: RequestWorker.markRevokingAnswer,
  // A key proposal's decision, early or late (#1392's review), for a test.
  settleKeysDecision: RequestWorker.settleKeysDecision,
  // Installing the directory mirror, exported so that a test can put this
  // process in the state a worker is in without forking one.
  installDirectoryMirror:
    worker.installDirectoryMirror.bind(worker) as
      RequestWorker['installDirectoryMirror'],
  start: worker.start.bind(worker) as RequestWorker['start'],
  stop: worker.stop.bind(worker) as RequestWorker['stop'],
  register: worker.register.bind(worker) as RequestWorker['register'],
  OPERATIONS: worker.operations
};
