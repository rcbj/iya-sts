// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/service.js
//
// ===========================================================================
// ONE THROWAWAY COPY OF THIS SERVICE, STARTED AND STOPPED BY A TEST RUN.
//
// Nothing in the in-process half of `tests/` needs this — the whole point of
// that half is that it drives modules IN PROCESS and binds no port (see
// tests/CLAUDE.md). This module exists for the report generator's OTHER half:
// the protocol jobs under `tests/protocol/` (they began as the parent's
// copies; maintained here since #430) that drive this service over HTTP,
// which `tests/tools/run-report.js` runs against the WORKING TREE rather
// than against the `sts/` gitlink the parent's own suite is pinned to.
// Those need a listener, and somebody has to own its lifetime.
//
// THREE THINGS HERE ARE NOT INCIDENTAL, and each is a mistake this repository
// has already made once:
//
//  1. **EIGHT PORTS, NOT ONE.** `STS_PORT` alone leaves the KDC, the Kerberos
//     test service, the plain-HTTP revocation listener, LDAP, LDAPS and
//     SPIFFE's two gRPC sockets on their defaults,
//     and a sibling stack is usually already holding them. A run that took
//     8081 from somebody's local stack would be a test suite that breaks the
//     machine it runs on.
//  2. **THE TWO SPIFFE UNIX SOCKETS ARE TURNED OFF RATHER THAN MOVED.** A
//     socket has ONE binder and the default path is shared; this service
//     removes a socket it finds there, warning that it might belong to another
//     copy, and leaves a dead file behind on exit — which leaves the other
//     instance listening on an orphaned inode that only a restart fixes.
//     `..._SOCKET_ENABLED=false` cannot do that; a path that is ignored
//     (because the variable was misspelled) falls back to the shared default,
//     which is exactly how that was discovered.
//  3. **IT IS STOPPED BY THE PID IT STARTED**, never by a pattern. `pkill -f`
//     on anything as generic as `node server.js` reaches into whatever else is
//     running on this machine, and matches the shell issuing it besides.
//
// `persistence.mode` is left at its default of `memory` deliberately: a run
// that persisted would be a run whose second pass started from the first
// pass's leavings.
//
// ---------------------------------------------------------------------------
// THIS IS NO LONGER THE ORDINARY WAY THAT SERVICE IS STARTED, SINCE 2026-08-28.
//
// A launcher brings up a CONTAINER and hands run-report.js its URL, so that
// the thing under test is the IMAGE rather than this machine's node_modules —
// ./run-tests.sh does, and ./local-run-tests.sh did (from
// docker-compose.yml) until it was removed on 2026-09-16. This module is what
// a bare run-report.js uses, what `./run-coverage.sh --no-docker` uses, and
// what every COVERAGE run uses of necessity: V8 writes its data from inside
// the process being measured, into a directory that process can write, so an
// instrumented service has to be one this runner started.
//
// So the three numbered decisions above are still live — every coverage run
// takes every one of them — and the lifetime rule is
// unchanged in both directions: this module's caller stops what this module
// started, and never touches a service it was merely handed.
// ===========================================================================

const { spawn } = require('child_process');
const fs = require('fs');
const net = require('net');
const path = require('path');
const dgram = require('dgram');
const http = require('http');
const https = require('https');

const bunyan = require('bunyan');
const serviceTrust = require('./service_trust');
const trust = require('./trust');

const REPO_ROOT = path.resolve(__dirname, '..', '..');

// This module is handed the caller's logger for the lines a PERSON reads (the
// ports it chose, the pid it started) and keeps one of its own for the
// Entering/Leaving pair, so that a function called before the caller's logger
// is in scope still says so.
const log = bunyan.createLogger({ name: 'service',
                                  level: process.env.LOG_LEVEL || 'info' });

// The eight listeners, in the order the offsets are handed out. The NAME is the
// environment variable this service reads for it —
// docs/v1.2.0/configuration.md's settings table is the authority for these
// spellings, and a misspelt one is SILENT: it is ignored and the listener takes
// its default port, which is the shared one.
//
// **THIS LIST IS POSITIONAL AND TWO ENTRIES WERE REMOVED FROM THE MIDDLE OF IT
// ON 2026-09-16.** `STS_TLS_PORT` and `STS_MTLS_PORT` sat at offsets 1 and 2,
// and the listeners they named — 8443 and 9443 — were deleted; a client
// certificate is presented to the main port now. Every offset below them moved
// down by two, which is safe ONLY because `instance.ports` is read by NAME and
// never by arithmetic. A caller that had written `base + 5` for the directory
// would have started dialling SPIFFE silently, which is exactly what the block
// at `start()` says the named map exists to prevent.
const PORT_VARS = [
  'STS_PORT',
  'KRB5_KDC_PORT',
  'LDAP_PORT',
  'LDAPS_PORT',
  'STS_SPIFFE_WORKLOAD_PORT',
  'STS_SPIFFE_SERVER_PORT',
  // The plain-HTTP revocation listener (2026-09-13). Last, and it was appended
  // here so that no offset above it moved — which was still true until the two
  // removals above, and is the reason a port somebody noted from an earlier
  // run may not be where they left it.
  'PKI_HTTP_PORT'
];

// The KDC is the one that binds UDP as well as TCP (RFC 4120 section 7.2.1),
// so a port that is free for TCP is not necessarily free for it.
const UDP_TOO = { KRB5_KDC_PORT: true };

// ---------------------------------------------------------------------------
// Is this port free, on this protocol? Answered by BINDING it, because that is
// the only question that matters and any other way of asking (parsing `ss`,
// keeping a registry) can disagree with the kernel.
// ---------------------------------------------------------------------------
function tcpFree(port) {
  log.debug("Entering tcpFree().");
  log.debug("Leaving tcpFree().");
  return new Promise(function (resolve) {
    const s = net.createServer();
    s.once('error', function () { resolve(false); });
    s.once('listening', function () {
      s.close(function () { resolve(true); });
    });
    s.listen(port, '0.0.0.0');
  });
}

function udpFree(port) {
  log.debug("Entering udpFree().");
  log.debug("Leaving udpFree().");
  return new Promise(function (resolve) {
    const s = dgram.createSocket('udp4');
    s.once('error', function () { resolve(false); });
    s.once('listening', function () {
      s.close(function () { resolve(true); });
    });
    s.bind(port, '0.0.0.0');
  });
}

// ---------------------------------------------------------------------------
// A block of `PORT_VARS.length` consecutive ports that are ALL free, or null
// after enough tries. Consecutive rather than that many independent ones so
// that a person reading `ss` while a run is going can see at a glance which
// ports belong to it — and so the log line that reports them is one range
// rather than a list.
// ---------------------------------------------------------------------------
async function findPortBlock(preferredBase, log) {
  log.debug('Entering findPortBlock().');
  const bases = [];
  if (preferredBase) {
    bases.push(Number(preferredBase));
  }
  // A spread of candidates well above the service's own defaults (8081, 8082,
  // 88, 389, 636, 8092, 8181) so a plain local stack is never touched.
  for (let i = 0; i < 40; i++) {
    bases.push(18100 + require('crypto').randomInt(400) * 10);
  }
  for (const base of bases) {
    let allFree = true;
    for (let i = 0; i < PORT_VARS.length; i++) {
      const port = base + i;
      /* eslint-disable no-await-in-loop */
      if (!(await tcpFree(port))) {
        allFree = false;
        break;
      }
      if (UDP_TOO[PORT_VARS[i]] && !(await udpFree(port))) {
        allFree = false;
        break;
      }
      /* eslint-enable no-await-in-loop */
    }
    if (allFree) {
      log.debug('Leaving findPortBlock(). base=' + base);
      return base;
    }
  }
  log.debug('Leaving findPortBlock(). Nothing free.');
  return null;
}

// ---------------------------------------------------------------------------
// The environment one throwaway instance runs under. Every port PORT_VARS
// names is moved — the embedded debugger's `STS_DEBUGGER_PORT` (8444) is not
// among them, and a failure to bind it is recorded rather than fatal — both
// Unix sockets are turned OFF, and the log level is the caller's choice:
// `debug` is what a failing job is read from, but it is also about half of
// the service's CPU, so a run that is only collecting coverage will usually
// want less. Every appconfig file in env/ has said `info` since 2026-09-12.
//
// THE LEVEL TAKES TWO OPTIONS AND NOT ONE, which is easy to get wrong: opts.
// logLevel reaches the loggers config.js registers, and the engines under
// common/crypto_impl/ (this service's own since #1280) each build their own
// from `require(process.env.CONFIG_FILE).logLevel` at load and never see it.
// So a caller that wants those loud or quiet passes opts.configFile as well.
// Left empty, the fallback below is ./env/local.js, whose level is `info` —
// and ./env/test.js has been identical to it since the same day.
// ---------------------------------------------------------------------------
function environmentFor(base, opts) {
  log.debug('Entering environmentFor(). base=' + base);
  const env = Object.assign({}, process.env);
  PORT_VARS.forEach(function (name, i) {
    env[name] = String(base + i);
  });
  env.STS_SPIFFE_WORKLOAD_SOCKET_ENABLED = 'false';
  env.STS_SPIFFE_SERVER_SOCKET_ENABLED = 'false';
  env.CONFIG_FILE = opts.configFile || './env/local.js';
  // ---------------------------------------------------------------------
  // TLS ON THE MAIN PORT, DECIDED HERE RATHER THAN LEFT TO THE APPCONFIG
  // FILE (2026-08-30) — and the difference is not tidiness.
  //
  // start() below has to build a URL, and a URL has a SCHEME in it. If this
  // were left to `global.https` in whichever file `opts.configFile` names, this
  // module would be guessing what that file says: a caller pointing at an
  // appconfig file of their own would get a service on https and a URL saying
  // http, which reaches every protocol job as a closed socket. Setting it makes
  // the environment variable — which wins over every appconfig file — the
  // single statement, and schemeFor() below reads back exactly what was set.
  //
  // The DEFAULT is on, matching env/local.js, env/test.js and
  // env/docker-tests.js, and a caller's own STS_HTTPS still wins so that
  // `STS_HTTPS=false ./run-coverage.sh --no-docker` is a plain-port run.
  // ---------------------------------------------------------------------
  env.STS_HTTPS = String(process.env.STS_HTTPS === undefined
    ? 'true'
    : process.env.STS_HTTPS);
  // THE REALM CAP, RAISED FOR A THROWAWAY INSTANCE (#368). realms.maxCount
  // ships at 10, counting the default realm, and the fallback appconfig file
  // above is env/local.js, which does not raise it — so a debug, trace or
  // coverage run against this instance met the cap as soon as the protocol
  // jobs had left nine realms standing, and every later create was refused
  // STS-CORE-0161 for a reason no job was testing. env/test.js and
  // env/docker-tests.js raise it to the setting's maximum for the same
  // reason, and tests/run.js does for the in-process suite. A caller's own
  // STS_REALMS_MAX_COUNT still wins.
  if (process.env.STS_REALMS_MAX_COUNT === undefined) {
    env.STS_REALMS_MAX_COUNT = '100000';
  }
  if (opts.logLevel) {
    // The mock's own level. An EMPTY value is not a harmless default here:
    // bunyan throws `unknown level name: ""` while the service is still
    // loading, so it never starts and nothing names a log level.
    env.STS_LOG_LEVEL = opts.logLevel;
  }
  if (opts.coverageDir) {
    env.NODE_V8_COVERAGE = opts.coverageDir;
    // -------------------------------------------------------------------
    // THE SERVICE'S OWN WAITS, WIDENED FOR AN INSTRUMENTED SERVICE
    // (2026-09-15) — and only for one, and a caller's own value still wins.
    //
    // Three of this service's bounds are right for a deployment and wrong
    // for a process NODE_V8_COVERAGE is instrumenting, and the coverage job
    // failed seven jobs on develop for that alone. Measured on a developer
    // machine, a realm's FIRST /oauth2/jwks read — the one that makes its
    // keys — took 1,644ms plain and 17,562ms instrumented, and a two-core
    // runner is slower again:
    //   oidcRp.backChannelTimeoutS (10s): the console's and portal's first
    //     sign-in to a new realm reads that JWKS — four jobs refused with
    //     "did not answer its own /realm/<id>/oauth2/jwks within 10s";
    //   workers.jobTimeoutS (120s): one SLH-DSA-SHAKE-128s signature for
    //     sts_userinfo_protected — "the pq.sign job ... did not come back
    //     within 120000ms";
    //   federation.outboundTimeoutMs (15s): the same first JWKS read, from a
    //     federation partner — not hit here yet, and set for the same reason.
    // Each is its setting's maximum or near it. The job watchdog, not these,
    // is what still catches a service that has really stopped.
    // -------------------------------------------------------------------
    const WIDENED = { STS_OIDC_RP_BACK_CHANNEL_TIMEOUT_S: '120',
                      STS_WORKERS_JOB_TIMEOUT_S: '900',
                      STS_FEDERATION_OUTBOUND_TIMEOUT_MS: '60000' };
    Object.keys(WIDENED).forEach(function (name) {
      if (process.env[name] === undefined) {
        env[name] = WIDENED[name];
      }
    });
  }
  log.debug('Leaving environmentFor().');
  return env;
}

// The scheme the environment above just decided on. One reader of one
// variable, so that the URL this module publishes and the listener the child
// binds can never disagree.
function schemeFor(env) {
  log.debug("Entering schemeFor().");
  log.debug("Leaving schemeFor().");
  return String(env.STS_HTTPS) === 'true' ? 'https' : 'http';
}

// Liveness over either scheme — see the note at the call site — VERIFIED
// since 2026-11-20 against the service Root, which `rootPem` carries once
// the child's plain-HTTP revocation listener has answered with it
// (tools/trust.js's rootOverHttp(); server.js binds that listener before the
// main port, so it is there first). Without it, or when THIS client refused
// the chain, a completed half-handshake still counts as an answer (1): the
// server is listening on that scheme, and no request was sent over a
// connection that did not verify. `https.get`/`http.get` rather than
// fetch() because fetch's dispatcher takes no per-request `ca`.
function probe(url, rootPem) {
  log.debug("Entering probe().");
  log.debug("Leaving probe().");
  return new Promise(function (resolve) {
    let target;
    try {
      target = new URL(url);
    } catch (e) {
      log.debug("Caught in a callback in probe(): " + ((e && e.message) || e));
      resolve(0);
      return;
    }
    const secure = target.protocol === 'https:';
    const mod = secure ? https : http;
    const options = {
      host: target.hostname,
      port: target.port,
      path: target.pathname + target.search,
      timeout: 5000
    };
    if (secure) {
      options.ca = rootPem ? [rootPem] : [];
      options.agent = false;
    }
    const req = mod.get(options, function (res) {
      res.resume();
      resolve(res.statusCode || 0);
    });
    req.on('error', function (e) {
      log.debug("Caught in a callback in probe(): " +
                ((e && e.message) || e));
      resolve(secure && serviceTrust.isUntrusted(e) ? 1 : 0);
    });
    req.on('timeout', function () {
      req.destroy();
      resolve(0);
    });
  });
}

// The child's service Root from its revocation listener, or '' while that
// listener is not answering yet (the next probe asks again).
async function childRoot(url, pkiPort) {
  log.debug("Entering childRoot().");
  try {
    const pem = await trust.rootOverHttp(url, 2000, { pkiPort: pkiPort });
    log.debug("Leaving childRoot(). Read.");
    return pem;
  } catch (e) {
    log.debug("Caught in childRoot(): " + ((e && e.message) || e));
    log.debug("Leaving childRoot(). Not yet.");
    return '';
  }
}

// ---------------------------------------------------------------------------
// Start it, and do not return until it ANSWERS. `up` is a request that got a
// response, not a process that was spawned: this service binds eight listeners
// and reads its store before the first of them, so "the child exists" and "the
// service is ready" are seconds and several failure modes apart.
// ---------------------------------------------------------------------------
async function start(opts) {
  const log = opts.log;
  log.debug('Entering start().');
  const base = await findPortBlock(opts.portBase, log);
  if (!base) {
    log.debug('Leaving start(). No free ports.');
    throw new Error('no block of ' + PORT_VARS.length +
                    ' free ports could be found for a throwaway instance');
  }
  const env = environmentFor(base, opts);
  const url = schemeFor(env) + '://localhost:' + base;
  // Under coverage the entry point is a WRAPPER rather than server.js, and the
  // reason is in that file: V8 writes its coverage when the process exits
  // cleanly, and a service killed with SIGTERM does not exit cleanly, so the
  // whole protocol half of the report would be empty with nothing saying so.
  const entry = opts.coverageDir
    ? path.join(__dirname, 'coverage_entry.js')
    : path.join(REPO_ROOT, 'server.js');
  const out = fs.openSync(opts.logFile, 'a');
  const child = spawn(process.execPath, [entry], {
    cwd: REPO_ROOT,
    env: env,
    stdio: ['ignore', out, out]
  });
  let exited = null;
  child.on('exit', function (code, signal) {
    exited = { code: code, signal: signal };
  });
  log.info('starting a throwaway IYA STS on ' + url + ' (ports ' + base +
           '-' + (base + PORT_VARS.length - 1) + ', pid ' + child.pid + ')');
  const deadline = Date.now() + (opts.readyTimeoutMs || 60000);
  let rootPem = '';
  while (Date.now() < deadline) {
    if (exited) {
      log.debug('Leaving start(). The child exited.');
      throw new Error('IYA STS exited before it answered (code ' +
                      exited.code + ', signal ' + exited.signal + '); see ' +
                      opts.logFile);
    }
    // `fetch()` until 2026-08-30, and it could not survive this service
    // serving TLS: the certificate's anchor is regenerated on every start in
    // development mode, so the first request would fail verification for the
    // whole timeout and the service would be reported as never having
    // answered.
    // The question here is whether the port answers; the probe verifies
    // against the Root the child publishes once it has it, and the JOBS get
    // a real anchor, from tests/tools/trust.js.
    /* eslint-disable no-await-in-loop */
    if (!rootPem && schemeFor(env) === 'https') {
      rootPem = await childRoot(url,
                                base + PORT_VARS.indexOf('PKI_HTTP_PORT'));
    }
    const answered = (await probe(url + '/', rootPem)) > 0;
    /* eslint-enable no-await-in-loop */
    if (answered) {
      log.info('the throwaway IYA STS is answering on ' + url);
      log.debug('Leaving start(). Up.');
      // THE PORTS, BY THE NAME THE SERVICE READS THEM UNDER, and not just the
      // base (2026-09-06). A caller that needed the directory's socket was
      // otherwise obliged to do `base + 5` — index arithmetic over PORT_VARS,
      // in another file, silently wrong the moment a listener is added to or
      // removed from the middle of that list. **Two were removed from the
      // middle of it on 2026-09-16**, which moved the directory from `base +
      // 5` to `base + 3` and cost nothing.
      // `tests/protocol/sts_directory_bulk_load_ldap.js`
      // is the caller that needed it and run-report.js is what hands it over.
      const ports = {};
      PORT_VARS.forEach(function (name, i) { ports[name] = base + i; });
      return { base: base, url: url, child: child, pid: child.pid,
               ports: ports, logFile: opts.logFile };
    }
    await new Promise(function (r) { setTimeout(r, 200); });
  }
  try {
    process.kill(child.pid, 'SIGKILL');
  } catch (e) {
    // Already gone. Nothing to do, and failing here would replace the useful
    // message below with a useless one.
    log.debug("Caught in start(): " + ((e && e.message) || e));
  }
  log.debug('Leaving start(). Timed out.');
  throw new Error('IYA STS did not answer on ' + url + ' in time; see ' +
                  opts.logFile);
}

// ---------------------------------------------------------------------------
// Stop it, BY PID, and wait for it to actually go. SIGTERM first because that
// is what the coverage wrapper listens for; SIGKILL only after a grace period,
// and if it comes to that under coverage the protocol half of the report will
// be short, which the caller is told.
// ---------------------------------------------------------------------------
async function stop(instance, log) {
  log.debug('Entering stop().');
  if (!instance || !instance.child) {
    log.debug('Leaving stop(). Nothing to stop.');
    return true;
  }
  const child = instance.child;
  if (child.exitCode !== null || child.signalCode !== null) {
    log.debug('Leaving stop(). Already gone.');
    return true;
  }
  const gone = new Promise(function (resolve) {
    child.once('exit', function () { resolve(true); });
  });
  try {
    process.kill(instance.pid, 'SIGTERM');
  } catch (e) {
    log.debug('Leaving stop(). It was already gone: ' + e.message);
    return true;
  }
  const graceful = await Promise.race([
    gone,
    new Promise(function (r) { setTimeout(function () { r(false); }, 10000); })
  ]);
  if (graceful) {
    log.info('the throwaway IYA STS (pid ' + instance.pid + ') has stopped');
    log.debug('Leaving stop(). Graceful.');
    return true;
  }
  log.warn('pid ' + instance.pid + ' did not stop on SIGTERM; killing it. ' +
           'Under coverage its data may be short.');
  try {
    process.kill(instance.pid, 'SIGKILL');
  } catch (e) {
    // Raced with its own exit, which is the outcome we wanted anyway.
    log.debug("Caught in stop(): " + ((e && e.message) || e));
  }
  await Promise.race([
    gone,
    new Promise(function (r) { setTimeout(r, 5000); })
  ]);
  log.debug('Leaving stop(). Killed.');
  return false;
}

module.exports = {
  PORT_VARS: PORT_VARS,
  REPO_ROOT: REPO_ROOT,
  findPortBlock: findPortBlock,
  environmentFor: environmentFor,
  schemeFor: schemeFor,
  start: start,
  stop: stop
};
