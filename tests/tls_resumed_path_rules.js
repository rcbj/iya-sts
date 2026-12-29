// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tls_resumed_path_rules.js
//
// ===========================================================================
// A SESSION RESUMED ON ANY NODE IS VERIFIED ONLY WHEN ITS TICKET CAME FROM A
// FULL HANDSHAKE THAT PASSED THE PATH RULES AND THE CHAIN GUARDS (#3105;
// follows #3082, #201; rcbj's design of 2026-12-21, "record only the tickets
// of handshakes that verified").
//
// `tls/tls_server.js`'s `holdToPathRules()` asks `pki.peerChainProblem()` of
// the chain OpenSSL verified on the main port and the custom listeners, and
// reports one that breaks a rule as unverified. A resumption hands the
// listener the leaf alone, so an Intermediate that broke a rule is never
// asked again. So the tickets a full handshake is issued are recorded in
// `tls.verifiedTickets` only when every check asked of its chain held, and
// a resumption keeps OpenSSL's `authorized` only when its own ticket's row
// is there with every kind its listener asks now. A refusal writes nothing.
//
// The fixture that breaks a rule: an Intermediate carrying an EMPTY
// nameConstraints, which RFC 5280 section 4.2.1.10 forbids, x509-limbo found
// OpenSSL accepting, and `pki`'s `nameConstraintsOf()` refuses. The leaf
// under it is an ordinary one, so the leaf alone breaks nothing — exactly
// what a resumption shows. Its TWIN, an Intermediate of the same name and
// key carrying nameConstraints, lets one leaf be presented under a good
// chain and under a broken one.
//
// Two listeners stand for two nodes, as in `tls_resumed_chain_guards.js`:
// one process, one store, one shared session-ticket key. "Replication
// withheld" is `revocation_status.resetCache()` between the full handshake
// on A and the resumption on B; "the row arriving" is the rows the full
// handshake wrote (`recordVerifiedTicket()`, spied) written again at the
// resumption's read barrier (`persistence.syncNow()`, stubbed). A row can
// be on its way only to a listener sealing tickets under the key an
// active-active cluster's nodes share, which is where a barrier is made
// (`session_tickets.sharesKey()`, stubbed per listener). With
// `pki.paranoid` off unless a section says otherwise:
//
//   E. product, active-active: a good chain verifies on A, resumes verified
//      on B with its row there, and with its row withheld it is verified
//      once the row arrives at the barrier; the broken chain is demoted on
//      A, no row is written, and a resumption of it is unverified on A and
//      on B — the gap #3105 closes;
//   F. development, where the rules demote too: the same, and a good
//      session whose row never arrives is demoted after the barrier, not
//      after `tls.resumedChainWaitMs`;
//   G. a single node: a lost row demotes only — the good session whose row
//      is gone resumes unverified and is answered, and the next full
//      handshake verifies again;
//   H. nothing is relayed unsettled: in `common/app.js` the wait runs above
//      the cell placement, and `request_pool.peerOf()` reports a socket
//      still marked pending as unverified;
//   I. nothing is RECORDED unsettled: `recordClientCertificate()` records
//      nothing for a socket still marked pending;
//   J. a throw cannot un-demote: with `CertificateTrust.applies()` throwing,
//      a resumption of the refused handshake is still unverified;
//   K. a handshake made under paranoid PKI mode records the kinds it
//      passed: once the mode is off, the broken chain's resumption is
//      unverified and the good chain's verifies;
//   L. the kinds a listener asks NOW: a row lacking a kind asked now
//      demotes (a kind added), a kind no longer asked is not asked of it (a
//      kind dropped), and another listener's row is not this one's;
//   M. a TLS-terminating proxy whose own resumption is unsettled vouches
//      for no forwarded certificate, and the wait runs above the RFC 9440
//      adopter and the edge view;
//   N. an edge proxy's resumption is not held for a chain: with its row
//      here and its chain not, a peer that is no proxy waits
//      `tls.resumedChainWaitMs` for the chain (#406) and an edge proxy is
//      answered at once;
//   O. and an edge proxy's resumption of a refused handshake is unverified;
//   P. an RFC 9440 proxy is one by its address AND its pin;
//   Q. THE STORE: write-once (no merge), cleaned by its expiry, keyed by a
//      digest of the listener and the ticket's own digest, and holding no
//      ticket id and no session secret;
//   R. a row lives its listener's session lifetime and a minute from the
//      full handshake, and no longer;
//   S. a wait that fails (the record's lookup throwing) demotes the socket
//      it was settling, through `awaitResumedChain()` and the middleware;
//   T. a custom listener's own session lifetime (24 h, in its record) is
//      its rows': a good ticket there still verifies three hours later;
//   U. a refused full handshake's sessions are never verified, even after
//      a later good full handshake of the same leaf, whose own sessions
//      verify;
//   V. concurrency: a good and a refused handshake of one leaf at once
//      write only the good one's rows, and each resumption meets its own;
//   W. TLS 1.2: a ticket's row is keyed by the master secret's digest, a
//      good session resumes verified on the other node, a refused one
//      does not, and a withheld row is given #507's barriers;
//   X. THE FACT THE STORE RESTS ON: a resumption is issued no
//      NewSessionTicket, so every ticket a client holds came from a full
//      handshake.
//
// Every anchor this file adds is removed before it returns, every stub is
// put back, and every setting it overrides is cleared.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const https = require('https');
const os = require('os');
const path = require('path');
const tls = require('tls');

const log = require('bunyan').createLogger({
  name: 'tls_resumed_path_rules',
  level: process.env.LOG_LEVEL || 'info' });

const SERVER = { key: '', cert: '' };
const WAIT_MS = 1500;

function certificateOf() {
  log.debug("Entering certificateOf().");
  log.debug("Leaving certificateOf().");
  return { key: SERVER.key, cert: SERVER.cert };
}

function openssl(args) {
  log.debug("Entering openssl(). " + args[0]);
  const made = childProcess.spawnSync('openssl', args,
    { encoding: 'utf8', timeout: 60000 });
  if (made.status !== 0) {
    log.debug("Leaving openssl(). Failed.");
    throw new Error('openssl ' + args.join(' ') + ': ' +
                    (made.stderr || made.error));
  }
  log.debug("Leaving openssl().");
  return made.stdout;
}

// `emptyNc` is a CA whose nameConstraints is the empty SEQUENCE, written as
// the raw extension because no configuration syntax makes one.
function writeExtensions(dir) {
  log.debug("Entering writeExtensions().");
  const file = path.join(dir, 'ext.cnf');
  fs.writeFileSync(file, [
    '[ca]',
    'basicConstraints = critical, CA:TRUE',
    'keyUsage = critical, keyCertSign, cRLSign',
    'subjectKeyIdentifier = hash',
    'authorityKeyIdentifier = keyid:always',
    '[emptyNc]',
    'basicConstraints = critical, CA:TRUE',
    'keyUsage = critical, keyCertSign, cRLSign',
    'subjectKeyIdentifier = hash',
    'authorityKeyIdentifier = keyid:always',
    '2.5.29.30 = critical, DER:30:00',
    '[leaf]',
    'basicConstraints = CA:FALSE',
    'keyUsage = critical, digitalSignature',
    'extendedKeyUsage = clientAuth',
    'subjectKeyIdentifier = hash',
    'authorityKeyIdentifier = keyid:always',
    ''
  ].join('\n'));
  log.debug("Leaving writeExtensions().");
  return file;
}

// A certificate issued by `issuer` (self-signed when it is null), signed over
// SHA-256 with an RSA-3072 key, with `section`'s extensions: nothing but the
// section is what any check here could refuse. `twinOf` is a certificate of
// the same name whose key this one reuses, so that a leaf issued under
// either verifies under both.
function issue(dir, ext, name, issuer, section, twinOf) {
  log.debug("Entering issue(). " + name);
  const key = twinOf ? twinOf.keyFile : path.join(dir, name + '.key');
  const csr = path.join(dir, name + (twinOf ? '-twin' : '') + '.csr');
  const crt = path.join(dir, name + (twinOf ? '-twin' : '') + '.crt');
  openssl(twinOf
    ? ['req', '-new', '-key', key, '-out', csr, '-subj', '/CN=' + name]
    : ['req', '-new', '-nodes', '-newkey', 'rsa:3072', '-keyout', key,
       '-out', csr, '-subj', '/CN=' + name]);
  const signer = issuer
    ? ['-CA', issuer.crtFile, '-CAkey', issuer.keyFile, '-set_serial',
       '0x' + crypto.randomBytes(8).toString('hex')]
    : ['-signkey', key];
  openssl(['x509', '-req', '-in', csr, '-days', '2', '-sha256',
           '-extfile', ext, '-extensions', section, '-out', crt]
    .concat(signer));
  log.debug("Leaving issue().");
  return { keyFile: key, crtFile: crt,
           key: fs.readFileSync(key, 'utf8'),
           cert: fs.readFileSync(crt, 'utf8') };
}

// What a listener's socket came to say: verified or not, why, and whether
// the connection resumed a session.
function verdictLine(socket) {
  log.debug("Entering verdictLine().");
  const raw = socket.authorizationError;
  log.debug("Leaving verdictLine().");
  return (socket.authorized ? 'verified' : 'unverified') + '\n' +
         String((raw && raw.code) || raw || '') + '\n' +
         (socket.isSessionReused() ? 'resumed' : 'full') + '\n';
}

// One request over HTTPS with `session` offered, TLS 1.3 unless `version`
// names another, so that a resumption is a ticket's. Resolves with the
// listener's answer, the newest session the client was given, how many
// tickets it was given on this connection, and how long it took.
function ask(server, material, session, version) {
  log.debug("Entering ask().");
  log.debug("Leaving ask().");
  return new Promise(function (resolve) {
    const started = Date.now();
    let text = '';
    let ticket = null;
    let tickets = 0;
    const socket = tls.connect({
      host: '127.0.0.1', port: server.address().port,
      cert: material.cert, key: material.key, rejectUnauthorized: false,
      minVersion: version || 'TLSv1.3', maxVersion: version || 'TLSv1.3',
      session: session || undefined
    }, function () {
      socket.write('GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n');
    });
    socket.on('session', function (s) {
      ticket = s;
      tickets++;
    });
    socket.on('data', function (chunk) {
      text += chunk;
    });
    socket.setTimeout(20000, function () {
      socket.destroy();
    });
    socket.on('error', function (e) {
      text = text || ('error\n' + e.message);
    });
    socket.on('close', function () {
      const body = text.indexOf('\r\n\r\n') >= 0
        ? text.slice(text.indexOf('\r\n\r\n') + 4) : text;
      const lines = body.split('\n');
      resolve({ line: lines[0] || 'closed', error: lines[1] || '',
                resumed: lines[2] === 'resumed', session: ticket,
                tickets: tickets, ms: Date.now() - started });
    });
  });
}

function stopListener(server) {
  log.debug("Entering stopListener().");
  if (typeof server.closeAllConnections === 'function') {
    server.closeAllConnections();
  }
  log.debug("Leaving stopListener().");
  return new Promise(function (resolve) {
    server.close(function () {
      resolve();
    });
  });
}

// Both nodes seal their tickets under one key, applied at every connection
// as `session_tickets.ts`'s `track()` does.
function shareTicketKey(server, key) {
  log.debug("Entering shareTicketKey().");
  server.on('connection', function () {
    server.setTicketKeys(key);
  });
  log.debug("Leaving shareTicketKey().");
}

function delay(ms) {
  log.debug("Entering delay().");
  log.debug("Leaving delay().");
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// The rows the listeners write while a test runs (a call that writes
// nothing is not one), so that it can withhold them and let them arrive at
// a read barrier. `stop()` puts the real function back.
function captureRows(revocation) {
  log.debug("Entering captureRows().");
  const real = revocation.recordVerifiedTicket;
  const capture = {
    rows: [],
    replay: function () {
      log.debug("Entering replay().");
      capture.rows.forEach(function (args) {
        real.apply(revocation, args);
      });
      log.debug("Leaving replay().");
    },
    clear: function () {
      log.debug("Entering clear().");
      capture.rows.length = 0;
      log.debug("Leaving clear().");
    },
    stop: function () {
      log.debug("Entering stop().");
      revocation.recordVerifiedTicket = real;
      log.debug("Leaving stop().");
    }
  };
  revocation.recordVerifiedTicket = function () {
    const wrote = real.apply(revocation, arguments);
    if (wrote === true) {
      capture.rows.push(Array.prototype.slice.call(arguments));
    }
    return wrote;
  };
  log.debug("Leaving captureRows().");
  return capture;
}

// Counts the read barriers a resumption makes, and at the first one, when
// `arrive` is given, lets the withheld rows arrive. `stop()` puts the real
// barrier back.
function watchBarriers(persistence, arrive) {
  log.debug("Entering watchBarriers().");
  const real = persistence.syncNow;
  let pending = arrive || null;
  const watch = {
    count: 0,
    stop: function () {
      log.debug("Entering stop() (barriers).");
      persistence.syncNow = real;
      log.debug("Leaving stop() (barriers).");
    }
  };
  persistence.syncNow = function () {
    watch.count++;
    if (pending) {
      pending();
      pending = null;
    }
    return real.apply(persistence, arguments);
  };
  log.debug("Leaving watchBarriers().");
  return watch;
}

// A good chain, resumed on the other node: with its row there it verifies
// at once, and with it withheld it is verified once the row arrives at the
// read barrier.
async function goodResumes(t, nodes, good, capture, mode) {
  log.debug("Entering goodResumes(). " + mode);
  const revocation = require('../common/revocation_status');
  const persistence = require('../persistence/persistence');
  capture.clear();
  const made = await ask(nodes.a, good, null);
  t.check(made.line === 'verified' && !made.resumed && !!made.session,
          mode + ': a full handshake on A verifies the good chain and gives ' +
          'the client a ticket', JSON.stringify(made));
  t.check(capture.rows.length >= 1 && capture.rows.every(function (args) {
    return args[0] === 'main' && /^tls13:[0-9a-f]{64}$/.test(args[1]) &&
           JSON.stringify(args[2].slice().sort()) ===
             '["guards","hash","paths"]';
  }), mode + ': and each ticket it was issued is recorded as verified, ' +
      'with every kind', JSON.stringify(capture.rows));
  const there = await ask(nodes.b, good, made.session);
  t.check(there.resumed && there.line === 'verified' && there.ms < WAIT_MS,
          mode + ': resumed on B with the row there, it verifies at once',
          JSON.stringify(there));
  capture.clear();
  const fresh = await ask(nodes.a, good, null);
  revocation.resetCache();
  const barriers = watchBarriers(persistence, capture.replay);
  let waited = null;
  try {
    waited = await ask(nodes.b, good, fresh.session);
  } finally {
    barriers.stop();
  }
  t.check(waited.resumed && waited.line === 'verified' &&
          barriers.count >= 1,
          mode + ': resumed on B before the row arrived, it is verified ' +
          'once the row arrives at the read barrier',
          JSON.stringify({ waited: waited, barriers: barriers.count }));
  log.debug("Leaving goodResumes().");
}

// The chain through the empty-constraint Intermediate: demoted at the full
// handshake, no row written, and no resumption of it trusted, here or on
// the other node.
async function brokenStaysDemoted(t, nodes, broken, capture, mode) {
  log.debug("Entering brokenStaysDemoted(). " + mode);
  const revocation = require('../common/revocation_status');
  revocation.resetCache();
  capture.clear();
  const made = await ask(nodes.a, broken, null);
  t.check(made.line === 'unverified' && !made.resumed &&
          made.error.indexOf('ERR_STS_PATH_RULES') === 0 && !!made.session,
          mode + ': the full handshake on A is demoted by a path rule ' +
          '(#201), and the client still has a ticket', JSON.stringify(made));
  t.equal(capture.rows.length, 0,
          mode + ': and none of its tickets is recorded');
  const here = await ask(nodes.a, broken, made.session);
  t.check(here.resumed && here.line === 'unverified' &&
          here.error.indexOf('ERR_STS_PATH_RULES') === 0,
          mode + ': resumed on A, it is unverified', JSON.stringify(here));
  const there = await ask(nodes.b, broken, made.session);
  t.check(there.resumed && there.line === 'unverified' &&
          there.error.indexOf('ERR_STS_PATH_RULES') === 0 &&
          there.ms < WAIT_MS,
          mode + ': resumed on B, it is unverified after one barrier, ' +
          'with no wait on the clock — before #3105 it verified',
          JSON.stringify(there));
  log.debug("Leaving brokenStaysDemoted().");
}

// THE BOUND, IN A CHILD OF ITS OWN (the review of #3106): the module reads
// its bound once, at load, so a bound small enough to fill is set before it
// is required, in a process that has not required it. Code in a child is
// data here and keeps its own shape.
const BOUND_MARKER = 'STS-3106-BOUND ';
const BOUND_CHILD = `const ROOT = process.argv[2];
const MARKER = process.argv[3];
const P = require(ROOT + '/common/properties');
P.VERIFIED_TICKET_ENTRIES = 64;
P.VERIFIED_TICKET_EVICT_TRIES = 4;
const crypto = require('crypto');
const realms = require(ROOT + '/common/realms');
const rs = require(ROOT + '/common/revocation_status');
const registry = require(ROOT + '/common/cache_registry');
const out = {};
const DAY = 86400000;
const MIN5 = 300000;
function t() {
  return 'tls13:' + crypto.randomBytes(32).toString('hex');
}
function size() {
  const d = registry.detail('tls.verified-tickets');
  return ((d && d.rows) || []).length;
}
// 1. By expiry: a day-long listener's rows written first outlive the
// main port's written after them.
const day = [];
const main = [];
for (let i = 0; i < 32; i++) {
  day.push(t());
  rs.recordVerifiedTicket('custom:day', day[i], ['guards'], DAY);
}
for (let i = 0; i < 32; i++) {
  main.push(t());
  rs.recordVerifiedTicket('main', main[i], ['guards'], MIN5);
}
const more = t();
out.moreWrote = rs.recordVerifiedTicket('main', more, ['guards'], MIN5);
out.expiry = {
  size: size(),
  dayKept: day.every(function (k) {
    return rs.verifiedTicket('custom:day', k, ['guards']) === true;
  }),
  firstMainGone: rs.verifiedTicket('main', main[0], ['guards']) === null,
  restKept: main.slice(1).every(function (k) {
    return rs.verifiedTicket('main', k, ['guards']) === true;
  }),
  moreKept: rs.verifiedTicket('main', more, ['guards']) === true
};
// 2. Another node's rows arrive through the change log's restore: the
// bound holds for them, and a dead row is refused.
rs.resetCache();
const handle = realms.handleFor('tls.verifiedTickets');
const now = Date.now();
for (let i = 0; i < 200; i++) {
  handle.restore('default', 'replicated-' + i,
                 { listener: 'main', kinds: ['guards'],
                   until: now + MIN5 + i });
}
handle.restore('default', 'dead',
               { listener: 'main', kinds: ['guards'], until: now - 1 });
out.replicated = {
  size: size(),
  newestHeld: handle.read('default', 'replicated-199').present === true,
  oldestGone: handle.read('default', 'replicated-0').present === false,
  deadRefused: handle.read('default', 'dead').present === false
};
// 2b. A request worker judges no ticket, so it holds none of them.
process.env.STS_REQUEST_WORKER = '1';
handle.restore('default', 'in-a-worker',
               { listener: 'main', kinds: ['guards'], until: now + MIN5 });
out.replicated.workerRefused =
  handle.read('default', 'in-a-worker').present === false;
out.replicated.workerSkipsRestore = handle.restoreInWorkers === false;
delete process.env.STS_REQUEST_WORKER;
// 3. The store is down: every row is journalled, nothing can be forgotten.
rs.resetCache();
for (let i = 0; i < 64; i++) {
  rs.recordVerifiedTicket('main', t(), ['guards'], MIN5);
}
let lookups = 0;
realms.setOnDemandReader({
  active: function () { return false; },
  read: function () { return { present: false }; },
  byIndex: function () { return []; },
  journalled: function () { lookups++; return true; }
});
let refused = 0;
let most = 0;
for (let i = 0; i < 100; i++) {
  lookups = 0;
  if (rs.recordVerifiedTicket('main', t(), ['guards'], MIN5) === false) {
    refused++;
  }
  most = Math.max(most, lookups);
}
out.outage = { size: size(), refused: refused, mostLookups: most };
realms.setOnDemandReader(null);
const after = t();
out.outage.afterWrote = rs.recordVerifiedTicket('main', after, ['guards'],
                                                MIN5);
out.outage.afterSize = size();
process.stdout.write(MARKER + JSON.stringify(out) + '\\n');
process.exit(0);`;

function runBoundChild() {
  log.debug("Entering runBoundChild().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-3106-bound-'));
  const file = path.join(dir, 'child.js');
  fs.writeFileSync(file, BOUND_CHILD);
  const env = Object.assign({}, process.env, { LOG_LEVEL: 'fatal' });
  delete env.CONFIG_FILE;
  try {
    const run = childProcess.spawnSync(process.execPath,
      [file, path.join(__dirname, '..'), BOUND_MARKER],
      { cwd: path.join(__dirname, '..'), env: env, encoding: 'utf8',
        timeout: 120000, maxBuffer: 8 * 1024 * 1024 });
    const line = String(run.stdout || '').split('\n')
      .filter(function (one) {
        return one.indexOf(BOUND_MARKER) === 0;
      })
      .pop();
    if (!line) {
      log.debug("Leaving runBoundChild(). No answer.");
      return { error: 'the child exited ' + run.status + ': ' +
                      String(run.stderr || '').slice(-1500) };
    }
    log.debug("Leaving runBoundChild().");
    return JSON.parse(line.slice(BOUND_MARKER.length));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function run(t) {
  log.debug("Entering run().");
  const config = require('../common/config');
  const tlsServer = require('../tls/tls_server');
  const revocation = require('../common/revocation_status');
  const persistence = require('../persistence/persistence');
  const tickets = require('../tls/session_tickets');
  const realSharesKey = tickets.sharesKey;
  // The listeners that seal tickets under the cluster's shared key.
  const sharing = new Set();
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-3105-'));
  const stamp = String(process.pid) + '-' + Date.now();
  const listeners = [];
  let before = null;
  const capture = captureRows(revocation);
  try {
    const ext = writeExtensions(scratch);
    const root = issue(scratch, ext, 'root-3105-' + stamp, null, 'ca');
    const goodInt = issue(scratch, ext, 'int-3105-' + stamp, root, 'ca');
    const underGood = issue(scratch, ext, 'under-good', goodInt, 'leaf');
    const emptyInt = issue(scratch, ext, 'intnc-3105-' + stamp, root,
                           'emptyNc');
    const underEmpty = issue(scratch, ext, 'under-empty-nc', emptyInt,
                             'leaf');
    // The good Intermediate's twin: its name and key, an empty
    // nameConstraints. The good leaf under it breaks a rule.
    const twinInt = issue(scratch, ext, 'int-3105-' + stamp, root,
                          'emptyNc', goodInt);
    const good = { key: underGood.key, cert: underGood.cert + goodInt.cert };
    const broken = { key: underEmpty.key,
                     cert: underEmpty.cert + emptyInt.cert };
    const goodUnderTwin = { key: underGood.key,
                            cert: underGood.cert + twinInt.cert };
    const goodLeaf = new crypto.X509Certificate(underGood.cert).raw;
    const server = issue(scratch, ext, 'server', root, 'leaf');
    SERVER.key = server.key;
    SERVER.cert = server.cert;
    const ticketKey = crypto.randomBytes(48);

    // The main port's shape, the wait mounted as `common/app.js` mounts it.
    const resumedWait = revocation.resumedChainMiddleware();
    const mainNode = function (name) {
      log.debug("Entering mainNode().");
      const listener = https.createServer(
        Object.assign(tlsServer.clientAuthOptions('optional'),
                      tlsServer.clientTruststoreOptions(),
                      { key: SERVER.key, cert: SERVER.cert }),
        function (req, res) {
          resumedWait(req, res, function () {
            res.end(verdictLine(req.socket));
          });
        });
      tlsServer.trustClientCertificatesOn(listener, name, certificateOf);
      tlsServer.observeConnectionsOn(listener, name);
      shareTicketKey(listener, ticketKey);
      listeners.push(listener);
      log.debug("Leaving mainNode().");
      return listener;
    };
    const nodes = { a: mainNode('issue-3105 main A'),
                    b: mainNode('issue-3105 main B') };
    for (const listener of [nodes.a, nodes.b]) {
      await new Promise(function (ok) {
        listener.listen(0, '127.0.0.1', ok);
      });
    }
    before = new Set(tlsServer.truststore.list().anchors.map(
      function (one) {
        return one.fingerprint256;
      }));
    const added = tlsServer.truststore.add(root.cert, { strict: true });
    t.equal(added.added, 1, 'the test Root is an anchor');
    config.setOverride('pki.paranoid', 'off');
    config.setOverride('tls.resumedChainWaitMs', WAIT_MS);
    tickets.sharesKey = function (server) {
      log.debug("Entering the stubbed sharesKey().");
      log.debug("Leaving the stubbed sharesKey().");
      return sharing.has(server);
    };
    sharing.add(nodes.a);
    sharing.add(nodes.b);

    // -----------------------------------------------------------------------
    t.log.info('E. product, paranoid PKI mode off');
    // -----------------------------------------------------------------------
    config.setOverride('global.mode', 'product');
    await goodResumes(t, nodes, good, capture, 'product');
    await brokenStaysDemoted(t, nodes, broken, capture, 'product');

    // -----------------------------------------------------------------------
    t.log.info('F. development, where the path rules demote too');
    // -----------------------------------------------------------------------
    config.setOverride('global.mode', 'development');
    await brokenStaysDemoted(t, nodes, broken, capture, 'development');
    await goodResumes(t, nodes, good, capture, 'development');
    const lost = await ask(nodes.a, good, null);
    revocation.resetCache();
    const lostBarriers = watchBarriers(persistence, null);
    let never = null;
    try {
      never = await ask(nodes.b, good, lost.session);
    } finally {
      lostBarriers.stop();
    }
    t.check(never.resumed && never.line === 'unverified' &&
            never.error.indexOf('ERR_STS_PATH_RULES') === 0 &&
            lostBarriers.count >= 1 && never.ms < WAIT_MS,
            'development: resumed on B with the row never arriving, it is ' +
            'demoted after the read barrier, not after ' +
            'tls.resumedChainWaitMs', JSON.stringify(
              { never: never, barriers: lostBarriers.count }));

    // -----------------------------------------------------------------------
    t.log.info('G. a single node: a lost row demotes only');
    // -----------------------------------------------------------------------
    sharing.clear();
    for (const mode of ['development', 'product']) {
      config.setOverride('global.mode', mode);
      const made = await ask(nodes.a, good, null);
      revocation.resetCache();
      const noBarrier = watchBarriers(persistence, null);
      let gone = null;
      try {
        gone = await ask(nodes.a, good, made.session);
      } finally {
        noBarrier.stop();
      }
      t.check(gone.resumed && gone.line === 'unverified' &&
              gone.error.indexOf('ERR_STS_PATH_RULES') === 0 &&
              noBarrier.count === 0,
              mode + ', one node: a good session whose row is gone resumes ' +
              'unverified, is answered, and makes no barrier: a row lost ' +
              'here is not one on its way', JSON.stringify(
                { gone: gone, barriers: noBarrier.count }));
      const again = await ask(nodes.a, good, null);
      t.check(!again.resumed && again.line === 'verified',
              mode + ', one node: and its next full handshake verifies ' +
              'again: a lost row only demotes', JSON.stringify(again));
      const refused = await ask(nodes.a, broken, null);
      const resumed = await ask(nodes.a, broken, refused.session);
      t.check(refused.line === 'unverified' && resumed.resumed &&
              resumed.line === 'unverified' &&
              resumed.error.indexOf('ERR_STS_PATH_RULES') === 0,
              mode + ', one node: the broken chain is demoted at its full ' +
              'handshake and on resumption', JSON.stringify(
                { refused: refused, resumed: resumed }));
    }

    // -----------------------------------------------------------------------
    t.log.info('H. nothing is relayed to another cell unsettled');
    // -----------------------------------------------------------------------
    const appSource = fs.readFileSync(path.join(__dirname, '..', 'common',
                                                'app.js'), 'utf8');
    const waitAt = appSource.indexOf('app.use(function ' +
                                     'awaitResumedChainLazily(');
    const placeAt = appSource.indexOf(
      "app.use(require('./cell_placement').middleware());");
    t.check(waitAt > 0 && placeAt > 0 && waitAt < placeAt,
            'common/app.js settles a resumed session above the cell ' +
            'placement, so a relay reads a settled verdict',
            'wait at ' + waitAt + ', placement at ' + placeAt);
    const pool = require('../common/request_pool');
    // Paranoid PKI mode's hold, and the row of the ticket a session resumes
    // (`markVerdictPending()`).
    const PENDING_MARKS = ['stsResumedHoldPending', 'stsResumedVerdictWanted'];
    const markValue = function (mark) {
      log.debug("Entering markValue(). " + mark);
      log.debug("Leaving markValue().");
      return mark === 'stsResumedVerdictWanted'
        ? { listener: 'main', ticket: 'tls13:' + '0'.repeat(64),
            kinds: ['guards', 'paths'], barriers: 1 } : true;
    };
    const pendingSocket = function (mark) {
      log.debug("Entering pendingSocket(). " + mark);
      const socket = {
        authorized: true,
        isSessionReused: function () {
          return true;
        },
        getPeerCertificate: function () {
          return { raw: goodLeaf, subject: { CN: 'under-good' } };
        }
      };
      if (mark) {
        socket[mark] = markValue(mark);
      }
      log.debug("Leaving pendingSocket().");
      return socket;
    };
    const settled = pool.peerOf({ socket: pendingSocket('') });
    t.check(!!settled && settled.authorized === true,
            'peerOf(): a settled verified socket is forwarded as verified',
            JSON.stringify(settled && settled.authorized));
    for (const mark of PENDING_MARKS) {
      const forwarded = pool.peerOf({ socket: pendingSocket(mark) });
      t.check(!!forwarded && forwarded.authorized === false,
              'peerOf(): a socket still marked ' + mark + ' is forwarded ' +
              'as unverified', JSON.stringify(forwarded &&
                                              forwarded.authorized));
    }

    // -----------------------------------------------------------------------
    t.log.info('I. nothing is recorded as an authentication unsettled');
    // -----------------------------------------------------------------------
    for (const mark of PENDING_MARKS) {
      const socket = pendingSocket(mark);
      socket.getPeerCertificate = function () {
        throw new Error('a pending socket was read for recording');
      };
      let recorded = 'threw';
      try {
        recorded = tlsServer.recordClientCertificate(socket, 'optional',
                                                     null);
      } catch (e) {
        log.debug("Caught in I: " + ((e && e.message) || e));
        recorded = 'threw: ' + e.message;
      }
      t.equal(recorded, null, 'recordClientCertificate(): a socket still ' +
              'marked ' + mark + ' is not read or recorded');
    }

    // -----------------------------------------------------------------------
    t.log.info('J. a throw in the hold cannot un-demote a resumption');
    // -----------------------------------------------------------------------
    sharing.clear();
    config.setOverride('global.mode', 'development');
    revocation.resetCache();
    capture.clear();
    const throwMade = await ask(nodes.a, broken, null);
    t.equal(capture.rows.length, 0,
            'J. the refused full handshake recorded no ticket');
    const trust = require('../common/certificate_trust');
    const realApplies = trust.applies;
    let thrown = null;
    trust.applies = function () {
      log.debug("Entering the throwing applies().");
      log.debug("Leaving the throwing applies().");
      throw new Error('applies() made to throw by the test');
    };
    try {
      thrown = await ask(nodes.a, broken, throwMade.session);
    } finally {
      trust.applies = realApplies;
    }
    t.check(thrown.resumed && thrown.line === 'unverified' &&
            thrown.error.indexOf('ERR_STS_PATH_RULES') === 0,
            'J. with applies() throwing, the resumption of the refused ' +
            'handshake is still unverified', JSON.stringify(thrown));

    // -----------------------------------------------------------------------
    t.log.info('K. handshakes made under paranoid PKI mode, then mode off');
    // -----------------------------------------------------------------------
    revocation.resetCache();
    capture.clear();
    config.setOverride('pki.paranoid', 'on');
    let underParanoid = null;
    let goodUnderParanoid = null;
    try {
      underParanoid = await ask(nodes.a, broken, null);
      goodUnderParanoid = await ask(nodes.a, good, null);
    } finally {
      config.setOverride('pki.paranoid', 'off');
    }
    t.check(underParanoid.line === 'unverified' && !!underParanoid.session,
            'K. under paranoid PKI mode the broken chain\'s full handshake ' +
            'is demoted', JSON.stringify(underParanoid));
    t.check(capture.rows.length >= 1 && capture.rows.every(function (args) {
      return JSON.stringify(args[2].slice().sort()) ===
             '["guards","hash","paths"]';
    }), 'K. only the good chain\'s tickets are recorded, with the kinds ' +
        'its handshake passed', JSON.stringify(capture.rows));
    const offNow = await ask(nodes.a, broken, underParanoid.session);
    t.check(offNow.resumed && offNow.line === 'unverified' &&
            offNow.error.indexOf('ERR_STS_PATH_RULES') === 0,
            'K. paranoid mode turned off, a resumption of the broken ' +
            'chain is unverified: it has no row', JSON.stringify(offNow));
    const goodOffNow = await ask(nodes.a, good, goodUnderParanoid.session);
    t.check(goodOffNow.resumed && goodOffNow.line === 'verified',
            'K. and a resumption of the good chain verifies on its row',
            JSON.stringify(goodOffNow));

    // -----------------------------------------------------------------------
    t.log.info('K2. a status check that threw under paranoid mode, then off');
    // -----------------------------------------------------------------------
    // The re-review of #3106: the hold had asked the rules (they held), then
    // the status check threw and the catch demoted the handshake
    // (STS-PKI-0198), while `paths: true` was noted for what the rules alone
    // said: both tickets were recorded with every kind, and with paranoid
    // mode off their resumption verified.
    revocation.resetCache();
    capture.clear();
    config.setOverride('pki.paranoid', 'on');
    const realFromSocket = revocation.fromSocket;
    let thrownUnder = null;
    try {
      // The hold's own call throws, once; the observer's revocation read
      // after it (`checkedSocket()`) is the real one.
      let thrown = false;
      revocation.fromSocket = function () {
        if (!thrown) {
          thrown = true;
          throw new Error('the status check failed (test)');
        }
        return realFromSocket.apply(revocation, arguments);
      };
      thrownUnder = await ask(nodes.a, good, null);
    } finally {
      revocation.fromSocket = realFromSocket;
      config.setOverride('pki.paranoid', 'off');
    }
    t.check(thrownUnder.line === 'unverified' && !!thrownUnder.session &&
            capture.rows.length === 0,
            'K2. under paranoid PKI mode a good chain whose status check ' +
            'threw is demoted, and none of its tickets is recorded',
            JSON.stringify({ full: thrownUnder, rows: capture.rows }));
    const thrownOff = await ask(nodes.a, good, thrownUnder.session);
    t.check(thrownOff.resumed && thrownOff.line === 'unverified',
            'K2. paranoid mode turned off, its resumption is unverified: a ' +
            'refused handshake\'s ticket never verifies',
            JSON.stringify(thrownOff));

    // -----------------------------------------------------------------------
    t.log.info('L. the kinds a listener asks now');
    // -----------------------------------------------------------------------
    revocation.resetCache();
    const ticketL = 'tls13:' + crypto.randomBytes(32).toString('hex');
    revocation.recordVerifiedTicket('ldaps', ticketL, ['guards'], 60000);
    t.equal(revocation.verifiedTicket('ldaps', ticketL, ['guards']), true,
            'L. a row answers true for the kinds it holds');
    t.equal(revocation.verifiedTicket('ldaps', ticketL,
                                      ['guards', 'paths']), false,
            'L. a kind its listener asks now that its handshake was not ' +
            'asked demotes (a kind added: paranoid PKI mode turned on)');
    const ticketL2 = 'tls13:' + crypto.randomBytes(32).toString('hex');
    revocation.recordVerifiedTicket('ldaps', ticketL2, ['guards', 'paths'],
                                    60000);
    t.equal(revocation.verifiedTicket('ldaps', ticketL2, ['guards']), true,
            'L. a kind no longer asked is not asked of the row (a kind ' +
            'dropped: paranoid PKI mode turned off)');
    t.equal(revocation.verifiedTicket('custom:other', ticketL2, ['guards']),
            null, 'L. another listener\'s row is not this one\'s');
    t.equal(revocation.recordVerifiedTicket('ldaps', ticketL, [], 60000),
            false, 'L. a handshake that passed no kind writes nothing');

    // -----------------------------------------------------------------------
    t.log.info('M. a proxy whose own resumption is unsettled vouches for ' +
               'nothing');
    // -----------------------------------------------------------------------
    const stsCrypto = require('../common/crypto');
    const forwarded = require('../common/forwarded_client_certificate');
    const proxyPin = stsCrypto.digest('sha256', goodLeaf, 'hex');
    const proxyDoor = new forwarded.ForwardedClientCertificate(
      Object.assign(forwarded.ForwardedClientCertificate.defaultDeps(), {
        config: {
          value: function (key) {
            return ({ 'tls.trustedProxyCertificates': proxyPin,
                      'tls.trustedProxyAddresses': '10.9.0.0/16' })[key] ||
                   '';
          }
        }
      }));
    const proxySocket = function (mark) {
      log.debug("Entering proxySocket(). " + mark);
      const socket = { authorized: true, remoteAddress: '10.9.1.2',
                       getPeerCertificate: function () {
                         return { raw: goodLeaf };
                       } };
      if (mark) {
        socket[mark] = markValue(mark);
      }
      log.debug("Leaving proxySocket().");
      return socket;
    };
    t.check(proxyDoor.fromTrustedProxy({ socket: proxySocket('') }) === true,
            'M. a settled proxy socket with the pinned certificate is ' +
            'trusted (the control)');
    for (const mark of PENDING_MARKS) {
      t.check(proxyDoor.fromTrustedProxy({ socket: proxySocket(mark) }) ===
              false,
              'M. a proxy socket still marked ' + mark + ' is not trusted ' +
              'to forward a certificate');
    }
    const adopterAt = appSource.indexOf('app.use(function ' +
                                        'forwardedClientCertificateLazily(');
    const emptyAt = appSource.indexOf('app.use(function ' +
                                      'emptyEdgeCertificate(');
    t.check(waitAt > 0 && waitAt < adopterAt && waitAt < emptyAt,
            'M. common/app.js settles a resumed session above the RFC 9440 ' +
            'adopter and the edge view, which replace req.socket',
            'wait at ' + waitAt + ', adopter at ' + adopterAt +
            ', edge view at ' + emptyAt);

    // -----------------------------------------------------------------------
    t.log.info('N. an edge proxy\'s resumption is not held for a chain');
    // -----------------------------------------------------------------------
    config.setOverride('global.mode', 'development');
    sharing.add(nodes.b);
    const verdictNoChain = async function () {
      log.debug("Entering verdictNoChain().");
      capture.clear();
      const made = await ask(nodes.a, good, null);
      revocation.resetCache();
      // The ticket's rows replicated and the chain not yet.
      capture.replay();
      const answer = await ask(nodes.b, good, made.session);
      log.debug("Leaving verdictNoChain().");
      return answer;
    };
    const notProxy = await verdictNoChain();
    t.check(notProxy.resumed && notProxy.line === 'verified' &&
            notProxy.ms >= WAIT_MS - 100,
            'N. the control: from a peer that is no proxy, the chain is ' +
            'waited for (#406)', JSON.stringify(notProxy));
    const edgeSet = config.setOverride('global.edgeProxies', '127.0.0.1/32');
    t.check(!!edgeSet && edgeSet.ok !== false,
            'N. the loopback address is an edge proxy for the rest',
            JSON.stringify(edgeSet && edgeSet.errors));
    const fromEdge = await verdictNoChain();
    t.check(fromEdge.resumed && fromEdge.line === 'verified' &&
            fromEdge.ms < WAIT_MS - 300,
            'N. from an edge proxy with no verdict pending, it is answered ' +
            'at once', JSON.stringify(fromEdge));

    // -----------------------------------------------------------------------
    t.log.info('O. an edge proxy\'s resumption of a refusal is unverified');
    // -----------------------------------------------------------------------
    const edgeBroken = await ask(nodes.a, broken, null);
    revocation.resetCache();
    const edgePending = await ask(nodes.b, broken, edgeBroken.session);
    t.check(edgePending.resumed && edgePending.line === 'unverified' &&
            edgePending.error.indexOf('ERR_STS_PATH_RULES') === 0,
            'O. from an edge proxy, a resumption of a refused handshake is ' +
            'settled, unverified, before it is answered',
            JSON.stringify(edgePending));

    // -----------------------------------------------------------------------
    t.log.info('P. an RFC 9440 proxy is one by its address and its pin');
    // -----------------------------------------------------------------------
    config.clearOverride('global.edgeProxies');
    config.setOverride('tls.trustedProxyAddresses', '127.0.0.1/32');
    const stsCryptoP = require('../common/crypto');
    const rootDer = new crypto.X509Certificate(root.cert).raw;
    config.setOverride('tls.trustedProxyCertificates',
                       stsCryptoP.digest('sha256', rootDer, 'hex'));
    const unpinned = await verdictNoChain();
    t.check(unpinned.resumed && unpinned.line === 'verified' &&
            unpinned.ms >= WAIT_MS - 100,
            'P. an unpinned client from inside the proxy range still waits ' +
            'for its chain (#406)', JSON.stringify(unpinned));
    config.setOverride('tls.trustedProxyCertificates',
                       stsCryptoP.digest('sha256', goodLeaf, 'hex'));
    const pinned = await verdictNoChain();
    t.check(pinned.resumed && pinned.line === 'verified' &&
            pinned.ms < WAIT_MS - 300,
            'P. the same client, pinned, is a proxy and is answered at once',
            JSON.stringify(pinned));
    config.clearOverride('tls.trustedProxyAddresses');
    config.clearOverride('tls.trustedProxyCertificates');
    sharing.clear();

    // -----------------------------------------------------------------------
    t.log.info('Q. the store: written once, keyed by digests only');
    // -----------------------------------------------------------------------
    const realmsQ = require('../common/realms');
    const handle = realmsQ.handleFor('tls.verifiedTickets') || {};
    t.check(!handle.mergeRow && typeof handle.expiresAt === 'function',
            'Q. the store is declared with no merge and with an expiry',
            JSON.stringify({ mergeRow: !!handle.mergeRow,
                             retain: handle.retain }));
    revocation.resetCache();
    const ticketQ = 'tls13:' + crypto.randomBytes(32).toString('hex');
    revocation.recordVerifiedTicket('main', ticketQ, ['guards', 'paths'],
                                    60000);
    const cacheRegistry = require('../common/cache_registry');
    const detailQ = cacheRegistry.detail('tls.verified-tickets');
    const rowsQ = (detailQ && detailQ.rows) || [];
    const keyQ = require('../common/crypto').digest('sha256',
      'tls-verified-ticket\nmain\n' + ticketQ, 'hex');
    const flatQ = JSON.stringify(rowsQ);
    t.check(rowsQ.length === 1 &&
            String(rowsQ[0].key).indexOf(keyQ.slice(0, 16)) === 0 &&
            flatQ.indexOf(ticketQ.slice(6, 22)) === -1,
            'Q. the store describes itself to the cache registry, which ' +
            'ejects its expired rows, and its one row is keyed by a digest ' +
            'of the listener and the ticket\'s digest, never the ticket',
            flatQ);
    t.equal(revocation.verifiedTicket('main', ticketQ, ['paths']), true,
            'Q. and the row answers for its ticket');

    // -----------------------------------------------------------------------
    t.log.info('R. a row lives as long as its ticket can be presented');
    // -----------------------------------------------------------------------
    const realNow = Date.now;
    const base = realNow();
    let clock = base;
    Date.now = function () {
      return clock;
    };
    try {
      revocation.resetCache();
      const ticketR = 'tls13:' + crypto.randomBytes(32).toString('hex');
      const hourMs = 3600 * 1000;
      revocation.recordVerifiedTicket('main', ticketR, ['guards', 'paths'],
                                      hourMs);
      clock = base + hourMs + 59 * 1000;
      t.equal(revocation.verifiedTicket('main', ticketR, ['paths']), true,
              'R. the row stands for the listener\'s session lifetime and ' +
              'a minute');
      clock = base + hourMs + 61 * 1000;
      t.equal(revocation.verifiedTicket('main', ticketR, ['paths']), null,
              'R. and is gone after it: nothing renews it');
    } finally {
      Date.now = realNow;
    }
    revocation.resetCache();

    // -----------------------------------------------------------------------
    t.log.info('S. a wait that fails demotes the socket it was settling');
    // -----------------------------------------------------------------------
    const stsCryptoS = require('../common/crypto');
    const realDigest = stsCryptoS.digest;
    const failing = function () {
      log.debug("Entering failing().");
      log.debug("Leaving failing().");
      return {
        authorized: true,
        isSessionReused: function () {
          return true;
        },
        getPeerCertificate: function () {
          return { raw: goodLeaf };
        },
        stsResumedVerdictWanted: {
          listener: 'main', ticket: 'tls13:' + '1'.repeat(64),
          kinds: ['paths'], barriers: 1 }
      };
    };
    const direct = failing();
    const viaMiddleware = failing();
    let nextCalled = false;
    stsCryptoS.digest = function () {
      log.debug("Entering the throwing digest().");
      log.debug("Leaving the throwing digest().");
      throw new Error('digest() made to throw by the test');
    };
    try {
      await revocation.awaitResumedChain(direct);
      await new Promise(function (done) {
        revocation.resumedChainMiddleware()(
          { socket: viaMiddleware }, {}, function () {
            nextCalled = true;
            done();
          });
      });
    } finally {
      stsCryptoS.digest = realDigest;
    }
    t.check(direct.authorized === false &&
            !revocation.resumedVerdictPending(direct),
            'S. awaitResumedChain(): with the record\'s lookup throwing, ' +
            'the socket is demoted and no longer pending',
            JSON.stringify({ authorized: direct.authorized }));
    t.check(nextCalled && viaMiddleware.authorized === false &&
            !revocation.resumedVerdictPending(viaMiddleware),
            'S. the middleware goes on with the socket demoted, not verified',
            JSON.stringify({ authorized: viaMiddleware.authorized }));

    // -----------------------------------------------------------------------
    t.log.info('T. a row lasts as long as its own listener\'s tickets');
    // -----------------------------------------------------------------------
    const listenerMapT = require('../common/listener_map');
    const realById = listenerMapT.listenerById;
    const DAY_S = 86400;
    listenerMapT.listenerById = function (id) {
      log.debug("Entering the stubbed listenerById(). " + id);
      log.debug("Leaving the stubbed listenerById().");
      return String(id) === 'long3105'
        ? { id: 'long3105', clientAuth: 'optional',
            tls: { sessionTimeoutS: DAY_S } }
        : realById.apply(listenerMapT, arguments);
    };
    const realNowT = Date.now;
    try {
      const custom = https.createServer(
        Object.assign(tlsServer.clientAuthOptions('optional'),
                      tlsServer.clientTruststoreOptions(),
                      { key: SERVER.key, cert: SERVER.cert }),
        function (req, res) {
          resumedWait(req, res, function () {
            res.end(verdictLine(req.socket));
          });
        });
      tlsServer.trustClientCertificatesOn(custom, 'issue-3105 custom',
                                          certificateOf,
                                          { kind: 'custom',
                                            realm: 'long3105' });
      tlsServer.observeConnectionsOn(custom, 'issue-3105 custom');
      listeners.push(custom);
      await new Promise(function (ok) {
        custom.listen(0, '127.0.0.1', ok);
      });
      t.equal(tlsServer.listenerLifetimeMs({ server: custom }),
              DAY_S * 1000, 'T. the custom listener\'s own session ' +
              'lifetime is read from its record, not the settings');
      revocation.resetCache();
      capture.clear();
      const customMade = await ask(custom, good, null);
      t.check(customMade.line === 'verified' && capture.rows.length >= 1 &&
              capture.rows[0][0] === 'custom:long3105',
              'T. the good chain verifies on the custom listener and its ' +
              'tickets are recorded for it', JSON.stringify(capture.rows));
      const at = realNowT();
      Date.now = function () {
        return at + 3 * 3600 * 1000;
      };
      t.equal(revocation.verifiedTicket('custom:long3105',
                                        capture.rows[0][1], ['paths']), true,
              'T. three hours later, within the listener\'s 24-hour ' +
              'tickets, the row still stands');
    } finally {
      Date.now = realNowT;
      listenerMapT.listenerById = realById;
    }

    // -----------------------------------------------------------------------
    t.log.info('U. a refusal is never revived by a later good handshake');
    // -----------------------------------------------------------------------
    sharing.add(nodes.a);
    sharing.add(nodes.b);
    config.setOverride('global.mode', 'development');
    revocation.resetCache();
    capture.clear();
    const twinRefused = await ask(nodes.a, goodUnderTwin, null);
    t.check(twinRefused.line === 'unverified' &&
            twinRefused.error.indexOf('ERR_STS_PATH_RULES') === 0 &&
            capture.rows.length === 0,
            'U. the good leaf under the twin Intermediate is demoted and ' +
            'none of its tickets is recorded', JSON.stringify(twinRefused));
    const twinGood = await ask(nodes.a, good, null);
    t.check(twinGood.line === 'verified' && capture.rows.length >= 1,
            'U. a later good full handshake of the same leaf verifies and ' +
            'records its own tickets', JSON.stringify(twinGood));
    for (const node of ['a', 'b']) {
      const refusedLater = await ask(nodes[node], goodUnderTwin,
                                     twinRefused.session);
      t.check(refusedLater.resumed && refusedLater.line === 'unverified',
              'U. on ' + node.toUpperCase() + ', the refused handshake\'s ' +
              'session is still unverified after the good one',
              JSON.stringify(refusedLater));
      const goodLater = await ask(nodes[node], good, twinGood.session);
      t.check(goodLater.resumed && goodLater.line === 'verified',
              'U. on ' + node.toUpperCase() + ', the good handshake\'s ' +
              'session verifies', JSON.stringify(goodLater));
    }

    // -----------------------------------------------------------------------
    t.log.info('V. two handshakes of one leaf at once');
    // -----------------------------------------------------------------------
    revocation.resetCache();
    capture.clear();
    const together = await Promise.all([
      ask(nodes.a, good, null), ask(nodes.a, goodUnderTwin, null),
      ask(nodes.b, good, null)
    ]);
    const issuedTogether = new Set(capture.rows.map(function (args) {
      return args[1];
    }));
    t.check(together[0].line === 'verified' &&
            together[1].line === 'unverified' &&
            together[2].line === 'verified' && issuedTogether.size >= 2,
            'V. at once, the good handshakes verify and record tickets of ' +
            'their own, and the refused one records none',
            JSON.stringify({ lines: together.map(function (one) {
              return one.line;
            }), tickets: issuedTogether.size }));
    const resumedTogether = await Promise.all([
      ask(nodes.b, good, together[0].session),
      ask(nodes.b, goodUnderTwin, together[1].session),
      ask(nodes.a, good, together[2].session)
    ]);
    t.check(resumedTogether[0].resumed && resumedTogether[1].resumed &&
            resumedTogether[2].resumed &&
            resumedTogether[0].line === 'verified' &&
            resumedTogether[1].line === 'unverified' &&
            resumedTogether[2].line === 'verified',
            'V. resumed at once on the other node, each meets its own ' +
            'ticket\'s row', JSON.stringify(resumedTogether.map(
              function (one) {
                return one.line + (one.resumed ? ' resumed' : ' full');
              })));

    // -----------------------------------------------------------------------
    t.log.info('W. TLS 1.2: a ticket is keyed by its master secret');
    // -----------------------------------------------------------------------
    // TLS 1.2 is off by default (#429). The listeners' contexts are built
    // from the policy by applyAnchors(), so they are rebuilt here.
    config.setOverride('tls.disableTls12', false);
    tlsServer.reapplyTruststore();
    revocation.resetCache();
    capture.clear();
    const made12 = await ask(nodes.a, good, null, 'TLSv1.2');
    // The row is written once every check is in, on the next turn.
    await delay(50);
    t.check(made12.line === 'verified' && !!made12.session &&
            capture.rows.length === 1 &&
            /^tls12:[0-9a-f]{64}$/.test(capture.rows[0][1]),
            'W. a TLS 1.2 full handshake records one row, keyed by the ' +
            'digest of its master secret', JSON.stringify(capture.rows));
    const there12 = await ask(nodes.b, good, made12.session, 'TLSv1.2');
    t.check(there12.resumed && there12.line === 'verified',
            'W. resumed on B, it verifies', JSON.stringify(there12));
    capture.clear();
    const broken12 = await ask(nodes.a, broken, null, 'TLSv1.2');
    await delay(50);
    const brokenThere12 = await ask(nodes.b, broken, broken12.session,
                                    'TLSv1.2');
    t.check(broken12.line === 'unverified' && capture.rows.length === 0 &&
            brokenThere12.resumed && brokenThere12.line === 'unverified',
            'W. the broken chain over TLS 1.2 records nothing and resumes ' +
            'unverified on B', JSON.stringify(brokenThere12));
    const lost12 = await ask(nodes.a, good, null, 'TLSv1.2');
    await delay(50);
    revocation.resetCache();
    const barriers12 = watchBarriers(persistence, null);
    let gone12 = null;
    try {
      gone12 = await ask(nodes.b, good, lost12.session, 'TLSv1.2');
    } finally {
      barriers12.stop();
    }
    t.check(gone12.resumed && gone12.line === 'unverified' &&
            barriers12.count >= 2,
            'W. a TLS 1.2 row withheld is given more than one barrier, as ' +
            '#507\'s ticket names are, and never arriving demotes',
            JSON.stringify({ gone: gone12, barriers: barriers12.count }));

    // -----------------------------------------------------------------------
    t.log.info('X. a resumption is issued no NewSessionTicket');
    // -----------------------------------------------------------------------
    config.clearOverride('tls.disableTls12');
    tlsServer.reapplyTruststore();
    revocation.resetCache();
    const fullX = await ask(nodes.a, good, null);
    t.check(fullX.tickets >= 1,
            'X. a TLS 1.3 full handshake issues tickets',
            String(fullX.tickets));
    let sessionX = fullX.session;
    for (let i = 0; i < 3; i++) {
      const resumedX = await ask(i % 2 ? nodes.a : nodes.b, good, sessionX);
      t.check(resumedX.resumed && resumedX.tickets === 0 &&
              resumedX.line === 'verified',
              'X. resumption ' + (i + 1) + ' is issued no ticket, so the ' +
              'one it resumes is still the full handshake\'s',
              JSON.stringify(resumedX));
      sessionX = resumedX.session || sessionX;
    }

    // -----------------------------------------------------------------------
    t.log.info('Y. the bound: by expiry, for replicated rows, in an outage');
    // -----------------------------------------------------------------------
    const bound = runBoundChild();
    const flatY = JSON.stringify(bound);
    const ex = bound.expiry || {};
    t.check(bound.moreWrote === true && ex.size === 64 && ex.dayKept &&
            ex.firstMainGone && ex.restKept && ex.moreKept,
            'Y. a full map forgets the row that dies soonest, not the ' +
            'oldest: a day-long listener\'s rows written first outlive the ' +
            'main port\'s first row written after them', flatY);
    const rep = bound.replicated || {};
    t.check(rep.size === 64 && rep.newestHeld && rep.oldestGone &&
            rep.deadRefused,
            'Y. rows arriving from another node are held under the same ' +
            'bound, and one already dead is not held at all', flatY);
    t.check(rep.workerRefused === true && rep.workerSkipsRestore === true,
            'Y. a request worker, which judges no ticket, restores none and ' +
            'holds none the change log brings', flatY);
    const down = bound.outage || {};
    t.check(down.size === 64 && down.refused === 100 &&
            down.mostLookups <= 8,
            'Y. with every row waiting for the store, a new row is refused ' +
            'and the map does not grow, for a bounded number of looks per ' +
            'insert, not one per row held', flatY);
    t.check(down.afterWrote === true && down.afterSize === 64,
            'Y. and once rows can be forgotten again, a new one is recorded',
            flatY);

    // -----------------------------------------------------------------------
    t.log.info('Z. one commit releases every socket of a turn');
    // -----------------------------------------------------------------------
    const realFlushZ = persistence.flushMinted;
    let flushesZ = 0;
    persistence.flushMinted = function () {
      flushesZ++;
      return realFlushZ.apply(persistence, arguments);
    };
    const releasedZ = [];
    try {
      const socketsZ = [{ destroyed: false }, { destroyed: false },
                        { destroyed: true }];
      socketsZ.forEach(function (socket, i) {
        tlsServer.releaseTicket(socket, true, function () {
          releasedZ.push(String(i));
        });
      });
      tlsServer.releaseTicket(socketsZ[0], true, function () {
        releasedZ.push('0b');
      });
      await delay(300);
    } finally {
      persistence.flushMinted = realFlushZ;
    }
    t.check(flushesZ === 1 &&
            releasedZ.slice().sort().join(',') === '0,0b,1',
            'Z. three sockets\' tickets issued in one turn wait for ONE ' +
            'flush and are released together, a closed socket\'s not at all',
            JSON.stringify({ flushes: flushesZ, released: releasedZ }));

    // -----------------------------------------------------------------------
    t.log.info('AA. a store whose pull hangs: the row wait is bounded');
    // -----------------------------------------------------------------------
    // The re-review of #3106: every barrier was awaited to its end, so a
    // store that does not answer held a resumed request for as long as its
    // pulls took. The wait is bounded by `tls.resumedChainWaitMs`, and at 0
    // it makes no pull at all; a row that has not arrived demotes.
    sharing.add(nodes.a);
    sharing.add(nodes.b);
    const BOUND_AA = 600;
    config.setOverride('tls.resumedChainWaitMs', BOUND_AA);
    revocation.resetCache();
    const hungMade = await ask(nodes.a, good, null);
    revocation.resetCache();
    const realSyncAA = persistence.syncNow;
    let pullsAA = 0;
    persistence.syncNow = function () {
      pullsAA++;
      return new Promise(function () {});
    };
    let hungAA = null;
    let zeroAA = null;
    let zeroPullsAA = -1;
    try {
      hungAA = await ask(nodes.b, good, hungMade.session);
      config.setOverride('tls.resumedChainWaitMs', 0);
      const zeroMade = await ask(nodes.a, good, null);
      revocation.resetCache();
      pullsAA = 0;
      zeroAA = await ask(nodes.b, good, zeroMade.session);
      zeroPullsAA = pullsAA;
    } finally {
      persistence.syncNow = realSyncAA;
      config.setOverride('tls.resumedChainWaitMs', WAIT_MS);
    }
    t.check(hungAA.resumed && hungAA.line === 'unverified' &&
            hungAA.ms < BOUND_AA + 500,
            'AA. with every pull hanging, a resumption whose row is not ' +
            'here is answered, unverified, within tls.resumedChainWaitMs ' +
            'and a small margin', JSON.stringify(hungAA));
    t.check(zeroAA.resumed && zeroAA.line === 'unverified' &&
            zeroAA.ms < 400 && zeroPullsAA === 0,
            'AA. and with tls.resumedChainWaitMs at 0 it makes no pull and ' +
            'is unverified at once',
            JSON.stringify({ zero: zeroAA, pulls: zeroPullsAA }));
  } finally {
    capture.stop();
    tickets.sharesKey = realSharesKey;
    config.clearOverride('global.edgeProxies');
    config.clearOverride('tls.trustedProxyAddresses');
    config.clearOverride('tls.trustedProxyCertificates');
    config.clearOverride('global.mode');
    config.clearOverride('pki.paranoid');
    config.clearOverride('tls.resumedChainWaitMs');
    config.clearOverride('tls.disableTls12');
    revocation.resetCache();
    if (before) {
      tlsServer.truststore.list().anchors.forEach(function (one) {
        if (!before.has(one.fingerprint256)) {
          tlsServer.truststore.remove(one.fingerprint256);
        }
      });
    }
    for (const listener of listeners) {
      tlsServer.forgetListener(listener);
      await stopListener(listener);
    }
    fs.rmSync(scratch, { recursive: true, force: true });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'tls_resumed_path_rules',
  describe: 'a TLS session resumed on any node is verified only when its ' +
            'ticket came from a full handshake that passed the path rules ' +
            'and the chain guards, in every mode: a refused handshake\'s ' +
            'sessions never verify, not even after a later good handshake ' +
            'of the same leaf; a good one\'s verify on any node, a withheld ' +
            'row arriving at a read barrier; a lost row only demotes; and ' +
            'nothing is relayed or recorded unsettled (#3105); the record is ' +
            'bounded by expiry, for replicated rows and through an outage, ' +
            'and one commit releases a turn\'s tickets (#3106)',
  run: run
};
