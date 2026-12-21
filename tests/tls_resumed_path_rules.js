// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tls_resumed_path_rules.js
//
// ===========================================================================
// A SESSION RESUMED ON ANY NODE MEETS ITS FULL HANDSHAKE'S PATH-RULE
// VERDICT, OUTSIDE PARANOID PKI MODE, IN EVERY MODE (#3105; follows #3082,
// #201).
//
// `tls/tls_server.js`'s `holdToPathRules()` asks `pki.peerChainProblem()` of
// the chain OpenSSL verified on the main port and the custom listeners, and
// reports one that breaks a rule as unverified. A resumption hands the
// listener the leaf alone, so an Intermediate that broke a rule is never
// asked again: outside paranoid PKI mode a session resumed from a demoted
// handshake verified, on the same node and on another. The rules' verdict is
// now recorded for the listener and the leaf in `tls.handshakeVerdicts`
// (kind `paths`, rcbj's redesign of 2026-12-21: merged, so a refusal is
// never written over, out-voted or evicted), a resumption whose record holds
// a refusal is demoted, and one with no record here waits for it
// (`revocation_status.awaitResumedChain()`) where it may be on its way,
// demoted unless `ok` arrives.
//
// The fixture that breaks a rule: an Intermediate carrying an EMPTY
// nameConstraints, which RFC 5280 section 4.2.1.10 forbids, x509-limbo found
// OpenSSL accepting, and `pki`'s `nameConstraintsOf()` refuses. The leaf
// under it is an ordinary one, so the leaf alone breaks nothing — exactly
// what a resumption shows.
//
// Two listeners stand for two nodes, as in `tls_resumed_chain_guards.js`:
// one process, one store, one shared session-ticket key; "replication
// withheld" is `revocation_status.resetCache()` between the full handshake
// on A and the resumption on B, and "the row arriving" is a second full
// handshake on A. The main port's shape only (`observeConnectionsOn()` and
// the wait as `common/app.js` mounts it): LDAPS and the debugger's listener
// ask these rules only under paranoid PKI mode. A record can be on its way
// only to a listener sealing tickets under the key an active-active
// cluster's nodes share, which is where the wait is
// (`missingRecordFailsClosed()`, asking
// `session_tickets.sharesKey()` of the socket's listener). This process is
// no cluster, so the facade is stubbed, as `tests/answer_after_commit.js`
// stubs `cluster.isActiveActive()`: E and F name both nodes as sharing the
// key, G and later name none. With `pki.paranoid` off:
//
//   E. product, active-active:
//      1. a good chain through a good Intermediate verifies on A, resumes
//         verified on B with the row there, and with the row withheld waits
//         and verifies once it arrives;
//      2. the chain through the empty-constraint Intermediate is demoted on
//         A (`ERR_STS_PATH_RULES`) with the refusal recorded, and a
//         resumption of it is unverified on A, on B with the row there, and
//         on B with the row withheld — the gap #3105 closes;
//   F. development, active-active, where the rules demote too:
//      1. the same demotion, and the same three resumptions unverified;
//      2. the good chain resumes verified with the row there, waits for a
//         withheld row and verifies once it arrives, and is demoted when it
//         never does (fails closed, after `tls.resumedChainWaitMs`);
//   G. a single node, in both modes: a good chain whose row is gone
//      (`resetCache()`; nothing evicts one now) resumes verified on
//      OpenSSL's verdict rather than being demoted — #3082's own stall, in
//      product too; the broken chain with its row still there is demoted on
//      resumption, and the record survives it;
//   H. nothing is relayed unsettled (the merger's review): in
//      `common/app.js` the wait runs above the cell placement, and
//      `request_pool.peerOf()`, which forwards `authorized` to the cell a
//      request is relayed to, reports a socket still marked pending as
//      unverified;
//   I. nothing is RECORDED unsettled (the second review):
//      `recordClientCertificate()`, which files a sighting, an audit success
//      and a person, records nothing for a socket still marked pending, by
//      the predicate `peerOf()` asks;
//   J. a throw cannot un-demote (the second review): with the full
//      handshake's record false, a resumption whose
//      `CertificateTrust.applies()` throws is still unverified;
//   K. a handshake made under paranoid PKI mode (the second review)
//      records the path rules' own verdict too, so once paranoid mode is
//      turned off a resumption of it on a single node is held to its own
//      handshake's refusal, not to OpenSSL's, and not through paranoid
//      mode's `held` (no fallback to a field written for something else);
//   L. the wait is a LISTENER's (the third review): beside a listener that
//      shares the key, one with tickets of its own (a custom listener, or
//      the main port with `tls.mainPortSharedTickets` off) resumes a good
//      chain whose row is gone, while the sharing one waits and demotes;
//      and the real `sharesKey()` says an untracked listener shares
//      nothing;
//   M. a TLS-terminating proxy whose own resumption is unsettled vouches
//      for no forwarded certificate (the third review):
//      `fromTrustedProxy()` refuses a proxy socket marked pending, and in
//      `common/app.js` the wait runs above the RFC 9440 adopter and the
//      edge view, both of which replace `req.socket`;
//   N. a proxy's own resumption is not held for a chain (the fourth
//      review): from an edge proxy's address (`global.edgeProxies`), a
//      resumed session with its verdict here and its chain not is answered
//      at once, where any other peer waits `tls.resumedChainWaitMs` for the
//      chain (#406) — the control;
//   O. and one still marked pending is settled before it is answered: the
//      broken chain resumed from the edge's address with its row withheld
//      is unverified once the wait runs out;
//   P. an RFC 9440 proxy is one by its address AND its pin (the fifth
//      review): an ordinary client from inside `tls.trustedProxyAddresses`,
//      its certificate unpinned, still waits for its chain; pinned, the
//      same client is a proxy and does not;
//   Q. THE STORE (the redesign): the merge is commutative, idempotent and
//      keeps a refusal with its own expiry whichever side it is on, and
//      drops one past it; an `ok` recorded after a refusal, or a
//      resumption renewing the row, leaves the refusal; another
//      listener's record is not this one's;
//   R. a refusal's expiry is its own (the merger's review of the
//      redesign): an ok's write or renewal never renews it, so it lapses a
//      lifetime after the handshake that refused; and a demoted resumption
//      extends it past the ticket OpenSSL issues it;
//   S. a wait that fails (the record's lookup throwing) demotes the socket
//      it was settling, through `awaitResumedChain()` and through the
//      middleware, rather than leaving it pending and verified;
//   T. a refusal on a custom listener whose own session lifetime (24 h,
//      in its record) is longer than the settings' still stands three
//      hours later: a verdict's expiry is its listener's;
//   U. a later GOOD full handshake of the leaf on the listener ends a
//      refusal and stops its extension, and a refusal after a good
//      handshake still demotes (the merger's second review);
//   V. under paranoid PKI mode (the merger's third review, A), a
//      resumption demoted with the path rules' refusal in its listener's
//      record extends that refusal, as one out of force does, so a session
//      chained through tickets under the mode meets it once the mode is off;
//   W. a resumption is judged and extended only by the kinds its listener
//      asks NOW (the third review, B): a `paths` refusal written on LDAPS
//      under paranoid PKI mode neither demotes a reader asking the guards
//      nor is extended with theirs, and lapses at its own expiry.
//
// Every anchor this file adds is removed before it returns, and every
// setting it overrides is cleared.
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
// section is what any check here could refuse.
function issue(dir, ext, name, issuer, section) {
  log.debug("Entering issue(). " + name);
  const key = path.join(dir, name + '.key');
  const csr = path.join(dir, name + '.csr');
  const crt = path.join(dir, name + '.crt');
  openssl(['req', '-new', '-nodes', '-newkey', 'rsa:3072', '-keyout', key,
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

// One request over HTTPS, TLS 1.3 so that a resumption is a ticket's, with
// `session` offered. Resolves with the listener's answer, the newest
// session the client was given, and how long it took.
function ask(server, material, session) {
  log.debug("Entering ask().");
  log.debug("Leaving ask().");
  return new Promise(function (resolve) {
    const started = Date.now();
    let text = '';
    let ticket = null;
    const socket = tls.connect({
      host: '127.0.0.1', port: server.address().port,
      cert: material.cert, key: material.key, rejectUnauthorized: false,
      minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3',
      session: session || undefined
    }, function () {
      socket.write('GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n');
    });
    socket.on('session', function (s) {
      ticket = s;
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
                ms: Date.now() - started });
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

// A good chain, resumed on the other node: with the row there it verifies,
// and with it withheld it waits and verifies once the row arrives.
async function goodResumes(t, nodes, good, leafDer, mode) {
  log.debug("Entering goodResumes(). " + mode);
  const revocation = require('../common/revocation_status');
  const made = await ask(nodes.a, good, null);
  t.check(made.line === 'verified' && !made.resumed && !!made.session,
          mode + ': a full handshake on A verifies the good chain and gives ' +
          'the client a ticket', JSON.stringify(made));
  t.equal(revocation.handshakeVerdict('main', leafDer, ['paths']), true,
          mode + ': and the path rules\' verdict is recorded as held');
  const there = await ask(nodes.b, good, made.session);
  t.check(there.resumed && there.line === 'verified' && there.ms < WAIT_MS,
          mode + ': resumed on B with the row there, it verifies at once',
          JSON.stringify(there));
  const fresh = await ask(nodes.a, good, null);
  revocation.resetCache();
  const late = ask(nodes.b, good, fresh.session);
  await delay(300);
  // The row arriving: another full handshake on A writes it.
  await ask(nodes.a, good, null);
  const waited = await late;
  t.check(waited.resumed && waited.line === 'verified' && waited.ms >= 250,
          mode + ': resumed on B before the row arrived, it waits for it ' +
          'and then verifies', JSON.stringify(waited));
  log.debug("Leaving goodResumes().");
}

// The chain through the empty-constraint Intermediate: demoted at the full
// handshake, and no resumption of it trusted, here or on the other node,
// with the row there or withheld.
async function brokenStaysDemoted(t, nodes, broken, leafDer, mode) {
  log.debug("Entering brokenStaysDemoted(). " + mode);
  const revocation = require('../common/revocation_status');
  revocation.resetCache();
  const made = await ask(nodes.a, broken, null);
  t.check(made.line === 'unverified' && !made.resumed &&
          made.error.indexOf('ERR_STS_PATH_RULES') === 0 && !!made.session,
          mode + ': the full handshake on A is demoted by a path rule ' +
          '(#201), and the client still has a ticket', JSON.stringify(made));
  t.equal(revocation.handshakeVerdict('main', leafDer, ['paths']), false,
          mode + ': and the refusal is recorded for the leaf');
  const here = await ask(nodes.a, broken, made.session);
  t.check(here.resumed && here.line === 'unverified' &&
          here.error.indexOf('ERR_STS_PATH_RULES') === 0,
          mode + ': resumed on A, it is unverified', JSON.stringify(here));
  const there = await ask(nodes.b, broken, made.session);
  t.check(there.resumed && there.line === 'unverified' &&
          there.ms < WAIT_MS,
          mode + ': resumed on B with the row there, it is unverified at ' +
          'once', JSON.stringify(there));
  const again = await ask(nodes.a, broken, null);
  revocation.resetCache();
  const withheld = await ask(nodes.b, broken, again.session);
  t.check(withheld.resumed && withheld.line === 'unverified' &&
          withheld.error.indexOf('ERR_STS_PATH_RULES') === 0 &&
          withheld.ms >= WAIT_MS - 100,
          mode + ': resumed on B with the row withheld, it waits and is ' +
          'unverified — before #3105 it verified', JSON.stringify(withheld));
  log.debug("Leaving brokenStaysDemoted().");
}

async function run(t) {
  log.debug("Entering run().");
  const config = require('../common/config');
  const tlsServer = require('../tls/tls_server');
  const revocation = require('../common/revocation_status');
  const tickets = require('../tls/session_tickets');
  const realSharesKey = tickets.sharesKey;
  // The listeners that seal tickets under the cluster's shared key.
  const sharing = new Set();
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-3105-'));
  const stamp = String(process.pid) + '-' + Date.now();
  const listeners = [];
  let before = null;
  try {
    const ext = writeExtensions(scratch);
    const root = issue(scratch, ext, 'root-3105-' + stamp, null, 'ca');
    const goodInt = issue(scratch, ext, 'int-3105-' + stamp, root, 'ca');
    const underGood = issue(scratch, ext, 'under-good', goodInt, 'leaf');
    const emptyInt = issue(scratch, ext, 'intnc-3105-' + stamp, root,
                           'emptyNc');
    const underEmpty = issue(scratch, ext, 'under-empty-nc', emptyInt,
                             'leaf');
    const good = { key: underGood.key, cert: underGood.cert + goodInt.cert };
    const broken = { key: underEmpty.key,
                     cert: underEmpty.cert + emptyInt.cert };
    const goodLeaf = new crypto.X509Certificate(underGood.cert).raw;
    const brokenLeaf = new crypto.X509Certificate(underEmpty.cert).raw;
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
    await goodResumes(t, nodes, good, goodLeaf, 'product');
    await brokenStaysDemoted(t, nodes, broken, brokenLeaf, 'product');

    // -----------------------------------------------------------------------
    t.log.info('F. development, where the path rules demote too');
    // -----------------------------------------------------------------------
    config.setOverride('global.mode', 'development');
    await brokenStaysDemoted(t, nodes, broken, brokenLeaf, 'development');
    await goodResumes(t, nodes, good, goodLeaf, 'development');
    const lost = await ask(nodes.a, good, null);
    revocation.resetCache();
    const never = await ask(nodes.b, good, lost.session);
    t.check(never.resumed && never.line === 'unverified' &&
            never.error.indexOf('ERR_STS_PATH_RULES') === 0 &&
            never.ms >= WAIT_MS - 100 && never.ms < 15000,
            'development: resumed on B with the row never arriving, it is ' +
            'demoted once tls.resumedChainWaitMs has passed: it fails ' +
            'closed', JSON.stringify(never));

    // -----------------------------------------------------------------------
    t.log.info('G. a single node: a missing row is not one in transit');
    // -----------------------------------------------------------------------
    sharing.clear();
    for (const mode of ['development', 'product']) {
      config.setOverride('global.mode', mode);
      // In product too since the redesign: #3082's guard wait no longer
      // fails closed on a row that is gone where none can be on its way.
      // `resetCache()` also drops the chain, which #406's own wait looks
      // for, so the time is not asserted: the verdict is.
      const made = await ask(nodes.a, good, null);
      revocation.resetCache();
      const gone = await ask(nodes.a, good, made.session);
      t.check(gone.resumed && gone.line === 'verified',
              mode + ', one node: a good chain whose row is gone resumes ' +
              'verified, on OpenSSL\'s verdict', JSON.stringify(gone));
      const refused = await ask(nodes.a, broken, null);
      t.check(refused.line === 'unverified' &&
              refused.error.indexOf('ERR_STS_PATH_RULES') === 0,
              mode + ', one node: the broken chain is demoted at its full ' +
              'handshake', JSON.stringify(refused));
      const resumed = await ask(nodes.a, broken, refused.session);
      t.check(resumed.resumed && resumed.line === 'unverified' &&
              resumed.error.indexOf('ERR_STS_PATH_RULES') === 0,
              mode + ', one node: and resumed with its row there, it is ' +
              'unverified', JSON.stringify(resumed));
      t.equal(revocation.handshakeVerdict('main', brokenLeaf, ['paths']),
              false, mode + ', one node: the refusal is still recorded ' +
              'after the resumption');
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
    // Paranoid PKI mode's hold, and the listener's record of the chain
    // guards and the path rules (`markVerdictPending()`).
    const PENDING_MARKS = ['stsResumedHoldPending', 'stsResumedVerdictWanted'];
    const markValue = function (mark) {
      log.debug("Entering markValue(). " + mark);
      log.debug("Leaving markValue().");
      return mark === 'stsResumedVerdictWanted'
        ? { listener: 'main', kinds: ['guards', 'paths'] } : true;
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
    const throwMade = await ask(nodes.a, broken, null);
    t.equal(revocation.handshakeVerdict('main', brokenLeaf, ['paths']),
            false, 'J. the full handshake recorded the refusal');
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
    t.log.info('K. a handshake made under paranoid PKI mode, then mode off');
    // -----------------------------------------------------------------------
    revocation.resetCache();
    config.setOverride('pki.paranoid', 'on');
    let underParanoid = null;
    try {
      underParanoid = await ask(nodes.a, broken, null);
    } finally {
      config.setOverride('pki.paranoid', 'off');
    }
    t.check(underParanoid.line === 'unverified' && !!underParanoid.session,
            'K. under paranoid PKI mode the full handshake is demoted',
            JSON.stringify(underParanoid));
    t.equal(revocation.handshakeVerdict('main', brokenLeaf, ['paths']),
            false, 'K. and the path rules\' own refusal is recorded for ' +
            'the listener and the leaf, beside the hold\'s');
    const offNow = await ask(nodes.a, broken, underParanoid.session);
    t.check(offNow.resumed && offNow.line === 'unverified' &&
            offNow.error.indexOf('ERR_STS_PATH_RULES') === 0,
            'K. paranoid mode turned off, a resumption of it on a single ' +
            'node is held to its own handshake\'s refusal, not OpenSSL\'s',
            JSON.stringify(offNow));

    // -----------------------------------------------------------------------
    t.log.info('V. under paranoid PKI mode a demoted resumption extends ' +
               'the path rules\' refusal');
    // -----------------------------------------------------------------------
    revocation.resetCache();
    const realExtend = revocation.extendHandshakeRefusal;
    const extended = [];
    config.setOverride('pki.paranoid', 'on');
    let paranoidResumed = null;
    try {
      const paranoidMade = await ask(nodes.a, broken, null);
      revocation.extendHandshakeRefusal = function (listener, raw, ms,
                                                    kinds) {
        log.debug("Entering the spying extendHandshakeRefusal().");
        extended.push({ listener: listener, kinds: kinds,
                        leaf: Buffer.compare(raw, brokenLeaf) === 0 });
        log.debug("Leaving the spying extendHandshakeRefusal().");
        return realExtend.apply(revocation, arguments);
      };
      paranoidResumed = await ask(nodes.a, broken, paranoidMade.session);
    } finally {
      revocation.extendHandshakeRefusal = realExtend;
      config.setOverride('pki.paranoid', 'off');
    }
    t.check(paranoidResumed.resumed &&
            paranoidResumed.line === 'unverified',
            'V. the resumption under paranoid PKI mode is demoted',
            JSON.stringify(paranoidResumed));
    t.check(extended.some(function (call) {
      return call.listener === 'main' && call.leaf &&
             JSON.stringify(call.kinds) === '["paths"]';
    }), 'V. and it extended the path rules\' refusal for that listener ' +
        'and leaf', JSON.stringify(extended));

    // -----------------------------------------------------------------------
    t.log.info('L. a listener with tickets of its own, beside one sharing');
    // -----------------------------------------------------------------------
    // B shares the cluster's key and A does not, as the main port beside a
    // custom listener (never tracked) or the main port with
    // tls.mainPortSharedTickets off: a session resumed on A was made on A.
    sharing.add(nodes.b);
    config.setOverride('global.mode', 'development');
    const own = await ask(nodes.a, good, null);
    revocation.resetCache();
    const ownGone = await ask(nodes.a, good, own.session);
    t.check(ownGone.resumed && ownGone.line === 'verified',
            'L. on a listener with tickets of its own, a good chain whose ' +
            'row is gone resumes verified, though another listener shares ' +
            'the key', JSON.stringify(ownGone));
    const viaShared = await ask(nodes.a, good, null);
    revocation.resetCache();
    const sharedGone = await ask(nodes.b, good, viaShared.session);
    t.check(sharedGone.resumed && sharedGone.line === 'unverified' &&
            sharedGone.ms >= WAIT_MS - 100,
            'L. on the listener sharing the key, the same withheld row is ' +
            'waited for and, never arriving, demotes',
            JSON.stringify(sharedGone));
    sharing.clear();
    t.equal(realSharesKey.call(tickets, nodes.a), false,
            'L. the real sharesKey(): a listener never tracked shares no key');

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
      const made = await ask(nodes.a, good, null);
      revocation.resetCache();
      // The verdicts replicated and the chain not yet.
      revocation.recordHandshakeVerdict('main', goodLeaf, 'guards', true);
      revocation.recordHandshakeVerdict('main', goodLeaf, 'paths', true);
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
    t.log.info('O. an edge proxy\'s pending verdict is still settled first');
    // -----------------------------------------------------------------------
    const edgeBroken = await ask(nodes.a, broken, null);
    revocation.resetCache();
    const edgePending = await ask(nodes.b, broken, edgeBroken.session);
    t.check(edgePending.resumed && edgePending.line === 'unverified' &&
            edgePending.error.indexOf('ERR_STS_PATH_RULES') === 0 &&
            edgePending.ms >= WAIT_MS - 100,
            'O. from an edge proxy with the verdict pending and never ' +
            'arriving, it is settled, unverified, before it is answered',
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
    sharing.clear();

    // -----------------------------------------------------------------------
    t.log.info('Q. the store: a refusal is never written over');
    // -----------------------------------------------------------------------
    const handle = require('../common/realms')
      .handleFor('tls.handshakeVerdicts') || {};
    t.check(handle.mergeRow === revocation.mergeHandshakeVerdict &&
            handle.mergeOnApply === true && handle.retain === 'keep' &&
            typeof handle.expiresAt === 'function',
            'Q. the store is declared with the merge at the flush and on ' +
            'every arriving change, kept until it expires',
            JSON.stringify({ mergeOnApply: handle.mergeOnApply,
                             retain: handle.retain }));
    const merge = revocation.mergeHandshakeVerdict;
    const soon = Date.now() + 3600 * 1000;
    const later = soon + 3600 * 1000;
    const okRow = { listener: 'main', pathsOk: later, guardsOk: later };
    const refusedRow = { listener: 'main', pathsRefused: soon };
    const one = merge(okRow, refusedRow);
    const other = merge(refusedRow, okRow);
    t.equal(JSON.stringify(one), JSON.stringify(other),
            'Q. the merge is commutative');
    t.check(one.pathsRefused === soon && one.pathsOk === later &&
            one.guardsOk === later && one.until === later,
            'Q. it keeps the refusal with its OWN expiry, whichever side it ' +
            'is on, and each other expiry the later of the two',
            JSON.stringify(one));
    t.equal(JSON.stringify(merge(one, one)), JSON.stringify(one),
            'Q. and is idempotent');
    t.equal(JSON.stringify(merge(merge(one, okRow), refusedRow)),
            JSON.stringify(one), 'Q. and merging either side again ' +
            'changes nothing');
    t.check(okRow.pathsOk === later && refusedRow.pathsRefused === soon &&
            !('until' in refusedRow),
            'Q. neither argument is changed');
    const lapsed = merge({ listener: 'main', pathsRefused: Date.now() - 1,
                           pathsOk: later }, {});
    t.check(!('pathsRefused' in lapsed) && lapsed.pathsOk === later,
            'Q. a refusal past its own expiry is dropped by the merge',
            JSON.stringify(lapsed));
    revocation.resetCache();
    revocation.recordHandshakeVerdict('main', goodLeaf, 'guards', true);
    revocation.recordHandshakeVerdict('main', goodLeaf, 'paths', false);
    revocation.keepHandshakeVerdict('main', goodLeaf);
    t.equal(revocation.handshakeVerdict('main', goodLeaf, ['paths']), false,
            'Q. a refusal recorded after an ok stands, and a renewal of the ' +
            'ok leaves it standing');
    t.equal(revocation.handshakeVerdict('main', goodLeaf, ['guards']), true,
            'Q. a refusal of the path rules is not a reader\'s that asks ' +
            'the guards alone (the third review, B)');
    t.equal(revocation.handshakeVerdict('custom:other', goodLeaf,
                                        ['paths']), null,
            'Q. another listener\'s record is not this one\'s');
    revocation.recordHandshakeVerdict('ldaps', goodLeaf, 'guards', true);
    t.equal(revocation.handshakeVerdict('ldaps', goodLeaf, ['guards']), true,
            'Q. a listener whose own handshake held answers true');
    t.equal(revocation.handshakeVerdict('ldaps', goodLeaf,
                                        ['guards', 'paths']), null,
            'Q. and null while a kind it asks is missing');

    // -----------------------------------------------------------------------
    t.log.info('R. a refusal outlives neither its handshake nor its ' +
               'sessions');
    // -----------------------------------------------------------------------
    const life = revocation.verdictLifetimeMs();
    const realNow = Date.now;
    const base = realNow();
    let clock = base;
    Date.now = function () {
      return clock;
    };
    try {
      revocation.resetCache();
      revocation.recordHandshakeVerdict('main', brokenLeaf, 'paths', false);
      // Renewing an ok, or another kind's ok, does not touch the refusal.
      clock = base + 1000;
      revocation.recordHandshakeVerdict('main', brokenLeaf, 'guards', true);
      revocation.keepHandshakeVerdict('main', brokenLeaf);
      clock = base + life - 1000;
      t.equal(revocation.handshakeVerdict('main', brokenLeaf, ['paths']),
              false, 'R1. the refusal still stands before its own expiry');
      clock = base + life + 1000;
      t.equal(revocation.handshakeVerdict('main', brokenLeaf,
                                          ['guards']), true,
              'R1. and once its own expiry has passed it is gone: nothing ' +
              'but its own handshake or a resumption it demoted renewed it');

      // U. A later GOOD full handshake of the same leaf on the same
      // listener ends a refusal (the merger's second review): its
      // resumptions verify and no demotion extends the refusal. A refusal
      // after a good handshake still demotes.
      revocation.resetCache();
      clock = base;
      revocation.recordHandshakeVerdict('main', brokenLeaf, 'paths', false);
      clock = base + 5000;
      revocation.recordHandshakeVerdict('main', brokenLeaf, 'paths', true);
      t.equal(revocation.handshakeVerdict('main', brokenLeaf, ['paths']),
              true, 'U. a good full handshake after a refusal: its ' +
              'resumptions verify');
      revocation.extendHandshakeRefusal('main', brokenLeaf, undefined,
                                        ['paths']);
      clock = base + life + 1000;
      revocation.recordHandshakeVerdict('main', brokenLeaf, 'paths', true);
      t.equal(revocation.handshakeVerdict('main', brokenLeaf, ['paths']),
              true, 'U. and an extension asked after it changes nothing a ' +
              'reader sees: the ended refusal is not revived');
      clock = base + life + 6000;
      revocation.recordHandshakeVerdict('main', brokenLeaf, 'paths', false);
      t.equal(revocation.handshakeVerdict('main', brokenLeaf, ['paths']),
              false, 'U. a refusal after a good handshake still demotes');
      const reordered = revocation.mergeHandshakeVerdict(
        { listener: 'main', pathsRefused: base + 3 * life,
          pathsRefusedAt: base + 10 },
        { listener: 'main', pathsOk: base + 3 * life, pathsOkAt: base + 20 });
      t.check(reordered.pathsRefusedAt === base + 10 &&
              reordered.pathsOkAt === base + 20,
              'U. the merge keeps both handshake times; the read compares ' +
              'them', JSON.stringify(reordered));

      // A refused session resumed and demoted just before the refusal's
      // expiry: OpenSSL issues it a fresh ticket, and the refusal must
      // outlive that ticket.
      revocation.resetCache();
      clock = base;
      revocation.recordHandshakeVerdict('main', goodLeaf, 'guards', false);
      clock = base + life - 1000;
      revocation.extendHandshakeRefusal('main', goodLeaf, undefined,
                                        ['guards']);
      clock = base + 2 * life - 1000;
      t.equal(revocation.handshakeVerdict('main', goodLeaf, ['guards']),
              false, 'R2. a demoted resumption extends the refusal that ' +
              'demoted it past the ticket it is issued');
      clock = base + 3 * life;
      t.equal(revocation.handshakeVerdict('main', goodLeaf, ['guards']),
              null, 'R2. and with no resumption since, it expires');

      // W. LDAPS asks the guards alone once paranoid PKI mode is off; a
      // `paths` refusal written there under the mode can never be cleared
      // by a full handshake that no longer asks the path rules.
      revocation.resetCache();
      clock = base;
      revocation.recordHandshakeVerdict('ldaps', goodLeaf, 'paths', false);
      revocation.recordHandshakeVerdict('ldaps', goodLeaf, 'guards', true);
      t.equal(revocation.handshakeVerdict('ldaps', goodLeaf, ['guards']),
              true, 'W. a paths refusal does not demote a resumption ' +
              'judged by the guards alone');
      t.equal(revocation.handshakeVerdict('ldaps', goodLeaf, ['paths']),
              false, 'W. though it stands for a reader still asking the ' +
              'path rules');
      clock = base + life - 1000;
      revocation.extendHandshakeRefusal('ldaps', goodLeaf, undefined,
                                        ['guards']);
      revocation.keepHandshakeVerdict('ldaps', goodLeaf);
      clock = base + life + 1000;
      t.equal(revocation.handshakeVerdict('ldaps', goodLeaf, ['paths']),
              null, 'W. extending and keeping for the guards leave the ' +
              'paths refusal to lapse at its own expiry');
      revocation.resetCache();
      clock = base;
      revocation.recordHandshakeVerdict('ldaps', goodLeaf, 'paths', false);
      revocation.recordHandshakeVerdict('ldaps', goodLeaf, 'guards', false);
      clock = base + life - 1000;
      revocation.extendHandshakeRefusal('ldaps', goodLeaf, undefined,
                                        ['guards']);
      clock = base + life + 1000;
      t.check(revocation.handshakeVerdict('ldaps', goodLeaf,
                                          ['guards']) === false &&
              revocation.handshakeVerdict('ldaps', goodLeaf,
                                          ['paths']) === null,
              'W. an extension for the guards extends the guards\' ' +
              'refusal and not the path rules\'');
    } finally {
      Date.now = realNow;
    }
    revocation.resetCache();
    const extendAt = fs.readFileSync(path.join(__dirname, '..', 'tls',
                                               'tls_server.js'), 'utf8')
      .split('revocationStatus.extendHandshakeRefusal(').length - 1;
    t.equal(extendAt, 3, 'R2. every place a resumption is demoted by its ' +
            'record (the guards\', the path rules\' and the path rules\' ' +
            'under paranoid PKI mode or a leaf of its own) extends the ' +
            'refusal');
    const extendCalls = fs.readFileSync(path.join(__dirname, '..', 'tls',
                                                  'tls_server.js'), 'utf8')
      .split('revocationStatus.extendHandshakeRefusal(').slice(1)
      .map(function (call) {
        return call.slice(0, call.indexOf(');'));
      });
    t.check(extendCalls.every(function (call) {
      return /\['(guards|paths)'\]\s*$/.test(call);
    }), 'W. each extends only the kind it was demoted for',
            JSON.stringify(extendCalls));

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
        stsResumedVerdictWanted: { listener: 'main', kinds: ['paths'] }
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
    t.log.info('T. a refusal lasts as long as its own listener\'s tickets');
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
      const threeHours = 3 * 3600 * 1000;
      t.check(revocation.verdictLifetimeMs() < threeHours,
              'T. the settings alone would give a verdict under three hours',
              String(revocation.verdictLifetimeMs()));
      revocation.resetCache();
      const customRefused = await ask(custom, broken, null);
      t.check(customRefused.line === 'unverified' &&
              customRefused.error.indexOf('ERR_STS_PATH_RULES') === 0,
              'T. the broken chain is demoted on the custom listener',
              JSON.stringify(customRefused));
      const at = realNowT();
      Date.now = function () {
        return at + threeHours;
      };
      t.equal(revocation.handshakeVerdict('custom:long3105', brokenLeaf,
                                          ['paths']), false,
              'T. three hours later, within the listener\'s 24-hour ' +
              'tickets, the refusal still stands');
    } finally {
      Date.now = realNowT;
      listenerMapT.listenerById = realById;
    }
  } finally {
    tickets.sharesKey = realSharesKey;
    config.clearOverride('global.edgeProxies');
    config.clearOverride('tls.trustedProxyAddresses');
    config.clearOverride('tls.trustedProxyCertificates');
    config.clearOverride('global.mode');
    config.clearOverride('pki.paranoid');
    config.clearOverride('tls.resumedChainWaitMs');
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
  describe: 'a TLS session resumed on any node meets its full handshake\'s ' +
            'path-rule verdict outside paranoid PKI mode, in every mode: a ' +
            'chain a path rule demoted is never trusted on resumption, in ' +
            'active-active a good chain waits for a withheld row and ' +
            'nothing arriving fails closed, a single node does not demote, ' +
            'nothing is relayed to another cell unsettled, and the record ' +
            'never lets a refusal be written over (#3105)',
  run: run
};
