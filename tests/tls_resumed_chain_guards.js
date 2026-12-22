// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tls_resumed_chain_guards.js
//
// ===========================================================================
// A SESSION RESUMED ON ANOTHER NODE IS VERIFIED ONLY WHEN ITS TICKET CAME
// FROM A FULL HANDSHAKE THAT PASSED THE CHAIN GUARDS (#3082; follows #3070,
// #212; #3105's design, "record only the tickets of handshakes that
// verified").
//
// A resumption hands a listener the client's leaf alone, so #3070's hash
// guard (an Intermediate signed over SHA-224) and #212's curve guard (an
// Intermediate on a curve outside the NIST set) cannot ask the chain again.
// Until #3082 a session resumed on a node the demotion's record had not
// reached yet verified. A full handshake's tickets are now recorded in
// `tls.verifiedTickets` only when its chain passed every check asked of it,
// and `tls/tls_server.js`'s `holdChainGuardVerdict()` keeps a resumed
// session verified only when its own ticket's row is there; on a listener
// sealing tickets under the key the nodes share, a row not here yet is
// asked for once more at a read barrier (`revocation_status
// .awaitResumedChain()`), and nothing arriving demotes it, in every mode.
//
// Two listeners stand for two nodes: one process, so one store, and they
// share a session-ticket key as an active-active cluster's nodes do
// (`tls/session_tickets.ts`; its `sharesKey()` is stubbed to say so of
// them, since the test sets the key itself). "Replication withheld" is
// `revocation_status.resetCache()` between the full handshake on A and the
// resumption on B; "the row arriving" is the rows A wrote
// (`recordVerifiedTicket()`, spied) written again at B's read barrier
// (`persistence.syncNow()`, stubbed). Each shape is asked: the main port's
// (HTTPS, `observeConnectionsOn()`, the wait as `common/app.js` mounts it)
// and LDAPS' (a raw stream, `holdConnectionsOn()`). In product mode, with
// `pki.paranoid` off:
//
//   A. a good chain: resumed on B with the row there it verifies; with the
//      row withheld it is verified once the row arrives at the barrier;
//      with the row never arriving it is demoted after the barrier
//      (STS-TLS-0058), not after `tls.resumedChainWaitMs`;
//   B. a chain with an Intermediate signed over SHA-224: demoted on A, no
//      ticket recorded, and resumed on B unverified — the gap #3082 closes;
//   C. a chain with an Intermediate on brainpoolP256r1: refused on A, no
//      ticket recorded, and no resumption of it on B is trusted;
//   D. development, where SHA-224 is accepted: a resumption verifies with
//      its row there, and with the row never arriving on a listener
//      sharing the key it is demoted as in product;
//   E. a listener with tickets of its own: a good session whose row is gone
//      is demoted and makes no barrier (a lost row only demotes), and a
//      refused one is demoted;
//   F. the hash guard is a kind of its own (the review of #3137): a session
//      made in development from a SHA-224 Intermediate's chain is demoted
//      once resumed in product, a good chain's is not, and one made under
//      `tls.acceptSha224ClientCertificates` verifies resumed while it is
//      on and is demoted once it is off.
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
  name: 'tls_resumed_chain_guards',
  level: process.env.LOG_LEVEL || 'info' });

const SERVER = { key: '', cert: '' };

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

function writeExtensions(dir) {
  log.debug("Entering writeExtensions().");
  const file = path.join(dir, 'ext.cnf');
  fs.writeFileSync(file, [
    '[ca]',
    'basicConstraints = critical, CA:TRUE',
    'keyUsage = critical, keyCertSign, cRLSign',
    'subjectKeyIdentifier = hash',
    'authorityKeyIdentifier = keyid:always',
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
// `digest`, with `section`'s extensions; `keyArgs` makes its key (RSA-3072
// when omitted, so no key size is what refuses it in product).
function issue(dir, ext, name, issuer, digest, section, keyArgs) {
  log.debug("Entering issue(). " + name);
  const key = path.join(dir, name + '.key');
  const csr = path.join(dir, name + '.csr');
  const crt = path.join(dir, name + '.crt');
  openssl(['req', '-new', '-nodes'].concat(keyArgs ||
    ['-newkey', 'rsa:3072'], ['-keyout', key, '-out', csr,
    '-subj', '/CN=' + name]));
  const signer = issuer
    ? ['-CA', issuer.crtFile, '-CAkey', issuer.keyFile, '-set_serial',
       '0x' + crypto.randomBytes(8).toString('hex')]
    : ['-signkey', key];
  openssl(['x509', '-req', '-in', csr, '-days', '2', '-' + digest,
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

// One connection, TLS 1.3 so that a resumption is a ticket's (the TLS 1.2
// ticket's server-name record is per listener, `checkResumedName()`), with
// `session` offered; over HTTP when `http`. Resolves with the listener's
// answer, the newest session the client was given, and how long it took.
function ask(server, material, session, http) {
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
      if (http) {
        socket.write('GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n' +
                     '\r\n');
      }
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
      const body = http && text.indexOf('\r\n\r\n') >= 0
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
// as `session_tickets.ts`'s `track()` does: a truststore change rebuilds the
// context, which puts a random key back.
function shareTicketKey(server, key) {
  log.debug("Entering shareTicketKey().");
  server.on('connection', function () {
    server.setTicketKeys(key);
  });
  log.debug("Leaving shareTicketKey().");
}

// The rows the listeners write, so a test can withhold them and let them
// arrive at a read barrier. `stop()` puts the real function back.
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

// Counts the read barriers, and at the first lets `arrive` run.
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
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-3082-'));
  const stamp = String(process.pid) + '-' + Date.now();
  const listeners = [];
  let before = null;
  const capture = captureRows(revocation);
  try {
    const ext = writeExtensions(scratch);
    const root = issue(scratch, ext, 'root-3082-' + stamp, null, 'sha256',
                       'ca');
    const good = issue(scratch, ext, 'good', root, 'sha256', 'leaf');
    const weakInt = issue(scratch, ext, 'int224-3082-' + stamp, root,
                          'sha224', 'ca');
    const underWeak = issue(scratch, ext, 'under-weak', weakInt, 'sha256',
                            'leaf');
    const curveInt = issue(scratch, ext, 'intbp-3082-' + stamp, root,
                           'sha256', 'ca',
                           ['-newkey', 'ec', '-pkeyopt',
                            'ec_paramgen_curve:brainpoolP256r1']);
    const underCurve = issue(scratch, ext, 'under-curve', curveInt, 'sha256',
                             'leaf', ['-newkey', 'ec', '-pkeyopt',
                                      'ec_paramgen_curve:P-256']);
    const weakChain = { key: underWeak.key,
                        cert: underWeak.cert + weakInt.cert };
    const curveChain = { key: underCurve.key,
                         cert: underCurve.cert + curveInt.cert };
    const server = issue(scratch, ext, 'server', root, 'sha256', 'leaf');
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
    // LDAPS' shape: a stream, held by `holdConnectionsOn()`, answering once
    // the socket is settled, as ldapjs reads only after the pause.
    const streamNode = function (name) {
      log.debug("Entering streamNode().");
      const listener = tls.createServer(
        Object.assign(tlsServer.clientAuthOptions('optional'),
                      tlsServer.clientTruststoreOptions(),
                      { key: SERVER.key, cert: SERVER.cert }));
      tlsServer.trustClientCertificatesOn(listener, name, certificateOf);
      tlsServer.holdConnectionsOn(listener, name);
      listener.on('secureConnection', function (socket) {
        Promise.resolve(socket.certificateTrustSettled).then(function () {
          if (!socket.destroyed) {
            socket.end(verdictLine(socket));
          }
        });
      });
      shareTicketKey(listener, ticketKey);
      listeners.push(listener);
      log.debug("Leaving streamNode().");
      return listener;
    };
    const shapes = [
      { name: 'the main port\'s shape', http: true,
        a: mainNode('issue-3082 main A'), b: mainNode('issue-3082 main B') },
      { name: 'LDAPS\' shape', http: false,
        a: streamNode('issue-3082 stream A'),
        b: streamNode('issue-3082 stream B') }
    ];
    for (const shape of shapes) {
      for (const listener of [shape.a, shape.b]) {
        await new Promise(function (ok) {
          listener.listen(0, '127.0.0.1', ok);
        });
      }
    }
    before = new Set(tlsServer.truststore.list().anchors.map(
      function (one) {
        return one.fingerprint256;
      }));
    const added = tlsServer.truststore.add(root.cert, { strict: true });
    t.equal(added.added, 1, 'the test Root is an anchor');
    tickets.sharesKey = function (server) {
      log.debug("Entering the stubbed sharesKey().");
      log.debug("Leaving the stubbed sharesKey().");
      return sharing.has(server);
    };
    for (const shape of shapes) {
      sharing.add(shape.a);
      sharing.add(shape.b);
    }
    config.setOverride('global.mode', 'product');
    config.setOverride('pki.paranoid', 'off');
    config.setOverride('tls.resumedChainWaitMs', 1500);

    for (const shape of shapes) {
      const on = shape.name;
      const askA = function (material, session) {
        log.debug("Entering askA().");
        log.debug("Leaving askA().");
        return ask(shape.a, material, session, shape.http);
      };
      const askB = function (material, session) {
        log.debug("Entering askB().");
        log.debug("Leaving askB().");
        return ask(shape.b, material, session, shape.http);
      };
      // ---------------------------------------------------------------------
      t.log.info('A. ' + on + ': a good chain, resumed on the other node');
      // ---------------------------------------------------------------------
      const made = await askA(good, null);
      t.check(made.line === 'verified' && !made.resumed && !!made.session,
              on + ': a full handshake on A verifies the good chain and ' +
              'gives the client a ticket', JSON.stringify(made));
      const resumedHere = await askB(good, made.session);
      t.check(resumedHere.resumed && resumedHere.line === 'verified',
              on + ': resumed on B with the row there, it verifies',
              JSON.stringify(resumedHere));
      capture.rows.length = 0;
      const fresh = await askA(good, null);
      revocation.resetCache();
      const arriving = watchBarriers(persistence, capture.replay);
      let waited = null;
      try {
        waited = await askB(good, fresh.session);
      } finally {
        arriving.stop();
      }
      t.check(waited.resumed && waited.line === 'verified' &&
              arriving.count >= 1,
              on + ': resumed on B before the row arrived, it is verified ' +
              'once the row arrives at the read barrier',
              JSON.stringify({ waited: waited, barriers: arriving.count }));
      const lost = await askA(good, null);
      revocation.resetCache();
      const neverBarriers = watchBarriers(persistence, null);
      let never = null;
      try {
        never = await askB(good, lost.session);
      } finally {
        neverBarriers.stop();
      }
      t.check(never.resumed && never.line === 'unverified' &&
              never.error.indexOf('ERR_STS_PATH_RULES') === 0 &&
              neverBarriers.count >= 1 && never.ms < 1400,
              on + ': resumed on B with the row never arriving, it is ' +
              'demoted after the read barrier, not after ' +
              'tls.resumedChainWaitMs', JSON.stringify(
                { never: never, barriers: neverBarriers.count }));

      // ---------------------------------------------------------------------
      t.log.info('B. ' + on + ': an Intermediate signed over SHA-224');
      // ---------------------------------------------------------------------
      capture.rows.length = 0;
      const weak = await askA(weakChain, null);
      t.check(weak.line === 'unverified' && !weak.resumed &&
              weak.error.indexOf('ERR_STS_WEAK_SIGNATURE') === 0 &&
              !!weak.session,
              on + ': the full handshake on A is demoted, and the client ' +
              'still has a ticket', JSON.stringify(weak));
      t.equal(capture.rows.length, 0,
              on + ': and none of its tickets is recorded');
      const weakThere = await askB(weakChain, weak.session);
      t.check(weakThere.resumed && weakThere.line === 'unverified',
              on + ': resumed on B, it is unverified — before #3082 it ' +
              'verified', JSON.stringify(weakThere));

      // ---------------------------------------------------------------------
      t.log.info('C. ' + on + ': an Intermediate on brainpoolP256r1');
      // ---------------------------------------------------------------------
      revocation.resetCache();
      capture.rows.length = 0;
      const curved = await askA(curveChain, null);
      t.check(curved.line !== 'verified',
              on + ': the full handshake on A is refused (#212)',
              JSON.stringify(curved));
      t.equal(capture.rows.length, 0,
              on + ': and none of its tickets is recorded');
      // A connection closed at once may leave the client no ticket, which
      // is nothing to resume; one that does leaves a resumption that must
      // not be trusted.
      if (curved.session) {
        const curveThere = await askB(curveChain, curved.session);
        t.check(curveThere.line !== 'verified',
                on + ': resumed on B, it is not trusted',
                JSON.stringify(curveThere));
      } else {
        t.log.info(on + ': the refused handshake left the client no ' +
                   'ticket, so there is no resumption to trust');
      }
    }

    // -----------------------------------------------------------------------
    t.log.info('D. development: a resumption meets its row as in product');
    // -----------------------------------------------------------------------
    config.setOverride('global.mode', 'development');
    const stream = shapes[1];
    revocation.resetCache();
    const devMade = await ask(stream.a, weakChain, null, false);
    t.equal(devMade.line, 'verified', 'development: the SHA-224 ' +
            'Intermediate chain verifies, as it always did');
    const devThere = await ask(stream.b, weakChain, devMade.session, false);
    t.check(devThere.resumed && devThere.line === 'verified' &&
            devThere.ms < 1000,
            'development: resumed on B with the row there, nothing waits ' +
            'and it verifies', JSON.stringify(devThere));
    const devAgain = await ask(stream.a, weakChain, null, false);
    revocation.resetCache();
    const devWithheld = await ask(stream.b, weakChain, devAgain.session,
                                  false);
    t.check(devWithheld.resumed && devWithheld.line === 'unverified',
            'development: resumed on B with the row never arriving on a ' +
            'listener sharing the key, it is demoted as in product',
            JSON.stringify(devWithheld));

    // -----------------------------------------------------------------------
    t.log.info('E. a listener with tickets of its own: a lost row demotes');
    // -----------------------------------------------------------------------
    config.setOverride('global.mode', 'product');
    sharing.clear();
    const own = shapes[0];
    const ownMade = await ask(own.a, good, null, true);
    revocation.resetCache();
    const ownBarriers = watchBarriers(persistence, null);
    let ownGone = null;
    try {
      ownGone = await ask(own.a, good, ownMade.session, true);
    } finally {
      ownBarriers.stop();
    }
    t.check(ownGone.resumed && ownGone.line === 'unverified' &&
            ownBarriers.count === 0,
            'product, a listener with tickets of its own: a good session ' +
            'whose row is gone is demoted, with no barrier and no wait: a ' +
            'lost row only demotes', JSON.stringify(ownGone));
    const ownAgain = await ask(own.a, good, null, true);
    t.check(!ownAgain.resumed && ownAgain.line === 'verified',
            'product, the same listener: the next full handshake verifies',
            JSON.stringify(ownAgain));
    const ownWeak = await ask(own.a, weakChain, null, true);
    const ownWeakResumed = await ask(own.a, weakChain, ownWeak.session, true);
    t.check(ownWeakResumed.resumed && ownWeakResumed.line === 'unverified',
            'product, the same listener: a session resumed from a demoted ' +
            'handshake is demoted — it has no row', JSON.stringify(
              ownWeakResumed));

    // -----------------------------------------------------------------------
    t.log.info('F. the hash guard is its own kind, asked when asked NOW');
    // -----------------------------------------------------------------------
    // A SHA-224 Intermediate's chain verifies in development and under
    // `tls.acceptSha224ClientCertificates`, so its tickets must not say the
    // hash guard passed: once the guard is asked again, a resumption of
    // one is demoted as a full handshake is (the review of #3137).
    config.setOverride('global.mode', 'development');
    const devWeak = await ask(own.a, weakChain, null, true);
    const devGood = await ask(own.a, good, null, true);
    config.setOverride('global.mode', 'product');
    const weakInProduct = await ask(own.a, weakChain, devWeak.session, true);
    t.check(devWeak.line === 'verified' && weakInProduct.resumed &&
            weakInProduct.line === 'unverified',
            'F. a session made in development from a SHA-224 ' +
            'Intermediate\'s chain is demoted once resumed in product',
            JSON.stringify({ made: devWeak.line, resumed: weakInProduct }));
    const goodInProduct = await ask(own.a, good, devGood.session, true);
    t.check(goodInProduct.resumed && goodInProduct.line === 'verified',
            'F. the control: a good chain\'s session made in development ' +
            'still verifies resumed in product', JSON.stringify(
              goodInProduct));
    config.setOverride('tls.acceptSha224ClientCertificates', true);
    const admittedMade = await ask(own.a, weakChain, null, true);
    const admittedOn = await ask(own.a, weakChain, admittedMade.session,
                                 true);
    t.check(admittedMade.line === 'verified' && admittedOn.resumed &&
            admittedOn.line === 'verified',
            'F. with the setting on, a chain it admits verifies, and so ' +
            'does a resumption of it', JSON.stringify({
              made: admittedMade.line, resumed: admittedOn }));
    const admittedAgain = await ask(own.a, weakChain, null, true);
    config.clearOverride('tls.acceptSha224ClientCertificates');
    const admittedOff = await ask(own.a, weakChain, admittedAgain.session,
                                  true);
    t.check(admittedOff.resumed && admittedOff.line === 'unverified',
            'F. and once the setting is off, a session made while it was ' +
            'on is demoted', JSON.stringify(admittedOff));
  } finally {
    config.clearOverride('tls.acceptSha224ClientCertificates');
    capture.stop();
    tickets.sharesKey = realSharesKey;
    sharing.clear();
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
  name: 'tls_resumed_chain_guards',
  describe: 'a TLS session resumed on another node is verified only when ' +
            'its ticket came from a full handshake that passed the chain ' +
            'guards: a good chain\'s withheld row arrives at a read ' +
            'barrier, a SHA-224 or non-NIST-curve chain records no ticket ' +
            'and is never trusted on resumption, and a lost row only ' +
            'demotes (#3082, #3105)',
  run: run
};
