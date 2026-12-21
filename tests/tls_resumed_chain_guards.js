// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tls_resumed_chain_guards.js
//
// ===========================================================================
// A SESSION RESUMED ON ANOTHER NODE MEETS ITS FULL HANDSHAKE'S CHAIN-GUARD
// VERDICT, HOWEVER LATE THE RECORD REPLICATES (#3082; follows #3070, #212).
//
// A resumption hands a listener the client's leaf alone, so #3070's hash
// guard (an Intermediate signed over SHA-224) and #212's curve guard (an
// Intermediate on a curve outside the NIST set) cannot ask the chain again.
// Until #3082 a session resumed on a node the demotion's record had not
// reached yet verified. `tls/tls_server.js`'s `holdChainGuardVerdict()`
// records every full handshake's verdict for its listener and leaf in
// `tls.handshakeVerdicts` (#3105's redesign: merged, so a refusal is never
// written over or evicted), and on a listener sealing tickets under the key
// the nodes share keeps a resumed session whose leaf has no record here from
// being trusted until one arrives (`revocation_status.awaitResumedChain()`);
// nothing arriving demotes it, in every mode.
//
// Two listeners stand for two nodes: one process, so one store, and they
// share a session-ticket key as an active-active cluster's nodes do
// (`tls/session_tickets.ts`; its `sharesKey()` is stubbed to say so of
// them, since the test sets the key itself). "Replication withheld" is
// `revocation_status.resetCache()` between the full handshake on A and the
// resumption on B, which leaves B holding no row, exactly as a node the row
// has not reached yet; "the row arriving" is a second full handshake on A,
// which writes it again, as the replicated row would land on B. Each shape is
// asked: the main port's (HTTPS, `observeConnectionsOn()`, the wait as
// `common/app.js` mounts it) and LDAPS' (a raw stream, `holdConnectionsOn()`).
// In product mode, with `pki.paranoid` off:
//
//   A. a good chain: resumed on B with the row there it verifies; with the
//      row withheld it waits, and verifies once the row arrives; with the
//      row never arriving it is demoted after `tls.resumedChainWaitMs`
//      (fails closed, STS-TLS-0058);
//   B. a chain with an Intermediate signed over SHA-224: demoted on A, and
//      resumed on B unverified with the row there AND with it withheld —
//      the gap #3082 closes;
//   C. a chain with an Intermediate on brainpoolP256r1: refused on A, its
//      refusal recorded, and no resumption of it on B is trusted;
//   D. development: a resumption meets the record as in product, and with
//      the row withheld on a listener sharing the key it fails closed too
//      (#3105's redesign: no longer product's alone);
//   E. #3082'S OWN STALL: on a listener with tickets of its own, a good
//      session whose row is gone verifies rather than being demoted, and a
//      refused one is still demoted, because the refusal's row is not one
//      anything removes.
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

async function run(t) {
  log.debug("Entering run().");
  const config = require('../common/config');
  const tlsServer = require('../tls/tls_server');
  const revocation = require('../common/revocation_status');
  const tickets = require('../tls/session_tickets');
  const realSharesKey = tickets.sharesKey;
  // The listeners that seal tickets under the cluster's shared key.
  const sharing = new Set();
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-3082-'));
  const stamp = String(process.pid) + '-' + Date.now();
  const listeners = [];
  let before = null;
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
      const fresh = await askA(good, null);
      revocation.resetCache();
      const late = askB(good, fresh.session);
      await new Promise(function (r) {
        setTimeout(r, 300);
      });
      // The row arriving: another full handshake on A writes it.
      await askA(good, null);
      const waited = await late;
      t.check(waited.resumed && waited.line === 'verified' &&
              waited.ms >= 250,
              on + ': resumed on B before the row arrived, it waits for ' +
              'it and then verifies', JSON.stringify(waited));
      const lost = await askA(good, null);
      revocation.resetCache();
      const never = await askB(good, lost.session);
      t.check(never.resumed && never.line === 'unverified' &&
              never.error.indexOf('ERR_STS_PATH_RULES') === 0 &&
              never.ms >= 1400 && never.ms < 15000,
              on + ': resumed on B with the row never arriving, it is ' +
              'demoted once tls.resumedChainWaitMs has passed: it fails ' +
              'closed', JSON.stringify(never));

      // ---------------------------------------------------------------------
      t.log.info('B. ' + on + ': an Intermediate signed over SHA-224');
      // ---------------------------------------------------------------------
      const weak = await askA(weakChain, null);
      t.check(weak.line === 'unverified' && !weak.resumed &&
              weak.error.indexOf('ERR_STS_WEAK_SIGNATURE') === 0 &&
              !!weak.session,
              on + ': the full handshake on A is demoted, and the client ' +
              'still has a ticket', JSON.stringify(weak));
      const weakThere = await askB(weakChain, weak.session);
      t.check(weakThere.resumed && weakThere.line === 'unverified',
              on + ': resumed on B with the row there, it is unverified',
              JSON.stringify(weakThere));
      const weakAgain = await askA(weakChain, null);
      revocation.resetCache();
      const weakWithheld = await askB(weakChain, weakAgain.session);
      t.check(weakWithheld.resumed && weakWithheld.line === 'unverified',
              on + ': resumed on B with the row withheld, it is unverified ' +
              '— before #3082 it verified', JSON.stringify(weakWithheld));

      // ---------------------------------------------------------------------
      t.log.info('C. ' + on + ': an Intermediate on brainpoolP256r1');
      // ---------------------------------------------------------------------
      revocation.resetCache();
      const curved = await askA(curveChain, null);
      t.check(curved.line !== 'verified',
              on + ': the full handshake on A is refused (#212)',
              JSON.stringify(curved));
      const leafDer = new crypto.X509Certificate(underCurve.cert).raw;
      t.equal(revocation.handshakeVerdict('main', leafDer, ['guards']),
              false, on + ': and its refusal is recorded for the listener ' +
              'and the leaf');
      // A connection closed at once may leave the client no ticket, which
      // is nothing to resume; one that does leaves a resumption that must
      // not be trusted, with the row there or withheld.
      if (curved.session) {
        const curveThere = await askB(curveChain, curved.session);
        t.check(curveThere.line !== 'verified',
                on + ': resumed on B with the row there, it is not trusted',
                JSON.stringify(curveThere));
        revocation.resetCache();
        const curveWithheld = await askB(curveChain, curved.session);
        t.check(curveWithheld.line !== 'verified',
                on + ': resumed on B with the row withheld, it is not ' +
                'trusted', JSON.stringify(curveWithheld));
      } else {
        t.log.info(on + ': the refused handshake left the client no ' +
                   'ticket, so there is no resumption to trust');
      }
    }

    // -----------------------------------------------------------------------
    t.log.info('D. development: the record is held to as in product');
    // -----------------------------------------------------------------------
    config.setOverride('global.mode', 'development');
    const stream = shapes[1];
    // Product's refusal of this leaf above is still held, and a refusal is
    // never written over, so development starts from no record.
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
    t.check(devWithheld.resumed && devWithheld.line === 'unverified' &&
            devWithheld.ms >= 1400,
            'development: resumed on B with the row withheld on a listener ' +
            'sharing the key, it fails closed as in product',
            JSON.stringify(devWithheld));

    // -----------------------------------------------------------------------
    t.log.info('E. a listener with tickets of its own: #3082\'s stall');
    // -----------------------------------------------------------------------
    config.setOverride('global.mode', 'product');
    sharing.clear();
    const own = shapes[0];
    const ownMade = await ask(own.a, good, null, true);
    revocation.resetCache();
    const ownGone = await ask(own.a, good, ownMade.session, true);
    // `resetCache()` also drops the chain, which #406's own wait looks for
    // whatever the listener, so the time is not asserted: the verdict is.
    t.check(ownGone.resumed && ownGone.line === 'verified',
            'product, a listener with tickets of its own: a good session ' +
            'whose row is gone is not demoted', JSON.stringify(ownGone));
    const ownWeak = await ask(own.a, weakChain, null, true);
    const ownWeakResumed = await ask(own.a, weakChain, ownWeak.session, true);
    t.check(ownWeakResumed.resumed && ownWeakResumed.line === 'unverified',
            'product, the same listener: a session resumed from a demoted ' +
            'handshake is still demoted — its refusal is not a row ' +
            'anything removes', JSON.stringify(ownWeakResumed));
  } finally {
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
  describe: 'a TLS session resumed on another node meets its full ' +
            'handshake\'s chain-guard verdict outside paranoid PKI mode, ' +
            'however late the record replicates: a good chain waits for ' +
            'it, a SHA-224 or non-NIST-curve chain is never trusted, ' +
            'nothing arriving fails closed on a listener sharing the key, ' +
            'and a listener with tickets of its own neither waits nor ' +
            'forgets a refusal (#3082, #3105)',
  run: run
};
