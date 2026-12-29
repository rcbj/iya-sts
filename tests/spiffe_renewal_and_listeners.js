// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/spiffe_renewal_and_listeners.js
//
// ===========================================================================
// WHAT A SPIFFE CALL READS AGAIN ONCE IT HAS WAITED, AND WHAT A LISTENER
// THAT STAYS UP OWES (2026-12-22).
//
//   A  RenewAgent signs, which waits. An agent banned or deleted meanwhile is
//      refused: it gets no SVID, and a deleted agent is not made again. An
//      agent nobody touched renews.
//   B  a SPIRE Server API listener takes a new certificate, on the socket it
//      already has, once the one it presents is past half its life, and
//      keeps it before that. The certificate was minted once, at `listen()`,
//      so a service up for `spiffe.caTtl` presented an expired one.
//   C  `GET /spiffe`, which asks for no sign-in, describes the realm it was
//      asked in: its sockets and its connections. So does a realm's own
//      console; the default realm's, whose administrators are the service's,
//      keeps every realm's.
//
// In a CHILD PROCESS: it loads the whole stack and binds a realm's sockets.
// ===========================================================================

const childProcess = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const tls = require('tls');

const log = require('bunyan').createLogger({
  name: 'spiffe_renewal_and_listeners',
  level: process.env.LOG_LEVEL || 'info' });

const ASSERTIONS = 13;
// gRPC's status numbers.
const NOT_FOUND = 5;
const PERMISSION_DENIED = 7;
const REALM = 'spiffe-listener-life';
const OTHER = 'spiffe-listener-other';
const DAY_MS = 86400000;
const JOB = 'spiffe.listener-certificate';

function freePort() {
  log.debug("Entering freePort().");
  log.debug("Leaving freePort().");
  return new Promise(function (resolve) {
    const probe = net.createServer();
    probe.listen(0, '127.0.0.1', function () {
      const port = (/** @type {any} */ (probe.address())).port;
      probe.close(function () {
        resolve(port);
      });
    });
  });
}

// The serial number of the certificate a listener presents now.
function serialAt(port) {
  log.debug("Entering serialAt().");
  log.debug("Leaving serialAt().");
  return new Promise(function (resolve) {
    // Only WHICH certificate is presented is read, so nothing is verified.
    const socket = tls.connect({ host: '127.0.0.1', port: port,
      rejectUnauthorized: false, ALPNProtocols: ['h2'] }, function () {
      const serial = socket.getPeerCertificate().serialNumber;
      socket.destroy();
      resolve(serial);
    });
    socket.on('error', function (e) {
      log.debug("Caught in serialAt(): " + ((e && e.message) || e));
      resolve('error: ' + e.message);
    });
  });
}

async function renewals(check) {
  log.debug("Entering renewals().");
  const api = require('../spiffe/spiffe_api');
  const ca = require('../spiffe/spiffe_ca');
  const rpc = require('../spiffe/spiffe_grpc');
  const registry = require('../spiffe/spiffe_registry');
  const x509 = require('../common/crypto_impl/x509');
  await ca.ready();
  let meanwhile = function () {
    log.debug("Nothing happens meanwhile.");
  };
  // The authority of these handlers: something happens while it signs.
  const slow = Object.assign({}, ca, {
    signCsr: async function () {
      const svid = await ca.signCsr.apply(ca, arguments);
      meanwhile();
      return svid;
    }
  });
  new api.SpiffeApi(Object.assign(api.SpiffeApi.defaultDeps(),
                                  { ca: slow })).buildAgentHandlers();
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const csr = Buffer.from((await x509.certificationRequest({
    subject: 'CN=probe-agent',
    publicKeyPem: pair.publicKey.export({ type: 'spki', format: 'pem' }),
    privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' })
  })).der);
  const agent = function (name) {
    const id = 'spiffe://' + ca.trustDomain() + '/spire/agent/' + name;
    registry.recordAttestation(id, { attestationType: 'join_token',
                                     selectors: [], canReattest: false });
    return id;
  };
  const renew = function (id) {
    return rpc.performMethod('server', 'Agent.RenewAgent', {
      request: { params: { csr: csr } }, realm: '',
      caller: { authenticated: true, spiffeId: id, peer: 'test',
                entities: { agent: true } } });
  };

  const steady = agent('steady');
  const renewed = await renew(steady);
  check(renewed.ok && renewed.reply.svid.cert_chain.length > 0 &&
        registry.agentById(steady).attestations === 2,
        'A. an agent nobody touched renews', JSON.stringify(renewed)
          .slice(0, 300));

  const banned = agent('banned');
  meanwhile = function () {
    registry.setAgentBanned(banned, true, 'the test');
  };
  const refused = await renew(banned);
  check(!refused.ok && refused.code === PERMISSION_DENIED,
        'A. an agent banned while its renewal was signed gets no SVID',
        JSON.stringify(refused).slice(0, 300));
  check(refused.errorCode === 'STS-SPIFFE-0052',
        'A. and the refusal is recorded as a banned agent\'s',
        String(refused.errorCode));

  const deleted = agent('deleted');
  meanwhile = function () {
    registry.deleteAgent(deleted, 'the test');
  };
  const gone = await renew(deleted);
  check(!gone.ok && gone.code === NOT_FOUND &&
        gone.errorCode === 'STS-SPIFFE-0050',
        'A. an agent deleted while its renewal was signed is not found',
        JSON.stringify(gone).slice(0, 300));
  check(!registry.agentById(deleted),
        'A. and the renewal does not make it again',
        JSON.stringify(registry.agentById(deleted)));
  log.debug("Leaving renewals().");
}

async function listeners(check) {
  log.debug("Entering listeners().");
  const realms = require('../common/realms');
  const server = require('../spiffe/spiffe_server');
  const scheduler = require('../cluster/scheduler');
  const port = await freePort();
  [[REALM, port], [OTHER, await freePort()]].forEach(function (row) {
    const made = realms.create({ id: row[0], name: row[0], overrides: {
      'spiffe.grpcHost': '127.0.0.1', 'spiffe.serverPort': row[1],
      'spiffe.workloadPort': 0, 'spiffe.brokerPort': 0,
      'spiffe.serverSocketEnabled': false,
      'spiffe.workloadSocketEnabled': false } });
    if (!made.ok) {
      throw new Error((made.errors || []).join(' '));
    }
  });
  await server.listen().whenReady;
  realms.setOverride(REALM, 'spiffe.enabled', true);
  realms.setOverride(OTHER, 'spiffe.enabled', true);
  await server.reconcile();

  const first = await serialAt(port);
  check(/^[0-9A-F]+$/.test(first), 'B. the realm\'s SPIRE Server API ' +
        'presents a certificate', first);
  const job = scheduler.job(JOB);
  check(!!job && job.kind === 'per-process',
        'B. a job in every process that holds a listener renews its ' +
        'certificate', String(job && job.kind));
  const at = function (ms) {
    return job ? job.run({ nowMs: function () {
      return ms;
    }, realm: '' }) : null;
  };
  await at(Date.now());
  check(await serialAt(port) === first, 'B. which it leaves alone while it ' +
        'is young', first);
  await at(Date.now() + 0.6 * DAY_MS);
  const second = await serialAt(port);
  check(/^[0-9A-F]+$/.test(second) && second !== first,
        'B. and replaces, on the same socket, past half its life',
        first + ' then ' + second);

  // C. WHOSE SOCKETS, WHOSE CONNECTIONS.
  const accepting = new server.SpiffeServer(
    server.SpiffeServer.defaultDeps());
  await accepting.attestConnection(REALM, {});
  await accepting.attestConnection(OTHER, {});
  const view = function (realmId) {
    return realms.run(realms.get(realmId), function () {
      const said = server.description({ headers: {}, get: function () {
        return '';
      } });
      return { realms: said.serverApi.listeners.map(function (b) {
        return b.realm;
      }), open: said.workloadAttestation.connections.length };
    });
  };
  const mine = view(REALM);
  check(mine.realms.length > 0 && mine.realms.every(function (one) {
    return one === REALM;
  }) && mine.open === 1, 'C. a realm\'s GET /spiffe shows its own sockets ' +
        'and connections', JSON.stringify(mine));
  const own = view(realms.DEFAULT_ID);
  check(own.realms.every(function (one) {
    return one === '';
  }) && own.open === 0, 'C. and so does the default realm\'s, which asks ' +
        'for no sign-in', JSON.stringify(own));
  const views = require('../admin-core/admin_views');
  const console_ = function (realmId) {
    return realms.run(realms.get(realmId), function () {
      const said = views.spiffeJson({ query: {} });
      return said.listeners.serverApi.map(function (b) {
        return b.realm;
      }).concat('open:' + said.workloadAttestation.connections.length);
    });
  };
  const confined = console_(REALM);
  check(confined.join() === REALM + ',open:1',
        'C. a realm\'s console shows its own', confined.join());
  const whole = console_(realms.DEFAULT_ID);
  check(whole.indexOf(REALM) >= 0 && whole.indexOf(OTHER) >= 0 &&
        whole.indexOf('open:2') >= 0, 'C. the service\'s own console shows ' +
        'every realm\'s', whole.join());
  log.debug("Leaving listeners().");
}

async function childMain() {
  log.debug("Entering childMain().");
  const out = [];
  const check = function (ok, what, detail) {
    out.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  try {
    require('../common/protocol_stack');
    await require('../persistence/persistence').start();
    await renewals(check);
    await listeners(check);
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    check(false, 'the child threw', e && e.stack);
  }
  fs.writeSync(1, '\nRESULT ' + JSON.stringify(out) + '\n');
  log.debug("Leaving childMain().");
  process.exit(0);
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-srl-'));
  const env = Object.assign({}, process.env, {
    SPIFFE_RENEWAL_CHILD: '1', STS_PERSISTENCE_MODE: 'ldif',
    STS_PERSISTENCE_DATA_DIR: dir, STS_PERSISTENCE_WRITE_DELAY: '0' });
  delete env.CONFIG_FILE;
  const child = childProcess.spawnSync(process.execPath, [__filename], {
    env: env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024,
    timeout: 180000 });
  fs.rmSync(dir, { recursive: true, force: true });
  const line = /RESULT (.*)/.exec(child.stdout || '');
  const rows = line ? JSON.parse(line[1]) : [];
  rows.forEach(function (row) {
    t.check(row.ok, row.what, row.detail);
  });
  t.equal(rows.length, ASSERTIONS, 'every assertion of the child ran',
          String(child.stderr || '').slice(-500));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'spiffe_renewal_and_listeners',
  describe: 'a renewal reads its agent again once signed, a SPIFFE listener ' +
            'renews its certificate, and a realm\'s page shows its own',
  run: run
};

if (process.env.SPIFFE_RENEWAL_CHILD === '1') {
  childMain();
}
