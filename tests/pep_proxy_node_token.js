// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: pep_proxy_node_token.js
//
// ===========================================================================
// ONE STORED PROXY CONFIGURATION IS ONE SYNC TOKEN, WHICHEVER NODE ANSWERS
// (#1904).
//
// `GET /xacml/pep/proxy` answers a digest of its own body as the sync token,
// and the body carries `realm.tlsCaChain`, what the PEP's relying party
// trusts. That was the bundle `GET /tls/server-certificate` answers, whose
// first certificate is the answering process's own listener leaf. Each node
// of a cluster has its own, so a PEP behind a balancer saw its token change
// with the node and rebuilt its relying party each time.
//
// Three children, because the listener certificate is made when
// `tls/tls_server.js` is required and one process has one:
//
//   A. issued under the service's Root: the bundle holds the authorities and
//      not the leaf, and the listener holding ANOTHER leaf of the same
//      authorities (what a second node holds; made here by a renewal) moves
//      neither the bundle nor the token. A client trusting the bundle alone
//      completes a verified handshake with what the listener presents.
//   B. supplied by an operator with no Root in the file: nothing here
//      anchors the leaf, so it stays in the bundle.
//   C. self-signed (no hierarchy yet): the leaf is its own anchor, once.
//
// Two real nodes behind the balancer are
// `tests/protocol/sts_xacml_pep_proxy_cluster.js`'s, in the cluster mode.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'pep_proxy_node_token',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const CHILD_FLAG = 'STS_PEP_PROXY_NODE_TOKEN_CHILD';
const MARK = 'PEP-PROXY-NODE-TOKEN ';

function certificatesIn(pem) {
  log.debug("Entering certificatesIn().");
  log.debug("Leaving certificatesIn().");
  return String(pem || '').match(
    /-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g) || [];
}

function flat(pem) {
  log.debug("Entering flat().");
  log.debug("Leaving flat().");
  return String(pem || '').replace(/\s+/g, '');
}

// How many times `pem` is in `bundle`.
function timesIn(bundle, pem) {
  log.debug("Entering timesIn().");
  log.debug("Leaving timesIn().");
  return certificatesIn(bundle).filter(function (one) {
    return flat(one) === flat(pem);
  }).length;
}

// A verified handshake with the listener's own context, trusting `ca` alone.
function handshake(options, ca) {
  log.debug("Entering handshake().");
  const nodeTls = require('tls');
  log.debug("Leaving handshake().");
  return new Promise(function (resolve) {
    const server = nodeTls.createServer(options, function (socket) {
      socket.end();
    });
    server.listen(0, '127.0.0.1', function () {
      const client = nodeTls.connect({ host: '127.0.0.1',
        port: server.address().port, servername: 'localhost', ca: ca },
        function () {
          const ok = client.authorized;
          client.destroy();
          server.close();
          resolve(ok ? 'verified' : 'unauthorized');
        });
      client.on('error', function (e) {
        log.debug("Caught in handshake(): " + e.message);
        server.close();
        resolve(e.message);
      });
    });
  });
}

// ---------------------------------------------------------------------------
// THE CHILD reports what it saw; run() asserts.
// ---------------------------------------------------------------------------
async function child(kind) {
  log.debug("Entering child(). " + kind);
  const out = {};
  if (kind === 'issued') {
    require(ROOT + '/common/protocol_stack');
  }
  const tls = require(ROOT + '/tls/tls_server');
  if (kind !== 'issued') {
    out.bundle = tls.listenerTrustPem();
    out.leaf = tls.serverCertificate().certPem;
    log.debug("Leaving child(). " + kind);
    return out;
  }
  const config = require(ROOT + '/common/config');
  const pepProxy = require(ROOT + '/xacml/xacml_pep_proxy');
  await require(ROOT + '/common/pki').start();
  const row = { name: 'node-token-pep', proxy: JSON.stringify({
    enabled: true, upstream: 'http://app.example:8090',
    publicBaseUrl: 'https://pep.example:9543',
    routes: [{ id: 'public', path: '/', match: 'prefix', methods: ['GET'],
               authorization: { kind: 'public',
                                resource: 'https://pep.example:9543/' } }]
  }) };
  const look = function () {
    log.debug("Entering look().");
    const pulled = pepProxy.pull('https://sts.example:8081', row, row.name);
    log.debug("Leaving look().");
    return { token: pulled.token, configured: pulled.body.configured,
             note: pulled.body.note || '',
             bundle: (pulled.body.realm || {}).tlsCaChain || '',
             leaf: tls.serverCertificate().certPem,
             chain: tls.serverCertificate().chainPem,
             anchor: tls.serverCertificate().trustAnchorPem };
  };
  out.first = look();
  out.again = look();
  config.setOverride('tls.serverCertificateRenewLeadDays', '3650');
  out.renewal = await tls.renewListenerCertificate();
  config.clearOverride('tls.serverCertificateRenewLeadDays');
  out.second = look();
  const held = tls.serverCertificate();
  out.handshake = await handshake({ key: held.privateKeyPem,
    cert: [held.certPem].concat(held.chainPem).join('\n') },
    certificatesIn(out.first.bundle));
  log.debug("Leaving child(). issued");
  return out;
}

function runChild(kind, extra) {
  log.debug("Entering runChild(). " + kind);
  const env = Object.assign({}, process.env, { LOG_LEVEL: 'fatal',
    STS_LOG_LEVEL: 'fatal' }, extra || {});
  env[CHILD_FLAG] = kind;
  delete env.CONFIG_FILE;
  const done = childProcess.spawnSync(process.execPath, [__filename], {
    cwd: ROOT, env: env, encoding: 'utf8', timeout: 240000,
    maxBuffer: 32 * 1024 * 1024 });
  const line = String(done.stdout || '').split('\n').filter(function (one) {
    return one.indexOf(MARK) === 0;
  }).pop();
  log.debug("Leaving runChild(). " + done.status);
  return line ? JSON.parse(line.slice(MARK.length))
    : { error: 'the child exited ' + done.status + ': ' +
               String(done.stderr || '').slice(-1500) };
}

function issued(t) {
  log.debug("Entering issued().");
  t.log.info('=== A. a listener issued under the service Root ===');
  const out = runChild('issued');
  if (out.error) {
    t.bad('A. the child answered', out.error);
    log.debug("Leaving issued(). No answer.");
    return;
  }
  const first = out.first;
  t.check(first.configured, 'A1. the PEP pulls a configured proxy',
          first.note);
  t.equal(timesIn(first.bundle, first.leaf), 0,
          'A2. realm.tlsCaChain does not hold this node\'s listener leaf');
  t.check(first.chain.length > 0 && first.chain.every(function (one) {
    return timesIn(first.bundle, one) === 1;
  }) && timesIn(first.bundle, first.anchor) === 1,
          'A3. it holds the issuing chain and the Root, each once',
          certificatesIn(first.bundle).length + ' certificate(s)');
  t.equal(out.again.token, first.token,
          'A4. two pulls of one state answer one token');
  t.check(out.renewal.renewed && out.second.leaf !== first.leaf,
          'A5. the listener now holds another leaf of the same authorities, ' +
          'as a second node does', out.renewal.why);
  t.check(out.second.bundle === first.bundle &&
          out.second.token === first.token,
          'A6. AND THE DOCUMENT AND ITS TOKEN ARE THE SAME',
          first.token + ' / ' + out.second.token);
  t.equal(out.handshake, 'verified',
          'A7. a client trusting the bundle alone verifies the listener');
  log.debug("Leaving issued().");
}

async function supplied(t) {
  log.debug("Entering supplied().");
  t.log.info('=== B. an operator\'s certificate with no Root in its file ===');
  const testCa = require('./protocol/outbound_test_ca');
  const ca = await testCa.makeCa();
  const pair = await testCa.listenerCertificate(ca, 'localhost');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-pep-node-token-'));
  try {
    const cert = path.join(dir, 'tls.crt');
    const key = path.join(dir, 'tls.key');
    fs.writeFileSync(cert, pair.cert);
    fs.writeFileSync(key, pair.key, { mode: 0o600 });
    const out = runChild('supplied', { STS_TLS_CERT_FILE: cert,
                                       STS_TLS_KEY_FILE: key });
    t.check(!out.error && flat(out.leaf) === flat(pair.cert) &&
            timesIn(out.bundle, pair.cert) === 1,
            'B1. nothing here anchors the leaf, so the bundle keeps it',
            out.error);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log.debug("Leaving supplied().");
}

function selfSigned(t) {
  log.debug("Entering selfSigned().");
  t.log.info('=== C. a self-signed listener ===');
  const out = runChild('self-signed');
  t.check(!out.error && certificatesIn(out.bundle).length === 1 &&
          timesIn(out.bundle, out.leaf) === 1,
          'C1. the leaf is its own anchor, and is there once', out.error);
  log.debug("Leaving selfSigned().");
}

async function run(t) {
  log.debug("Entering run().");
  issued(t);
  await supplied(t);
  selfSigned(t);
  log.debug("Leaving run().");
}

if (process.env[CHILD_FLAG]) {
  child(process.env[CHILD_FLAG]).then(function (out) {
    process.stdout.write('\n' + MARK + JSON.stringify(out) + '\n',
                         function () {
      process.exit(0);
    });
  }, function (e) {
    process.stdout.write('\n' + MARK + JSON.stringify({
      error: (e && e.stack) || String(e) }) + '\n', function () {
      process.exit(1);
    });
  });
}

module.exports = {
  name: 'pep proxy node token',
  describe: 'a remote PEP\'s proxy configuration holds nothing of the ' +
            'answering node\'s own, so every node gives it one sync token',
  run: run
};
