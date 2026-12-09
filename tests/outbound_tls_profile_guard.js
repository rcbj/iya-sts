// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: outbound_tls_profile_guard.js
//
// ===========================================================================
// EVERY OUTBOUND TLS CLIENT GOES THROUGH THE PROFILE RESOLVER (ASVS 5.0.0
// 12.1.2), AND A NEW ONE THAT WOULD NOT FAILS HERE.
//
// The outbound TLS profiles (`common/outbound_tls_profiles.ts`) are applied
// at `tls.connect()`, which `OutboundTls.installGate()` replaces in every
// process the service runs: https and its agents, undici (and so `fetch()`),
// http2, grpc-js, node-postgres, mysql2, nodemailer and ldapjs all end there.
// So a client is covered by construction, and what can get round it is a
// short list of shapes, each refused here by READING THE SOURCE:
//
//   S1. A module of the service that imports a TLS-capable transport
//       (`https`, `tls`, `http2`, `undici`) is in INVENTORY below, with how it
//       reaches `tls.connect()` or why it dials nothing. A new one fails
//       until it is listed, and a listed file that no longer imports one
//       fails too: THE LIST IS THE RECORD, AND IT IS KEPT TRUE.
//   S2. Nothing but `common/outbound_tls.ts` holds `tls.connect` or
//       `tls.createSecureContext` as a value (`const c = tls.connect`,
//       `const { connect } = require('tls')`, `.bind`/`.call`/`.apply`):
//       a reference taken before the gate is installed is the original.
//   S3. No `new tls.TLSSocket(` without `isServer: true`: a CLIENT socket
//       made that way never calls `tls.connect()`. The gate's own refused
//       socket, which never connects, is the one exception.
//   S4. No `createConnection` but the shared agents' check of one and the
//       cloud SDKs' agents' vetting wrapper round node's own connector: an
//       agent handed any other connector need not call `tls.connect()`.
//   S5. No client sets its own suites, groups, signature algorithms or
//       ceiling (`ciphers`, `ecdhCurve`, `sigalgs`, `maxVersion`,
//       `secureProtocol`): those are the profile's. The listeners' policy
//       (`tls/tls_server.js`) is a server and is the one exception.
//   S6. The resolver is installed: `installGate()` asks `applyTo()` and
//       names the profile in the https agents' pool key, and
//       `common/protocol_stack.ts` calls `installProcessWide()`.
//
// AND IT IS OBSERVED (R): in a child, a profile maps `localhost` to TLS 1.2
// with a truststore holding a private Root, and `tls.connect()`,
// `https.request()` on the global agent and on the shared agent,
// `http2.connect()`, the global `fetch()` and the `undici` package each
// reach a server under that Root with NO `ca` of their own, and the server
// saw TLS 1.2. A client that bypassed the resolver fails on the certificate.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const path = require('path');

const log = require('bunyan').createLogger({
  name: 'outbound_tls_profile_guard',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const CHILD = 'STS_OUTBOUND_TLS_PROFILE_GUARD_CHILD';

// What is not the service's own source: somebody else's code, the tests,
// the documentation, a second container's, Terraform, an operator's
// command-line tools (`utilities/`, run outside the service process), and
// code that runs in a browser (`web_*.ts` and the bundles built from them).
const SKIP = new RegExp('(^|/)(node_modules|tests|coverage|debugger/' +
  'embedded|node-ldapjs|deploy|xacml-pep|docs|\\.claude|types|companion|' +
  'rust|sdk|openbao|models|utilities|apidocs|vendored)(/|$)');
const BROWSER = /(^|\/)web_[^/]*\.ts$|\.bundle\.js$/;

// ---------------------------------------------------------------------------
// THE INVENTORY: every service module that imports a TLS-capable transport,
// and how its connections reach `tls.connect()` (and so the resolver), or
// why it makes none.
// ---------------------------------------------------------------------------
const INVENTORY = {
  'cluster/cluster_barrier.js': 'dials nothing: http2 constants for the ' +
    'read barrier\'s headers',
  'common/audit_export.ts': 'https.request() and tls.connect() to a ' +
    'destination: tls.connect()',
  'common/cell_channel.ts': 'https.request() to another cell (its own TLS ' +
    '1.3 floor is kept as the floor); its listener is a server',
  'common/certificate_trust.ts': 'dials nothing: node\'s root store',
  'common/cloud_agent.ts': 'the cloud SDKs\' agents (#2481): each ' +
    'connection is vetted against security.outboundAllowedHosts, then ' +
    'opened by https.Agent\'s own createConnection: tls.connect()',
  'common/healthcheck_probe.js': 'EXEMPT: the container healthcheck, a ' +
    'process of its own dialling this service\'s own loopback listener, ' +
    'not an outbound connection to anybody else',
  'common/http2_express.ts': 'dials nothing: the server side of HTTP/2',
  'common/http2_framing.ts': 'dials nothing: the server side of HTTP/2',
  'common/mail_transports.ts': 'nodemailer: tls.connect() (its TLS 1.2 ' +
    'floor is kept as the floor)',
  'common/malware_scan.ts': 'tls.connect() to the ICAP scanner',
  'common/oidc_rp.ts': 'https.request() to this service\'s own token ' +
    'endpoint: tls.connect()',
  'common/outbound_limits.ts': 'the shared https agent: its sockets are ' +
    'tls.connect()\'s, and its pool key carries the profile',
  'common/outbound_tls.ts': 'the gate itself: it replaces tls.connect()',
  'common/outbound_tls_profiles.ts': 'the resolver: tls contexts only',
  'common/pki.js': 'dials nothing: tls.createSecureContext() to test a ' +
    'certificate',
  'common/proxy_protocol.ts': 'dials nothing: the listeners\' PROXY ' +
    'protocol',
  'common/revocation_status.js': 'https.request() for a CRL or OCSP ' +
    'answer: tls.connect()',
  'common/secrets.js': 'https.request() to a secret store: tls.connect(); ' +
    'the cloud SDKs through their own agents, which end there too',
  'common/truststores.ts': 'dials nothing: node\'s root store',
  'debugger/debugger_server.ts': 'its listener is a server; its API proxy ' +
    'dials its own loopback child through https.request(): tls.connect()',
  'federation/federation_http.ts': 'https.request() on the shared agent: ' +
    'tls.connect()',
  'gnap/gnap_http.ts': 'https.request() on the shared agent: tls.connect()',
  'oauth-oidc/protected_resource_metadata.ts': 'https on the shared ' +
    'agent: tls.connect()',
  'oauth-oidc/request_object.ts': 'https.request() on the shared agent: ' +
    'tls.connect()',
  'persistence/knex_store.js': 'node-postgres and mysql2: tls.connect()',
  'risk/risk_install.ts': 'https.get(): tls.connect()',
  'saml/sp_metadata.ts': 'https on the shared agent: tls.connect()',
  'scim/scim_client.ts': 'https.request(): tls.connect()',
  'server.js': 'dials nothing: the listeners',
  'spiffe/workload_agent.ts': 'https.get() to the kubelet: tls.connect()',
  'ssf/ssf_http.ts': 'https.request() on the shared agent: tls.connect()',
  'tls/alert_close.ts': 'dials nothing: the listeners\' alert close',
  'tls/tls_server.js': 'dials nothing: the listeners and their policy',
  'xacml/xacml_pep_http.ts': 'https.request() on the shared agent: ' +
    'tls.connect()'
};

// The one file that may hold `tls.connect` as a value, and the two that may
// name a TLS suite: the listeners' policy (a server) and the resolver.
const GATE = 'common/outbound_tls.ts';
const SERVER_POLICY = ['tls/tls_server.js',
                       'common/outbound_tls_profiles.ts'];
// The cloud SDKs' agents (#2481) wrap node's own connector: they vet the
// host and then call `https.Agent.prototype.createConnection`, which is
// `tls.connect()`, so the gate and the profile still apply.
const CREATE_CONNECTION = ['common/outbound_limits.ts',
                           'common/cloud_agent.ts'];

// Every first-party source file, as `{ rel, text }`, its comment lines
// dropped so a sentence about `tls.connect` is not a call of it.
function sources() {
  log.debug("Entering sources().");
  const out = [];
  const walk = function (dir) {
    fs.readdirSync(dir, { withFileTypes: true }).forEach(function (one) {
      const full = path.join(dir, one.name);
      const rel = path.relative(ROOT, full).split(path.sep).join('/');
      if (SKIP.test(rel)) {
        return;
      }
      if (one.isDirectory()) {
        walk(full);
        return;
      }
      if (!/\.(js|ts)$/.test(one.name) || /\.d\.ts$/.test(one.name) ||
          BROWSER.test(rel)) {
        return;
      }
      // A compiled `x.js` beside its `x.ts` is the same module.
      if (/\.js$/.test(one.name) &&
          fs.existsSync(full.replace(/\.js$/, '.ts'))) {
        return;
      }
      const text = fs.readFileSync(full, 'utf8').split('\n')
        .filter(function (line) {
          return !/^\s*(\/\/|\*|\/\*)/.test(line);
        }).join('\n');
      out.push({ rel: rel, text: text });
    });
  };
  walk(ROOT);
  log.debug("Leaving sources(). " + out.length);
  return out;
}

// The text of a call's argument list, its parentheses matched.
function argumentsAt(text, at) {
  log.debug("Entering argumentsAt().");
  const open = text.indexOf('(', at);
  let depth = 0;
  for (let i = open; i < text.length; i += 1) {
    if (text[i] === '(') {
      depth += 1;
    } else if (text[i] === ')') {
      depth -= 1;
      if (depth === 0) {
        log.debug("Leaving argumentsAt().");
        return text.slice(open, i + 1);
      }
    }
  }
  log.debug("Leaving argumentsAt(). Unclosed.");
  return text.slice(open);
}

const IMPORT = /require\(\s*['"](?:node:)?(https|tls|http2|undici)['"]\s*\)|from\s+['"](?:node:)?(https|tls|http2|undici)['"]/;
const CAPTURE = [
  /=\s*tls\.(connect|createSecureContext)\s*[;,)\n]/,
  /\{[^}]*\b(connect|createSecureContext)\b[^}]*\}\s*=\s*require\(\s*['"](?:node:)?tls['"]/,
  /tls\.(connect|createSecureContext)\.(bind|call|apply)\b/,
  /import\s*\{[^}]*\b(connect|createSecureContext)\b[^}]*\}\s*from\s*['"](?:node:)?tls['"]/,
  /require\(\s*['"](?:node:)?_tls_wrap['"]\s*\)/
];
const PROTOCOL_KEYS = /\b(ciphers|ecdhCurve|sigalgs|maxVersion|secureProtocol)\s*:/;

function staticChecks(t) {
  log.debug("Entering staticChecks().");
  const files = sources();
  t.check(files.length > 300, 'S0. the service\'s source was read',
          String(files.length));
  const importers = files.filter(function (f) {
    return IMPORT.test(f.text);
  }).map(function (f) {
    return f.rel;
  });
  const unlisted = importers.filter(function (rel) {
    return !Object.prototype.hasOwnProperty.call(INVENTORY, rel);
  });
  t.check(unlisted.length === 0, 'S1a. every module importing https, tls, ' +
          'http2 or undici is in the inventory, saying how it reaches ' +
          'tls.connect() and the outbound TLS profile resolver',
          'add each, with how it dials: ' + unlisted.join(', '));
  const stale = Object.keys(INVENTORY).filter(function (rel) {
    return importers.indexOf(rel) < 0;
  });
  t.check(stale.length === 0, 'S1b. every inventory row is a module that ' +
          'still imports one (the list is kept true)', stale.join(', '));
  const captures = [];
  const clientSockets = [];
  const connectors = [];
  const ownSuites = [];
  files.forEach(function (f) {
    if (f.rel !== GATE) {
      CAPTURE.forEach(function (re) {
        if (re.test(f.text)) {
          captures.push(f.rel + ' (' + re.source.slice(0, 40) + ')');
        }
      });
    }
    // The gate's own refusal is a client TLSSocket over a socket that never
    // connects, made on purpose so a refused dial sends nothing.
    let at = f.rel === GATE ? -1 : f.text.indexOf('TLSSocket(');
    while (at >= 0) {
      if (!/isServer\s*:\s*true/.test(argumentsAt(f.text, at))) {
        clientSockets.push(f.rel);
      }
      at = f.text.indexOf('TLSSocket(', at + 1);
    }
    if (/\bcreateConnection\s*[:=]/.test(f.text) &&
        CREATE_CONNECTION.indexOf(f.rel) < 0) {
      connectors.push(f.rel);
    }
    if (IMPORT.test(f.text) && PROTOCOL_KEYS.test(f.text) &&
        SERVER_POLICY.indexOf(f.rel) < 0) {
      ownSuites.push(f.rel);
    }
  });
  t.check(captures.length === 0, 'S2. nothing but the gate holds ' +
          'tls.connect or tls.createSecureContext as a value',
          captures.join(', '));
  t.check(clientSockets.length === 0, 'S3. every new tls.TLSSocket() is a ' +
          'server socket', clientSockets.join(', '));
  t.check(connectors.length === 0, 'S4. no agent is handed a connector of ' +
          'its own', connectors.join(', '));
  t.check(ownSuites.length === 0, 'S5. no client sets its own suites, ' +
          'groups, signature algorithms or ceiling; the profile does',
          ownSuites.join(', '));
  const gate = fs.readFileSync(path.join(ROOT, GATE), 'utf8');
  t.check(/profiles\(\)\.applyTo\(options\)/.test(gate),
          'S6a. the gate at tls.connect() asks the resolver');
  t.check(/Agent\.prototype as any\)\.getName[\s\S]{0,200}poolKeyOf/
            .test(gate), 'S6b. the https agents\' pool key carries the ' +
          'profile');
  const stack = fs.readFileSync(path.join(ROOT, 'common',
                                          'protocol_stack.ts'), 'utf8');
  t.check(/installProcessWide\(\)/.test(stack), 'S6c. the composition ' +
          'root installs the gate in every process that loads the stack');
  log.debug("Leaving staticChecks().");
}

// ---------------------------------------------------------------------------
// THE CHILD: every transport, observed.
// ---------------------------------------------------------------------------
async function child() {
  log.debug("Entering child().");
  const tls = require('tls');
  const https = require('https');
  const http2 = require('http2');
  const config = require('../common/config');
  const outbound = require('../common/outbound_tls');
  const limits = require('../common/outbound_limits');
  const truststores = require('../common/truststores');
  const kit = require('./tools/trust_kit');
  const r = { originalReplaced: false };
  const original = tls.connect;
  outbound.installProcessWide();
  r.originalReplaced = tls.connect !== original;
  const root = await kit.mint({ cn: 'guard root', ca: true });
  const leaf = await kit.mint({ cn: 'localhost', issuer: root,
    usages: ['digitalSignature', 'keyEncipherment'], eku: ['serverAuth'],
    san: ['DNS:localhost'] });
  const seen = [];
  const server = http2.createSecureServer({ key: leaf.key,
    cert: leaf.pem + root.pem, allowHTTP1: true },
  function (req, res) {
    res.end('ok');
  });
  server.on('secureConnection', function (socket) {
    seen.push(socket.getProtocol());
  });
  server.on('tlsClientError', function (e) {
    log.debug("guard server: " + e.message);
  });
  await new Promise(function (res) {
    server.listen(0, '127.0.0.1', res);
  });
  const port = server.address().port;
  const url = 'https://localhost:' + port + '/';
  truststores.pemsOf = function () {
    return { pems: [root.pem], problem: null };
  };
  config.setOverride('outboundTls.profiles', JSON.stringify([
    { id: 'guard', maxVersion: 'TLSv1.2', truststore: 'guard-roots' }]));
  config.setOverride('outboundTls.rules', JSON.stringify([
    { target: 'localhost', profile: 'guard' }]));
  const settle = function (name, fn) {
    log.debug("Entering settle(). " + name);
    const before = seen.length;
    return fn().then(function () {
      return { ok: true, protocol: seen[before] || '' };
    }, function (e) {
      return { ok: false, error: String((e && (e.code || e.message)) || e) +
               ' ' + String((e && e.cause && e.cause.code) || '') };
    });
  };
  const viaRequest = function (agent) {
    return new Promise(function (resolve, reject) {
      const options = { host: 'localhost', port: port, path: '/' };
      if (agent === 'shared') {
        limits.useAgent(options, true);
      } else if (agent === 'none') {
        options.agent = false;
      }
      const req = https.request(options, function (res) {
        res.resume();
        res.on('end', resolve);
      });
      req.on('error', reject);
      req.end();
    });
  };
  r.tlsConnect = await settle('tls.connect', function () {
    return new Promise(function (resolve, reject) {
      const s = tls.connect({ host: 'localhost', port: port,
                              ALPNProtocols: ['http/1.1'] }, function () {
        s.destroy();
        resolve();
      });
      s.on('error', reject);
    });
  });
  r.httpsGlobal = await settle('https global', function () {
    return viaRequest('global');
  });
  r.httpsShared = await settle('https shared', function () {
    return viaRequest('shared');
  });
  r.httpsNoAgent = await settle('https no agent', function () {
    return viaRequest('none');
  });
  r.http2 = await settle('http2', function () {
    return new Promise(function (resolve, reject) {
      const session = http2.connect(url);
      session.on('error', reject);
      const req = session.request({ ':path': '/' });
      req.on('response', function () {
        req.resume();
      });
      req.on('end', function () {
        session.close();
        resolve();
      });
      req.on('error', reject);
      req.end();
    });
  });
  r.fetch = await settle('fetch', function () {
    return fetch(url).then(function (res) {
      return res.text();
    });
  });
  r.undici = await settle('undici', function () {
    const undici = require('undici');
    const agent = new undici.Agent();
    return undici.fetch(url, { dispatcher: agent }).then(function (res) {
      return res.text();
    }).finally(function () {
      return agent.close();
    });
  });
  server.close();
  process.stdout.write('RESULTS ' + JSON.stringify(r) + '\n');
  log.debug("Leaving child().");
}

if (process.env[CHILD]) {
  child().then(function () {
    process.exit(0);
  }, function (e) {
    process.stderr.write(String((e && e.stack) || e) + '\n');
    process.exit(2);
  });
}

module.exports = {
  name: 'outbound_tls_profile_guard',
  describe: 'every outbound TLS client reaches the profile resolver: a new ' +
            'dialer, a captured tls.connect, a client TLSSocket, a ' +
            'connector of its own or a suite of its own fails here',
  run: function (t) {
    log.debug("Entering run().");
    staticChecks(t);
    const out = childProcess.spawnSync(process.execPath, [__filename], {
      env: Object.assign({}, process.env, { [CHILD]: '1',
                                            LOG_LEVEL: 'fatal' }),
      encoding: 'utf8', timeout: 180000 });
    const line = /RESULTS (.*)/.exec(out.stdout || '');
    if (!line) {
      t.bad('R. the child answered nothing',
            String(out.stderr || out.stdout).slice(0, 1500));
      log.debug("Leaving run(). No answer.");
      return;
    }
    const r = JSON.parse(line[1]);
    t.check(r.originalReplaced, 'R0. installProcessWide() replaces ' +
            'tls.connect');
    ['tlsConnect', 'httpsGlobal', 'httpsShared', 'httpsNoAgent', 'http2',
     'fetch', 'undici'].forEach(function (name, i) {
      t.check(r[name] && r[name].ok && r[name].protocol === 'TLSv1.2',
              'R' + (i + 1) + '. ' + name + ' reaches the server through ' +
              'the profile\'s truststore, over the profile\'s TLS 1.2',
              JSON.stringify(r[name]));
    });
    log.debug("Leaving run().");
  }
};
