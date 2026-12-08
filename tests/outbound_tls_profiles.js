// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: outbound_tls_profiles.js
//
// ===========================================================================
// OUTBOUND TLS PROFILES (ASVS 5.0.0 12.1.2, rcbj's decision of 2026-12-01).
//
// `common/outbound_tls_profiles.ts` decides what every outbound TLS
// connection offers, and `OutboundTls.installGate()` applies it at
// `tls.connect()`. This file observes it on the wire, against TLS servers it
// starts on loopback, and asserts on what the SERVER saw:
//
//   A. The default in product (`auto` = forward-secret): a TLS 1.2 server
//      offering only AES128-SHA256 (RSA key exchange) is refused, through
//      `tls.connect()` and through `https.request()`; an ECDHE server is
//      reached, over TLS 1.3 and over TLS 1.2 with an ECDHE AES-GCM suite.
//      Development (`node-default`) still reaches the RSA-only server.
//   B. A mapped profile changes the version and the suites for a matching
//      host or CIDR, and not for another host.
//   C. The precedence: URL prefix, host, domain suffix, CIDR, default; the
//      longest of each; IPv6 in any spelling, an IPv4-mapped address, IDN as
//      A-labels, a domain suffix not matching its apex, a URL rule without a
//      path only at `/`; the https agent's pool key per profile.
//   D. Every write refused with its code, through `config.setOverride()`:
//      a listener-only parameter, an unsupported value, a rule or a default
//      naming nothing, a profile removed while a rule names it.
//   E. Concurrency: the rules and profiles changed hundreds of times while
//      connections and lookups are made; every table a lookup saw was
//      frozen and whole (each rule's profile in that same table), every
//      connection was made under one of the two rule sets, and a stored
//      value that does not compile keeps the table before it whole.
//   F. A profile whose truststore cannot be read refuses the connection
//      before anything is sent (STS-TLS-0086).
//
// IN A CHILD PROCESS, because `installProcessWide()` replaces `tls.connect`
// for the whole process: every later file in the run would be dialling
// through it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const tls = require('tls');
const https = require('https');

const log = require('bunyan').createLogger({ name: 'outbound_tls_profiles',
  level: process.env.LOG_LEVEL || 'info' });

const CHILD = 'STS_OUTBOUND_TLS_PROFILES_CHILD';

// A TLS server that records the protocol and the suite of each handshake.
function serverOf(leaf, root, options) {
  log.debug("Entering serverOf().");
  const state = { seen: [], port: 0, server: null };
  const server = tls.createServer(Object.assign({
    key: leaf.key, cert: leaf.pem + root.pem }, options || {}),
  function (socket) {
    state.seen.push({ protocol: socket.getProtocol(),
                      cipher: (socket.getCipher() || {}).name,
                      servername: socket.servername || '' });
    socket.end('ok');
  });
  server.on('tlsClientError', function (e) {
    log.debug("server: " + e.message);
  });
  log.debug("Leaving serverOf().");
  return new Promise(function (resolve) {
    server.listen(0, '127.0.0.1', function () {
      state.port = server.address().port;
      state.server = server;
      resolve(state);
    });
  });
}

// One dial: what it negotiated, or why it failed.
function dial(port, host, servername, ca, extra) {
  log.debug("Entering dial(). " + host);
  return new Promise(function (resolve) {
    const socket = tls.connect(Object.assign({ host: host, port: port,
                                               servername: servername,
                                               ca: ca }, extra || {}),
    function () {
      const out = { ok: true, protocol: socket.getProtocol(),
                    cipher: (socket.getCipher() || {}).name };
      // Ended, not destroyed: a TLS 1.3 server completes its handshake on
      // the client's Finished, which a destroy can cut off before it is
      // flushed — and the server's record of the handshake is read below.
      socket.end();
      log.debug("Leaving dial(). Connected.");
      resolve(out);
    });
    socket.on('error', function (e) {
      log.debug("Leaving dial(). " + e.message);
      resolve({ ok: false, error: String(e.code || e.message) });
    });
  });
}

// The same through `https.request()` and its own agent.
function request(port, ca) {
  log.debug("Entering request().");
  return new Promise(function (resolve) {
    const req = https.request({ host: 'localhost', port: port, path: '/',
                                ca: ca, agent: false }, function (res) {
      res.resume();
      resolve({ ok: true });
    });
    req.on('error', function (e) {
      log.debug("Leaving request(). " + e.message);
      resolve({ ok: false, error: String(e.code || e.message) });
    });
    req.end();
  });
}

async function child() {
  log.debug("Entering child().");
  const config = require('../common/config');
  const errorCodes = require('../common/error_codes');
  const outbound = require('../common/outbound_tls');
  const P = require('../common/outbound_tls_profiles');
  const kit = require('./tools/trust_kit');
  const keyMaterial = require('../common/crypto_impl/key_material');
  outbound.installProcessWide();
  const r = {};
  // Product holds a new peer certificate to 3072. One pair, shared the way
  // trust_kit's own key is, so the root and the leaf are the same size.
  const pair = await keyMaterial.generateKeyPair('rsa-3072');
  const root = await kit.mint({ cn: 'profiles root', ca: true, pair: pair });
  const leaf = await kit.mint({ cn: 'localhost', issuer: root, pair: pair,
    usages: ['digitalSignature', 'keyEncipherment'], eku: ['serverAuth'],
    san: ['DNS:localhost', 'DNS:other.test'] });
  const ca = [root.pem];
  const rsaOnly = await serverOf(leaf, root, { minVersion: 'TLSv1.2',
    maxVersion: 'TLSv1.2', ciphers: 'AES128-SHA256' });
  const tls12 = await serverOf(leaf, root, { minVersion: 'TLSv1.2',
    maxVersion: 'TLSv1.2' });
  const any = await serverOf(leaf, root, { minVersion: 'TLSv1.2' });
  const set = function (key, value) {
    const out = config.setOverride(key, value);
    return { ok: out.ok, code: out.ok ? '' : errorCodes.codeOf(out),
             why: (out.errors || []).join(' ') };
  };

  // ---- A: the default in product, and development unchanged ------------
  set('global.mode', 'product');
  r.A = {
    rsaRefused: await dial(rsaOnly.port, 'localhost', 'localhost', ca),
    rsaRefusedHttps: await request(rsaOnly.port, ca),
    tls13: await dial(any.port, 'localhost', 'localhost', ca),
    tls12: await dial(tls12.port, 'localhost', 'localhost', ca),
    describe: P.describe()
  };
  set('global.mode', 'development');
  r.A.devRsa = await dial(rsaOnly.port, 'localhost', 'localhost', ca);
  set('global.mode', 'product');

  // ---- B: a mapped profile, for a host and for a CIDR ------------------
  r.B = {};
  r.B.profiles = set('outboundTls.profiles', JSON.stringify([
    { id: 'legacy', base: 'node-default', label: 'Old partner' },
    { id: 'only12', maxVersion: 'TLSv1.2' }]));
  r.B.rules = set('outboundTls.rules', JSON.stringify([
    { target: 'localhost', profile: 'only12' }]));
  r.B.hostMapped = await dial(any.port, 'localhost', 'localhost', ca);
  // A dialer's own floor (the cell channel's TLS 1.3) is kept above the
  // profile's ceiling.
  r.B.callerFloor = await dial(any.port, 'localhost', 'localhost', ca,
                               { minVersion: 'TLSv1.3' });
  r.B.hostOther = await dial(any.port, '127.0.0.1', 'other.test', ca);
  set('outboundTls.rules', JSON.stringify([
    { target: '127.0.0.0/8', profile: 'only12' },
    { target: '10.0.0.0/8', profile: 'legacy' }]));
  r.B.cidrMapped = await dial(any.port, '127.0.0.1', 'other.test', ca);
  r.B.cidrNameOnly = await dial(any.port, 'localhost', 'localhost', ca);
  set('outboundTls.rules', JSON.stringify([
    { target: '127.0.0.1/32', profile: 'legacy' }]));
  r.B.legacyRsa = await dial(rsaOnly.port, '127.0.0.1', 'localhost', ca);
  r.B.legacyRsaByName = await dial(rsaOnly.port, 'localhost', 'localhost',
                                   ca);
  // A POSITIONAL HOST (http2, grpc-js and ldaps dial so) is matched too.
  set('outboundTls.rules', JSON.stringify([
    { target: '127.0.0.0/8', profile: 'only12' }]));
  r.B.positional = await new Promise(function (resolve) {
    const socket = tls.connect(any.port, '127.0.0.1',
      { servername: 'other.test', ca: ca }, function () {
        const out = { ok: true, protocol: socket.getProtocol() };
        socket.destroy();
        resolve(out);
      });
    socket.on('error', function (e) {
      resolve({ ok: false, error: String(e.code || e.message) });
    });
  });
  // A DIALER THAT REUSES ITS OPTIONS OBJECT (ldapjs) sees it unchanged.
  set('outboundTls.rules', JSON.stringify([
    { target: 'localhost', profile: 'only12' }]));
  const reused = { host: 'localhost', port: any.port, servername: 'localhost',
                   ca: ca, minVersion: 'TLSv1.2' };
  const keysBefore = JSON.stringify(Object.keys(reused));
  const first = await new Promise(function (resolve) {
    const socket = tls.connect(reused, function () {
      const protocol = socket.getProtocol();
      socket.destroy();
      resolve(protocol);
    });
    socket.on('error', function () {
      resolve('failed');
    });
  });
  const second = await new Promise(function (resolve) {
    const socket = tls.connect(reused, function () {
      const protocol = socket.getProtocol();
      socket.destroy();
      resolve(protocol);
    });
    socket.on('error', function () {
      resolve('failed');
    });
  });
  r.B.reused = { first: first, second: second,
    unchanged: JSON.stringify(Object.keys(reused)) === keysBefore &&
      reused.minVersion === 'TLSv1.2' && reused.ca === ca };
  // THE DIALER'S SERVER NAME IS KEPT, and so is a DNS host it dialled
  // with none: the profile's name fills in only a dial by address.
  set('outboundTls.profiles', JSON.stringify([
    { id: 'legacy', base: 'node-default', label: 'Old partner' },
    { id: 'only12', maxVersion: 'TLSv1.2' },
    { id: 'sni', servername: 'other.test' },
    { id: 'tls13only', disableTls12: true }]));
  set('outboundTls.rules', JSON.stringify([
    { target: '127.0.0.1', profile: 'sni' }]));
  // The server records a handshake after the client has its socket, so it
  // is read a moment later.
  const settle = function () {
    return new Promise(function (res) {
      setTimeout(res, 100);
    });
  };
  await dial(any.port, '127.0.0.1', undefined, ca);
  await settle();
  r.B.sniFilled = any.seen[any.seen.length - 1].servername;
  await dial(any.port, '127.0.0.1', 'localhost', ca);
  await settle();
  r.B.sniKept = any.seen[any.seen.length - 1].servername;
  set('outboundTls.rules', JSON.stringify([
    { target: 'localhost', profile: 'sni' }]));
  await dial(any.port, 'localhost', undefined, ca);
  await settle();
  r.B.sniHost = any.seen[any.seen.length - 1].servername;
  // A dialer's own ceiling below the profile's floor is refused by code.
  set('outboundTls.rules', JSON.stringify([
    { target: 'localhost', profile: 'tls13only' }]));
  r.B.versionConflict = await dial(any.port, 'localhost', 'localhost', ca,
                                   { maxVersion: 'TLSv1.2' });
  set('outboundTls.rules', '');
  // A DIALER'S OWN CIPHERS ARE INTERSECTED with the profile's (product's
  // forward-secret here): one ECDHE suite in common is offered, none is
  // refused.
  r.B.cipherCommon = await dial(tls12.port, 'localhost', 'localhost', ca,
    { ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA256' });
  r.B.cipherNone = await dial(tls12.port, 'localhost', 'localhost', ca,
                              { ciphers: 'AES128-SHA256' });
  set('outboundTls.rules', '');

  // ---- C: precedence and matching, against compiled tables -------------
  const profiles = JSON.stringify([
    { id: 'p-url' }, { id: 'p-url-long' }, { id: 'p-host' },
    { id: 'p-dom' }, { id: 'p-dom-long' }, { id: 'p-cidr' },
    { id: 'p-cidr-long' }, { id: 'p-v6' }, { id: 'p-idn' },
    { id: 'p-origin' }]);
  const rules = JSON.stringify([
    { target: 'https://api.example.com/v1/', profile: 'p-url' },
    { target: 'https://api.example.com/v1/admin/', profile: 'p-url-long' },
    { target: 'https://whole.example.com', profile: 'p-origin' },
    { target: 'api.example.com', profile: 'p-host' },
    { target: '.example.com', profile: 'p-dom' },
    { target: '.deep.example.com', profile: 'p-dom-long' },
    { target: '192.0.2.0/24', profile: 'p-cidr' },
    { target: '192.0.2.128/25', profile: 'p-cidr-long' },
    { target: '2001:db8::/32', profile: 'p-v6' },
    { target: 'bücher.example', profile: 'p-idn' },
    { target: 'https://seg.example.com/api', profile: 'p-url' },
    { target: 'https://seg.example.com/x%2fy/', profile: 'p-url-long' }]);
  const table = P.compile(profiles, rules, 'auto').table;
  const at = function (o) {
    return P.resolve(P.targetOf(o), table);
  };
  r.C = {
    urlLong: at({ host: 'api.example.com', path: '/v1/admin/users' }),
    url: at({ host: 'api.example.com', path: '/v1/other' }),
    hostNoPath: at({ host: 'api.example.com' }),
    hostOtherPath: at({ host: 'api.example.com', path: '/v2/' }),
    originRuleNoPath: at({ host: 'whole.example.com' }),
    domain: at({ host: 'x.example.com' }),
    domainLong: at({ host: 'a.b.deep.example.com' }),
    apex: at({ host: 'example.com' }),
    trailingDot: at({ host: 'X.Example.COM.' }),
    cidrLong: at({ host: '192.0.2.200' }),
    cidr: at({ host: '192.0.2.7' }),
    cidrPinned: at({ host: 'pinned.test',
                     lookup: Object.assign(function () {
                       return undefined;
                     }, { stsPinned: '192.0.2.9' }) }),
    mapped: at({ host: '::ffff:192.0.2.9' }),
    v6: at({ host: '2001:0DB8:0000:0000:0000:0000:0000:0001' }),
    v6Bracket: at({ host: '[2001:db8::2%eth0]' }),
    idnAscii: at({ host: 'xn--bcher-kva.example' }),
    idnUnicode: at({ host: 'BÜCHER.example' }),
    none: at({ host: 'nowhere.test' }),
    portOrigin: at({ host: 'api.example.com', port: 8443,
                    path: '/v1/admin/' }),
    segExact: at({ host: 'seg.example.com', path: '/api' }),
    segUnder: at({ host: 'seg.example.com', path: '/api/x?q=1' }),
    segNot: at({ host: 'seg.example.com', path: '/apix' }),
    segDots: at({ host: 'seg.example.com', path: '/a/../api/x' }),
    segEscape: at({ host: 'seg.example.com', path: '/x%2Fy/z' }),
    numericName: P.parseTarget('1.2.3'),
    numericTarget: P.targetOf({ host: '1.2.3' }).name,
    poolA: P.poolKeyOf({ host: 'api.example.com', path: '/v1/admin/' }),
    poolB: P.poolKeyOf({ host: 'api.example.com', path: '/v1/x' })
  };
  // The pool key against the table in force, so set the same settings.
  set('outboundTls.profiles', profiles);
  set('outboundTls.rules', rules);
  r.C.poolA = P.poolKeyOf({ host: 'api.example.com', path: '/v1/admin/' });
  r.C.poolB = P.poolKeyOf({ host: 'api.example.com', path: '/v1/x' });
  set('outboundTls.rules', '');
  set('outboundTls.profiles', '');

  // ---- D: the writes refused, each with its code ------------------------
  r.D = {
    serverOnly: set('outboundTls.profiles', JSON.stringify([
      { id: 'x', honorCipherOrder: true }])),
    unknownMember: set('outboundTls.profiles', JSON.stringify([
      { id: 'x', cipherz: 'x' }])),
    reserved: set('outboundTls.profiles', JSON.stringify([
      { id: 'forward-secret' }])),
    notJson: set('outboundTls.profiles', '[{'),
    badGroups: set('outboundTls.profiles', JSON.stringify([
      { id: 'x', groups: 'NOT-A-GROUP' }])),
    badCipher: set('outboundTls.profiles', JSON.stringify([
      { id: 'x', ciphers: 'NOT-A-SUITE' }])),
    tls13InCiphers: set('outboundTls.profiles', JSON.stringify([
      { id: 'x', ciphers: 'TLS_AES_128_GCM_SHA256' }])),
    maxBelowMin: set('outboundTls.profiles', JSON.stringify([
      { id: 'x', minVersion: 'TLSv1.3', maxVersion: 'TLSv1.2' }])),
    halfCert: set('outboundTls.profiles', JSON.stringify([
      { id: 'x', certificateFile: '/nope.pem' }])),
    ipServername: set('outboundTls.profiles', JSON.stringify([
      { id: 'x', servername: '192.0.2.1' }])),
    ruleNoProfile: set('outboundTls.rules', JSON.stringify([
      { target: 'a.test', profile: 'missing' }])),
    ruleWildcard: set('outboundTls.rules', JSON.stringify([
      { target: '*.a.test', profile: 'forward-secret' }])),
    ruleHttp: set('outboundTls.rules', JSON.stringify([
      { target: 'http://a.test/', profile: 'forward-secret' }])),
    ruleBadCidr: set('outboundTls.rules', JSON.stringify([
      { target: '192.0.2.0/33', profile: 'forward-secret' }])),
    ruleTwice: set('outboundTls.rules', JSON.stringify([
      { target: 'A.test', profile: 'forward-secret' },
      { target: 'a.test.', profile: 'node-default' }])),
    dfltMissing: set('outboundTls.defaultProfile', 'missing'),
    good: set('outboundTls.profiles', JSON.stringify([{ id: 'keep' }]))
  };
  // A CLIENT CERTIFICATE only behind rules naming one server.
  const os = require('os');
  const fsx = require('fs');
  const pathx = require('path');
  const dir = fsx.mkdtempSync(pathx.join(os.tmpdir(), 'otp-'));
  fsx.writeFileSync(pathx.join(dir, 'c.pem'), leaf.pem);
  fsx.writeFileSync(pathx.join(dir, 'c.key'), leaf.key);
  set('global.mode', 'development');
  const cc = JSON.stringify([{ id: 'keep' }, { id: 'cc',
    certificateFile: pathx.join(dir, 'c.pem'),
    privateKeyFile: pathx.join(dir, 'c.key') }]);
  r.D.certAlone = set('outboundTls.profiles', cc);
  r.D.certExact = set('outboundTls.rules', JSON.stringify([
    { target: 'a.x.test', profile: 'cc' }]));
  r.D.certDomain = set('outboundTls.rules', JSON.stringify([
    { target: '.x.test', profile: 'cc' }]));
  r.D.certCidr = set('outboundTls.rules', JSON.stringify([
    { target: '10.0.0.0/8', profile: 'cc' }]));
  r.D.certDefault = set('outboundTls.defaultProfile', 'cc');
  set('outboundTls.rules', '');
  set('outboundTls.profiles', JSON.stringify([{ id: 'keep' }]));
  set('global.mode', 'product');
  fsx.rmSync(dir, { recursive: true, force: true });
  set('outboundTls.rules', JSON.stringify([
    { target: 'a.test', profile: 'keep' }]));
  set('outboundTls.defaultProfile', 'keep');
  r.D.removeNamed = set('outboundTls.profiles', '');
  set('outboundTls.rules', '');
  r.D.removeDefault = set('outboundTls.profiles', '');
  set('outboundTls.defaultProfile', 'auto');
  r.D.removeAfter = set('outboundTls.profiles', '');

  // ---- E: concurrency ---------------------------------------------------
  const setA = { p: JSON.stringify([{ id: 'pa', maxVersion: 'TLSv1.2' }]),
    rl: JSON.stringify([{ target: 'localhost', profile: 'pa' },
                        { target: 'other.test', profile: 'pa' }]) };
  const setB = { p: JSON.stringify([{ id: 'pb' }]),
    rl: JSON.stringify([{ target: 'localhost', profile: 'pb' },
                        { target: 'other.test', profile: 'pb' }]) };
  const seenTables = [];
  let flips = 0;
  let stop = false;
  const flipper = (async function () {
    while (!stop) {
      const s = flips % 2 ? setB : setA;
      // The rules first when moving away from a profile, so no write is
      // refused; each write is whole on its own.
      set('outboundTls.rules', '');
      set('outboundTls.profiles', s.p);
      set('outboundTls.rules', s.rl);
      flips += 1;
      await new Promise(function (res) {
        setImmediate(res);
      });
    }
  })();
  const lookups = [];
  for (let i = 0; i < 2000; i += 1) {
    const t = P.table();
    seenTables.push(t);
    lookups.push([P.resolve(P.targetOf({ host: 'localhost' }), t).id,
                  P.resolve(P.targetOf({ host: 'other.test' }), t).id]);
    if (i % 50 === 0) {
      await new Promise(function (res) {
        setImmediate(res);
      });
    }
  }
  const dials = [];
  for (let i = 0; i < 40; i += 1) {
    dials.push(dial(any.port, 'localhost', 'localhost', ca));
  }
  const dialled = await Promise.all(dials);
  stop = true;
  await flipper;
  r.E = { flips: flips, tables: seenTables.length,
    allFrozen: seenTables.every(function (t) {
      return Object.isFrozen(t) && Object.isFrozen(t.hosts) &&
        Object.isFrozen(t.profiles);
    }),
    allWhole: seenTables.every(function (t) {
      return t.rules.every(function (rule) {
        return !!t.profiles[rule.profile];
      }) && Object.keys(t.hosts).every(function (k) {
        return !!t.profiles[t.hosts[k]];
      });
    }),
    pairsAgree: lookups.every(function (p) {
      return p[0] === p[1];
    }),
    lookupIds: Array.from(new Set(lookups.map(function (p) {
      return p[0];
    }))),
    dialled: dialled.map(function (d) {
      return d.ok ? d.protocol : 'failed:' + d.error;
    })
  };
  // A stored value that does not compile (one no write rule saw: the
  // environment) keeps the table before it, whole. The flipper may have
  // stopped on set B. A profile a rule still names cannot be removed, so
  // the rules go first, the same order the flipper uses.
  set('outboundTls.rules', '');
  set('outboundTls.profiles', setA.p);
  set('outboundTls.rules', setA.rl);
  const before = P.table();
  const processValue = config.processValue;
  config.processValue = function (key) {
    return key === 'outboundTls.rules' ?
      JSON.stringify([{ target: 'localhost', profile: 'gone' }]) :
      processValue(key);
  };
  const after = P.table();
  const compile = P.compile;
  let compiles = 0;
  P.compile = function () {
    compiles += 1;
    return compile.apply(P, arguments);
  };
  for (let i = 0; i < 50; i += 1) {
    P.table();
  }
  P.compile = compile;
  r.E.badStoredCompiles = compiles;
  config.processValue = processValue;
  r.E.badStoredKeepsTable = after === before;
  r.E.badStoredLookup = P.resolve(P.targetOf({ host: 'localhost' }),
                                  after).id;
  set('outboundTls.rules', '');
  set('outboundTls.profiles', '');

  // ---- F: a truststore that cannot be used refuses the connection -------
  const truststores = require('../common/truststores');
  const pemsOf = truststores.pemsOf;
  truststores.pemsOf = function () {
    return { pems: [], problem: 'no truststore is named "partners"' };
  };
  // The write is refused, with its code, while the store cannot be read.
  r.F = { write: set('outboundTls.profiles', JSON.stringify([
    { id: 'pinned', truststore: 'partners' }])) };
  truststores.pemsOf = function () {
    return { pems: [root.pem], problem: null };
  };
  set('outboundTls.profiles', JSON.stringify([
    { id: 'pinned', truststore: 'partners' }]));
  set('outboundTls.rules', JSON.stringify([
    { target: 'localhost', profile: 'pinned' }]));
  // The anchors the profile adds are what verifies the server: no `ca`.
  r.F.added = await dial(any.port, 'localhost', 'localhost', undefined);
  // What a profile adds is kept per profile and generation for a minute,
  // so a new generation (written while the store still reads) is what
  // makes it read again here, at the next connection.
  set('outboundTls.profiles', JSON.stringify([
    { id: 'pinned', truststore: 'partners', label: 'second' }]));
  truststores.pemsOf = function () {
    return { pems: [], problem: 'the store could not be read' };
  };
  const sawBefore = any.seen.length;
  r.F.refused = await dial(any.port, 'localhost', 'localhost', ca);
  r.F.serverSawNothing = any.seen.length === sawBefore;
  // A refused dial sends NOTHING: no TCP connection, and over a STARTTLS
  // socket no ClientHello.
  const net = require('net');
  const raw = { connections: 0, bytes: 0 };
  const rawServer = net.createServer(function (s) {
    raw.connections += 1;
    s.on('data', function (chunk) {
      raw.bytes += chunk.length;
    });
    s.on('error', function () {
      return undefined;
    });
  });
  await new Promise(function (res) {
    rawServer.listen(0, '127.0.0.1', res);
  });
  const rawPort = rawServer.address().port;
  r.F.noTcp = await dial(rawPort, 'localhost', 'localhost', ca);
  await new Promise(function (res) {
    setTimeout(res, 200);
  });
  r.F.connectionsAfterRefusal = raw.connections;
  const plain = net.connect(rawPort, '127.0.0.1');
  await new Promise(function (res) {
    plain.once('connect', res);
  });
  r.F.startTls = await dial(undefined, undefined, 'localhost', ca,
                            { socket: plain });
  await new Promise(function (res) {
    setTimeout(res, 200);
  });
  r.F.startTlsBytes = raw.bytes;
  rawServer.close();
  // A DIALER'S OWN SECURE CONTEXT (mysql2: the database's CA, no `ca`)
  // keeps its anchors; the profile's truststore is added to them.
  const otherRoot = await kit.mint({ cn: 'unrelated root', ca: true });
  truststores.pemsOf = function () {
    return { pems: [otherRoot.pem], problem: null };
  };
  set('outboundTls.profiles', JSON.stringify([
    { id: 'pinned', truststore: 'partners', label: 'third' }]));
  set('outboundTls.rules', JSON.stringify([
    { target: 'localhost', profile: 'pinned' }]));
  const ownContext = tls.createSecureContext({ ca: root.pem });
  r.F.ownContext = await dial(any.port, 'localhost', 'localhost', undefined,
                              { secureContext: ownContext });
  truststores.pemsOf = pemsOf;
  set('outboundTls.rules', '');
  set('outboundTls.profiles', '');

  // ---- G: an https agent's idle sockets kept under an earlier table ------
  const hs = https.createServer({ key: leaf.key, cert: leaf.pem + root.pem },
    function (q, res) {
      res.end('ok');
    });
  await new Promise(function (res) {
    hs.listen(0, '127.0.0.1', res);
  });
  const agent = new https.Agent({ keepAlive: true });
  const get = function () {
    return new Promise(function (resolve) {
      const q = https.request({ host: 'localhost', port: hs.address().port,
                                path: '/', ca: ca, agent: agent },
      function (res) {
        res.resume();
        res.on('end', function () {
          setImmediate(resolve);
        });
      });
      q.on('error', function () {
        resolve();
      });
      q.end();
    });
  };
  await get();
  const gen1 = P.generation();
  r.G = { before: Object.keys(agent.freeSockets) };
  set('outboundTls.profiles', JSON.stringify([{ id: 'g2' }]));
  await get();
  r.G.after = Object.keys(agent.freeSockets);
  r.G.gen1 = gen1;
  agent.destroy();
  hs.close();
  set('outboundTls.profiles', '');

  [rsaOnly, tls12, any].forEach(function (s) {
    s.server.close();
  });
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
  name: 'outbound_tls_profiles',
  describe: 'outbound TLS offers forward-secret suites in product, a mapped ' +
            'profile changes what one target is offered, the most specific ' +
            'rule wins, and the table is never half built',
  run: function (t) {
    log.debug("Entering run().");
    const out = childProcess.spawnSync(process.execPath, [__filename], {
      env: Object.assign({}, process.env, { [CHILD]: '1',
                                            LOG_LEVEL: 'fatal' }),
      encoding: 'utf8', timeout: 240000 });
    const line = /RESULTS (.*)/.exec(out.stdout || '');
    if (!line) {
      t.bad('the child answered nothing',
            String(out.stderr || out.stdout).slice(0, 1500));
      log.debug("Leaving run(). No answer.");
      return;
    }
    const r = JSON.parse(line[1]);
    const ok = function (d) {
      return d && d.ok === true;
    };

    // A
    t.equal(r.A.rsaRefused.ok, false, 'A1. product: a server offering only ' +
            'AES128-SHA256 (RSA key exchange) is refused by tls.connect()');
    t.equal(r.A.rsaRefusedHttps.ok, false, 'A2. product: and by ' +
            'https.request()');
    t.check(ok(r.A.tls13) && r.A.tls13.protocol === 'TLSv1.3',
            'A3. product: a TLS 1.3 server is reached over TLS 1.3',
            JSON.stringify(r.A.tls13));
    t.check(ok(r.A.tls12) && r.A.tls12.protocol === 'TLSv1.2' &&
            /^ECDHE-(RSA|ECDSA)-AES(128|256)-GCM-SHA(256|384)$/
              .test(r.A.tls12.cipher),
            'A4. product: a TLS 1.2 server is reached with an ECDHE AES-GCM ' +
            'suite', JSON.stringify(r.A.tls12));
    t.equal(r.A.describe.defaultInForce, 'forward-secret',
            'A5. product: auto is forward-secret');
    const fs = r.A.describe.profiles.filter(function (p) {
      return p.id === 'forward-secret';
    })[0] || {};
    t.check(fs.tls12Ciphers && fs.tls12Ciphers.length === 4 &&
            fs.tls12Ciphers.every(function (c) {
              return /^ECDHE-.*-GCM-/.test(c);
            }), 'A6. forward-secret offers the four ECDHE AES-GCM TLS 1.2 ' +
            'suites and nothing else', JSON.stringify(fs.tls12Ciphers));
    t.check(/^\*?X25519MLKEM768/.test(String(fs.groups)),
            'A7. forward-secret offers the hybrid ML-KEM group first',
            String(fs.groups));
    t.check(ok(r.A.devRsa), 'A8. development (node-default): the RSA-only ' +
            'server is still reached, as before', JSON.stringify(r.A.devRsa));

    // B
    t.check(r.B.profiles.ok && r.B.rules.ok, 'B0. the profiles and the ' +
            'rules are accepted', JSON.stringify([r.B.profiles, r.B.rules]));
    t.equal(r.B.hostMapped.protocol, 'TLSv1.2', 'B1. a host mapped to a ' +
            'TLS 1.2 profile negotiates TLS 1.2');
    t.equal(r.B.hostOther.protocol, 'TLSv1.3', 'B2. another host does not');
    t.equal(r.B.callerFloor.protocol, 'TLSv1.3', 'B2a. a dialer\'s own ' +
            'minVersion is a floor the profile\'s ceiling does not lower');
    t.equal(r.B.cidrMapped.protocol, 'TLSv1.2', 'B3. a CIDR matches a ' +
            'target dialled by its address');
    t.equal(r.B.cidrNameOnly.protocol, 'TLSv1.3', 'B4. a name dialled ' +
            'without a known address is not matched by a CIDR');
    t.check(ok(r.B.legacyRsa), 'B5. a partner mapped to a widened ' +
            'profile reaches the RSA-only server', JSON.stringify(r.B));
    t.equal(r.B.legacyRsaByName.ok, false, 'B6. the same server by a name ' +
            'the rule does not cover is still refused');
    t.equal(r.B.positional.protocol, 'TLSv1.2', 'B7. a positional ' +
            'tls.connect(port, host, options) is matched by its address');
    t.check(r.B.reused.first === 'TLSv1.2' && r.B.reused.second === 'TLSv1.2',
            'B8. a dialer reusing one options object gets the profile on ' +
            'every dial', JSON.stringify(r.B.reused));
    t.check(r.B.reused.unchanged, 'B9. and its options object is left as ' +
            'it was: no ceiling, suites or anchors added, no floor moved');
    t.equal(r.B.sniFilled, 'other.test', 'B10. a profile\'s servername ' +
            'fills in a dial by address that named none');
    t.equal(r.B.sniKept, 'localhost', 'B11. a dialer\'s own servername is ' +
            'kept: it is the identity the dialer verifies');
    t.equal(r.B.sniHost, 'localhost', 'B11a. a dial by DNS name that named ' +
            'no servername keeps that name: the profile does not replace it');
    t.equal(r.B.versionConflict.error, 'ERR_STS_TLS_PROFILE', 'B12. a ' +
            'dialer\'s maxVersion below the profile\'s floor is refused by ' +
            'the profile (STS-TLS-0090), not left to OpenSSL');
    t.check(r.B.cipherCommon.ok &&
            r.B.cipherCommon.cipher === 'ECDHE-RSA-AES128-GCM-SHA256',
            'B13. a dialer\'s own ciphers are intersected with the profile\'s',
            JSON.stringify(r.B.cipherCommon));
    t.equal(r.B.cipherNone.error, 'ERR_STS_TLS_PROFILE', 'B14. and none in ' +
            'common is refused (STS-TLS-0089)');

    // C
    const id = function (x) {
      return x && x.id;
    };
    t.equal(id(r.C.urlLong), 'p-url-long', 'C1. the longest URL prefix wins');
    t.equal(id(r.C.url), 'p-url', 'C2. a URL prefix beats the host rule');
    t.equal(id(r.C.hostNoPath), 'p-host', 'C3. with no path a deep URL ' +
            'rule does not apply, the host rule does');
    t.equal(id(r.C.hostOtherPath), 'p-host', 'C4. another path: the host');
    t.equal(id(r.C.originRuleNoPath), 'p-origin', 'C5. a URL rule at / ' +
            'applies with no path');
    t.equal(id(r.C.domain), 'p-dom', 'C6. a domain suffix');
    t.equal(id(r.C.domainLong), 'p-dom-long', 'C7. the longest domain ' +
            'suffix wins');
    t.equal(r.C.apex.matchedBy, 'default', 'C8. .example.com does not ' +
            'match example.com');
    t.equal(id(r.C.trailingDot), 'p-dom', 'C9. case and a trailing dot are ' +
            'ignored');
    t.equal(id(r.C.cidrLong), 'p-cidr-long', 'C10. the longest CIDR prefix ' +
            'wins');
    t.equal(id(r.C.cidr), 'p-cidr', 'C11. a CIDR');
    t.equal(id(r.C.cidrPinned), 'p-cidr', 'C12. a pinned address is ' +
            'matched by a CIDR');
    t.equal(id(r.C.mapped), 'p-cidr', 'C13. an IPv4-mapped IPv6 address ' +
            'is its IPv4 address');
    t.equal(id(r.C.v6), 'p-v6', 'C14. IPv6 in its long spelling');
    t.equal(id(r.C.v6Bracket), 'p-v6', 'C15. IPv6 bracketed with a zone');
    t.equal(id(r.C.idnAscii), 'p-idn', 'C16. an IDN rule matches the ' +
            'A-label');
    t.equal(id(r.C.idnUnicode), 'p-idn', 'C17. and the U-label in any case');
    t.equal(r.C.none.matchedBy, 'default', 'C18. no rule: the default');
    t.equal(id(r.C.portOrigin), 'p-host', 'C19. a URL rule is for its own ' +
            'port only');
    t.equal(id(r.C.segExact), 'p-url', 'C21. a URL rule /api holds /api');
    t.equal(id(r.C.segUnder), 'p-url', 'C22. and /api/x, the query ignored');
    t.equal(r.C.segNot.matchedBy, 'domain', 'C23. and not /apix: a path ' +
            'prefix ends on a segment boundary');
    t.equal(id(r.C.segDots), 'p-url', 'C24. dot segments are resolved first');
    t.equal(id(r.C.segEscape), 'p-url-long', 'C25. percent escapes are ' +
            'compared in one case');
    t.equal(r.C.numericTarget, '', 'C27. and a host dialled as one is ' +
            'matched by no name rule');
    t.check(r.C.numericName.problem &&
            r.C.numericName.problem.code === 'STS-TLS-0084', 'C26. a dotted ' +
            'all-numeric name is no host name',
            JSON.stringify(r.C.numericName));
    t.check(r.C.poolA !== r.C.poolB, 'C20. an https agent keeps the two ' +
            'profiles\' sockets apart', r.C.poolA + ' / ' + r.C.poolB);

    // D
    const refused = function (x, code, what) {
      t.check(x && x.ok === false && x.code === code, what + ' (' + code +
              ')', JSON.stringify(x));
    };
    refused(r.D.serverOnly, 'STS-TLS-0083', 'D1. honorCipherOrder refused');
    refused(r.D.unknownMember, 'STS-TLS-0081', 'D2. an unknown member');
    refused(r.D.reserved, 'STS-TLS-0081', 'D3. a built-in id');
    refused(r.D.notJson, 'STS-TLS-0081', 'D4. not JSON');
    refused(r.D.badGroups, 'STS-TLS-0082', 'D5. a group OpenSSL lacks');
    refused(r.D.badCipher, 'STS-TLS-0082', 'D6. a suite OpenSSL lacks');
    refused(r.D.tls13InCiphers, 'STS-TLS-0082', 'D7. a TLS 1.3 suite in ' +
            'ciphers');
    refused(r.D.maxBelowMin, 'STS-TLS-0082', 'D8. maxVersion below ' +
            'minVersion');
    refused(r.D.halfCert, 'STS-TLS-0082', 'D9. half a client certificate');
    refused(r.D.ipServername, 'STS-TLS-0082', 'D10. an address as ' +
            'servername');
    refused(r.D.ruleNoProfile, 'STS-TLS-0084', 'D11. a rule naming no ' +
            'profile');
    refused(r.D.ruleWildcard, 'STS-TLS-0084', 'D12. a wildcard target');
    refused(r.D.ruleHttp, 'STS-TLS-0084', 'D13. an http URL target');
    refused(r.D.ruleBadCidr, 'STS-TLS-0084', 'D14. a /33');
    refused(r.D.ruleTwice, 'STS-TLS-0084', 'D15. one host named twice');
    refused(r.D.dfltMissing, 'STS-TLS-0085', 'D16. a default naming nothing');
    t.check(r.D.good.ok, 'D17. a good profile is accepted');
    refused(r.D.removeNamed, 'STS-TLS-0084', 'D18. a profile a rule names ' +
            'cannot be removed');
    refused(r.D.removeDefault, 'STS-TLS-0085', 'D19. nor the default\'s');
    t.check(r.D.removeAfter.ok, 'D20. once neither names it, it can');
    t.check(r.D.certAlone.ok && r.D.certExact.ok, 'D21. a client ' +
            'certificate profile named by an exact host is accepted',
            JSON.stringify([r.D.certAlone, r.D.certExact]));
    refused(r.D.certDomain, 'STS-TLS-0088', 'D22. a client certificate ' +
            'behind a domain suffix');
    refused(r.D.certCidr, 'STS-TLS-0088', 'D23. behind a CIDR');
    refused(r.D.certDefault, 'STS-TLS-0088', 'D24. as the default');

    // E
    t.check(r.E.flips > 20, 'E1. the settings changed many times while ' +
            'lookups and connections were made', String(r.E.flips));
    t.check(r.E.allFrozen, 'E2. every table a lookup saw was frozen');
    t.check(r.E.allWhole, 'E3. every table a lookup saw was whole: each ' +
            'rule\'s profile in that same table');
    t.check(r.E.pairsAgree, 'E4. two lookups against one table never ' +
            'answer from two rule sets', JSON.stringify(r.E.lookupIds));
    t.check(r.E.dialled.every(function (p) {
      return p === 'TLSv1.2' || p === 'TLSv1.3';
    }), 'E5. every connection made meanwhile completed under one of the ' +
            'two rule sets', JSON.stringify(r.E.dialled));
    t.check(r.E.badStoredKeepsTable, 'E6. a stored value that does not ' +
            'compile keeps the table before it');
    t.equal(r.E.badStoredLookup, 'pa', 'E7. and lookups go on answering ' +
            'from it');
    t.equal(r.E.badStoredCompiles, 0, 'E8. and it is not compiled again on ' +
            'each connection');

    // F
    refused(r.F.write, 'STS-TLS-0082', 'F1. a profile naming a truststore ' +
            'that cannot be read');
    t.check(ok(r.F.added), 'F2. a profile\'s truststore is added to the ' +
            'anchors', JSON.stringify(r.F.added));
    t.check(r.F.refused.ok === false &&
            r.F.refused.error === 'ERR_STS_TLS_PROFILE',
            'F3. a truststore that cannot be read at the connection ' +
            'refuses it', JSON.stringify(r.F.refused));
    t.check(r.F.serverSawNothing, 'F4. before a handshake completed');
    t.equal(r.F.noTcp.error, 'ERR_STS_TLS_PROFILE', 'F5. a refused dial ' +
            'answers the dialer\'s error path');
    t.equal(r.F.connectionsAfterRefusal, 0, 'F6. with no TCP connection made');
    t.equal(r.F.startTls.error, 'ERR_STS_TLS_PROFILE', 'F7. a refused ' +
            'STARTTLS dial too');
    t.equal(r.F.startTlsBytes, 0, 'F8. with no ClientHello sent');
    t.check(r.F.ownContext.ok, 'F9. a dialer\'s own secure context keeps ' +
            'its anchors when a profile adds a truststore',
            JSON.stringify(r.F.ownContext));

    // G
    const gen = function (keys, g) {
      return keys.filter(function (k) {
        return k.indexOf('@' + g) >= 0;
      }).length;
    };
    t.equal(gen(r.G.before, r.G.gen1), 1, 'G1. an idle socket is kept under ' +
            'the table\'s generation');
    t.equal(gen(r.G.after, r.G.gen1), 0, 'G2. and closed at the agent\'s ' +
            'first request under a new table');
    log.debug("Leaving run().");
  }
};
