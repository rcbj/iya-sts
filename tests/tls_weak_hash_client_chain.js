// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tls_weak_hash_client_chain.js
//
// ===========================================================================
// A CLIENT CERTIFICATE CHAIN SIGNED OVER A 224-BIT HASH IS NOT VERIFIED IN
// PRODUCT (#3070, ASVS 5.0.0 11.4.3; #3037 did the same for XML).
//
// OpenSSL verifies a TLS client chain at the handshake at its default
// security level, which allows SHA-224's 112 bits, so `socket.authorized`
// was true for a leaf signed sha224WithRSAEncryption. `tls/tls_server.js`'s
// `demoteWeakHashChain()` now asks every certificate of the chain but a
// self-issued anchor, on every listener registered through
// `trustClientCertificatesOn()`. What this holds, with real handshakes:
//
//   A. `crypto.certificate224BitSignature()` names SHA-224 and SHA3-224 in
//      RSA PKCS#1 v1.5, RSASSA-PSS (by its hash parameter) and ECDSA
//      signatures, and nothing else;
//   B. a listener shaped as the main port (`trustClientCertificatesOn()` and
//      `observeConnectionsOn()`, HTTPS): in DEVELOPMENT a leaf signed over
//      SHA-224, one over SHA3-224 and a SHA-256 leaf under an Intermediate
//      signed over SHA-224 all verify, as they always did; in PRODUCT each
//      is unverified with `ERR_STS_WEAK_SIGNATURE`, and the SHA-256 control
//      verifies in both;
//   C. a raw TLS listener shaped as LDAPS (kind `ldaps`, a stream and no
//      HTTP, asking for a certificate as SASL EXTERNAL's posture does): the
//      same verdicts in product, and a RESUMED session of the
//      demoted Intermediate chain — the leaf alone, OpenSSL's verdict of the
//      full handshake — is still unverified;
//   D. the SPIRE Server API's own verifier refuses a SHA-224 SVID in product
//      (`STS-SPIFFE-0160`) and not in development;
//   E. an RFC 9440 forwarded certificate is refused for its hash, by name,
//      in product, before pkijs is asked to build a path it cannot verify;
//   F. `tls.acceptSha224ClientCertificates` (#3081), off by default, admits
//      all of them in product at every one of those doors, and each
//      certificate admitted is logged as weak (STS-TLS-0105) once.
//
// In process, as `tests/tls_same_subject_anchors.js` is: the verdict is the
// listener's `socket.authorized`, which a request against a running service
// would only see once a protocol had refused. Every anchor this file adds is
// removed before it returns, and `global.mode` is cleared.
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
  name: 'tls_weak_hash_client_chain',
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

// The extensions each kind of certificate here carries: a CA, and a client
// leaf that holds to the `tls-client` purpose under paranoid PKI mode.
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

// A certificate issued by `issuer` (or self-signed when it is null), signed
// over `digest`, with `section`'s extensions. `keyArgs` makes its key; RSA
// is 3072 bits, so product's keys.peerRsaMinBits is not what refuses it.
function issue(dir, ext, name, issuer, digest, section, keyArgs, sigopts) {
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
    .concat(signer, sigopts || []));
  log.debug("Leaving issue().");
  return { keyFile: key, crtFile: crt,
           key: fs.readFileSync(key, 'utf8'),
           cert: fs.readFileSync(crt, 'utf8') };
}

// `{ line, error }` of an HTTPS listener whose handler answers its socket's
// verdict.
function overHttps(server, material) {
  log.debug("Entering overHttps().");
  log.debug("Leaving overHttps().");
  return new Promise(function (resolve) {
    const req = https.request({
      host: '127.0.0.1', port: server.address().port, path: '/',
      method: 'GET', cert: material.cert, key: material.key,
      rejectUnauthorized: false, agent: false
    }, function (res) {
      let text = '';
      res.on('data', function (chunk) {
        text += chunk;
      });
      res.on('end', function () {
        const lines = text.split('\n');
        resolve({ line: lines[0], error: lines[1] || '' });
      });
    });
    req.setTimeout(15000, function () {
      req.destroy();
      resolve({ line: 'error', error: 'timeout' });
    });
    req.on('error', function (e) {
      resolve({ line: 'error', error: e.message });
    });
    req.end();
  });
}

// The same over a raw TLS stream, with the session the client got back for
// a resumption, and whether this one resumed.
function overTls(server, material, session) {
  log.debug("Entering overTls().");
  log.debug("Leaving overTls().");
  return new Promise(function (resolve) {
    let text = '';
    let ticket = null;
    const socket = tls.connect({
      host: '127.0.0.1', port: server.address().port,
      cert: material.cert, key: material.key, rejectUnauthorized: false,
      session: session || undefined
    });
    let resumed = false;
    socket.on('secureConnect', function () {
      // Read here: once the socket closes, node has no session to ask.
      resumed = socket.isSessionReused() === true;
    });
    socket.on('session', function (s) {
      ticket = s;
    });
    socket.on('data', function (chunk) {
      text += chunk;
    });
    socket.setTimeout(15000, function () {
      socket.destroy();
    });
    socket.on('error', function (e) {
      text = text || ('error\n' + e.message);
    });
    socket.on('close', function () {
      const lines = text.split('\n');
      resolve({ line: lines[0], error: lines[1] || '',
                resumed: resumed, session: ticket });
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

function verdictLine(socket) {
  log.debug("Entering verdictLine().");
  const raw = socket.authorizationError;
  log.debug("Leaving verdictLine().");
  return (socket.authorized ? 'verified' : 'unverified') + '\n' +
         String((raw && raw.code) || raw || '') + '\n';
}

async function run(t) {
  log.debug("Entering run().");
  const config = require('../common/config');
  const tlsServer = require('../tls/tls_server');
  const stsCrypto = require('../common/crypto');
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-3070-'));
  const stamp = String(process.pid) + '-' + Date.now();
  let httpsListener = null;
  let tlsListener = null;
  let before = null;
  try {
    const ext = writeExtensions(scratch);
    const root = issue(scratch, ext, 'root-3070-' + stamp, null, 'sha256',
                       'ca');
    const weakIntermediate = issue(scratch, ext, 'int-3070-' + stamp, root,
                                   'sha224', 'ca');
    const control = issue(scratch, ext, 'control', root, 'sha256', 'leaf');
    const sha224 = issue(scratch, ext, 'sha224', root, 'sha224', 'leaf');
    const sha3 = issue(scratch, ext, 'sha3-224', root, 'sha3-224', 'leaf');
    const pss = issue(scratch, ext, 'pss224', root, 'sha224', 'leaf', null,
                      ['-sigopt', 'rsa_padding_mode:pss']);
    const pss256 = issue(scratch, ext, 'pss256', root, 'sha256', 'leaf', null,
                         ['-sigopt', 'rsa_padding_mode:pss']);
    const ecRoot = issue(scratch, ext, 'ecroot', null, 'sha256', 'ca',
                         ['-newkey', 'ec', '-pkeyopt',
                          'ec_paramgen_curve:P-256']);
    const ecdsa224 = issue(scratch, ext, 'ecdsa224', ecRoot, 'sha224',
                           'leaf', ['-newkey', 'ec', '-pkeyopt',
                                    'ec_paramgen_curve:P-256']);
    const underWeak = issue(scratch, ext, 'under-weak', weakIntermediate,
                            'sha256', 'leaf');
    // The chain the client sends: the leaf, then the Intermediate.
    const chained = { key: underWeak.key,
                      cert: underWeak.cert + weakIntermediate.cert };
    const server = issue(scratch, ext, 'server', root, 'sha256', 'leaf');
    SERVER.key = server.key;
    SERVER.cert = server.cert;

    // -----------------------------------------------------------------------
    t.log.info('A. which certificates are signed over a 224-bit hash');
    // -----------------------------------------------------------------------
    const hashOf = function (pem) {
      log.debug("Entering hashOf().");
      log.debug("Leaving hashOf().");
      return stsCrypto.certificate224BitSignature(
        new crypto.X509Certificate(pem));
    };
    t.equal(hashOf(sha224.cert), 'SHA-224', 'sha224WithRSAEncryption');
    t.equal(hashOf(sha3.cert), 'SHA3-224',
            'id-rsassa-pkcs1-v1_5-with-sha3-224');
    t.equal(hashOf(pss.cert), 'SHA-224', 'RSASSA-PSS over SHA-224, read ' +
            'from its parameters');
    t.equal(hashOf(ecdsa224.cert), 'SHA-224', 'ecdsa-with-SHA224');
    t.equal(hashOf(weakIntermediate.cert), 'SHA-224',
            'an Intermediate signed over SHA-224');
    t.equal(hashOf(control.cert), '', 'sha256WithRSAEncryption is not');
    t.equal(hashOf(pss256.cert), '', 'RSASSA-PSS over SHA-256 is not');
    t.equal(hashOf(underWeak.cert), '', 'nor a SHA-256 leaf under a SHA-224 ' +
            'Intermediate: its own signature is what is read');
    t.equal(stsCrypto.certificate224BitSignature(Buffer.from([0x30, 0x03,
                                                              0x02])), '',
            'bytes that are not a certificate name nothing');
    t.equal(stsCrypto.certificate224BitSignature(
      new crypto.X509Certificate(sha224.cert).raw), 'SHA-224',
            'the DER alone is read the same way');

    // -----------------------------------------------------------------------
    t.log.info('B. a listener shaped as the main port');
    // -----------------------------------------------------------------------
    httpsListener = https.createServer(
      Object.assign(tlsServer.clientAuthOptions('optional'),
                    tlsServer.clientTruststoreOptions(),
                    { key: SERVER.key, cert: SERVER.cert }),
      function (req, res) {
        res.end(verdictLine(req.socket));
      });
    await new Promise(function (ok) {
      httpsListener.listen(0, '127.0.0.1', ok);
    });
    tlsServer.trustClientCertificatesOn(httpsListener, 'issue-3070 main',
                                        certificateOf);
    tlsServer.observeConnectionsOn(httpsListener, 'issue-3070 main');
    before = new Set(tlsServer.truststore.list().anchors.map(
      function (one) {
        return one.fingerprint256;
      }));
    const added = tlsServer.truststore.add(root.cert + ecRoot.cert,
                                           { strict: true });
    t.equal(added.added, 2, 'the two test Roots are anchors');

    const cases = [
      ['the SHA-256 control', control, false],
      ['a leaf signed over SHA-224', sha224, true],
      ['a leaf signed over SHA3-224', sha3, true],
      ['a leaf signed RSASSA-PSS over SHA-224', pss, true],
      ['a leaf signed ecdsa-with-SHA224', ecdsa224, true],
      ['a SHA-256 leaf under an Intermediate signed over SHA-224', chained,
       true]
    ];
    config.setOverride('global.mode', 'development');
    for (const [what, material] of cases) {
      const seen = await overHttps(httpsListener, material);
      t.equal(seen.line, 'verified', 'development, the main port: ' + what +
              ' verifies, as it always did (' + seen.error + ')');
    }
    config.setOverride('global.mode', 'product');
    for (const [what, material, weak] of cases) {
      const seen = await overHttps(httpsListener, material);
      if (weak) {
        t.equal(seen.line, 'unverified', 'product, the main port: ' + what +
                ' is unverified (' + seen.error + ')');
        t.check(seen.error.indexOf('ERR_STS_WEAK_SIGNATURE') === 0,
                'and the reason names the weak signature', seen.error);
      } else {
        t.equal(seen.line, 'verified', 'product, the main port: ' + what +
                ' still verifies (' + seen.error + ')');
      }
    }
    const depth = await overHttps(httpsListener, chained);
    t.check(depth.error.indexOf('depth 1') > 0 &&
            depth.error.indexOf('SHA-224') > 0,
            'the Intermediate is named by its depth and its hash',
            depth.error);

    // -----------------------------------------------------------------------
    t.log.info('C. a raw TLS listener shaped as LDAPS, and a resumption');
    // -----------------------------------------------------------------------
    // 636 asks for no certificate by default (#418); SASL EXTERNAL's
    // posture, asked for and not required, is the one that reads one.
    const asked = config.setOverride(
      'ldap.ldapsDisableOptionalClientCertificate', false);
    t.check(!asked || asked.ok !== false, 'LDAPS is told to ask for a ' +
            'client certificate', JSON.stringify(asked));
    tlsListener = tls.createServer(
      Object.assign(tlsServer.clientAuthOptions('optional'),
                    tlsServer.clientTruststoreOptions(),
                    { key: SERVER.key, cert: SERVER.cert }),
      function (socket) {
        socket.end(verdictLine(socket));
      });
    await new Promise(function (ok) {
      tlsListener.listen(0, '127.0.0.1', ok);
    });
    tlsServer.trustClientCertificatesOn(tlsListener, 'issue-3070 ldaps',
                                        certificateOf, { kind: 'ldaps' });
    const controlTls = await overTls(tlsListener, control);
    t.equal(controlTls.line, 'verified', 'product, the LDAPS shape: the ' +
            'SHA-256 control verifies (' + controlTls.error + ')');
    const weakTls = await overTls(tlsListener, sha224);
    t.equal(weakTls.line, 'unverified', 'product, the LDAPS shape: a leaf ' +
            'signed over SHA-224 is unverified (' + weakTls.error + ')');
    const full = await overTls(tlsListener, chained);
    t.equal(full.line, 'unverified', 'product, the LDAPS shape: the SHA-224 ' +
            'Intermediate makes the chain unverified (' + full.error + ')');
    t.check(!!full.session, 'the client was given a session to resume');
    const again = await overTls(tlsListener, chained, full.session);
    t.check(again.resumed, 'the second connection resumed the first\'s ' +
            'session, so the server was handed the leaf alone');
    t.equal(again.line, 'unverified', 'and the resumed session is still ' +
            'unverified (' + again.error + ')');
    config.setOverride('global.mode', 'development');
    const devTls = await overTls(tlsListener, sha224);
    t.equal(devTls.line, 'verified', 'development, the LDAPS shape: a leaf ' +
            'signed over SHA-224 verifies (' + devTls.error + ')');

    // -----------------------------------------------------------------------
    t.log.info('D. the SPIRE Server API\'s verifier');
    // -----------------------------------------------------------------------
    const { SpiffeAuth } = require('../spiffe/spiffe_auth');
    const spiffeAuth = new SpiffeAuth(SpiffeAuth.defaultDeps());
    const id = 'spiffe://example.org/ns/t/sa/weak-hash';
    // The verdict for one certificate. What follows the hash check reads the
    // SPIFFE authority, so a throw there is answered as its message: it is
    // not the hash refusal either way, which is all C asks of it.
    const svidVerdict = function (pem) {
      log.debug("Entering svidVerdict().");
      try {
        const verdict = spiffeAuth.verifyPresentedCertificate(
          { raw: new crypto.X509Certificate(pem).raw }, id);
        log.debug("Leaving svidVerdict().");
        return verdict;
      } catch (e) {
        log.debug("Caught in svidVerdict(): " + ((e && e.message) || e));
        log.debug("Leaving svidVerdict(). Threw.");
        return { ok: false, errorCode: '', reason: String(e && e.message) };
      }
    };
    config.setOverride('global.mode', 'product');
    const refused = svidVerdict(sha224.cert);
    t.check(!refused.ok && refused.errorCode === 'STS-SPIFFE-0160',
            'product: an SVID signed over SHA-224 is refused, STS-SPIFFE-0160',
            JSON.stringify(refused));
    const controlSvid = svidVerdict(control.cert);
    t.check(controlSvid.errorCode !== 'STS-SPIFFE-0160',
            'product: a SHA-256 one is not refused for its hash',
            JSON.stringify(controlSvid));
    config.setOverride('global.mode', 'development');
    const devSvid = svidVerdict(sha224.cert);
    t.check(devSvid.errorCode !== 'STS-SPIFFE-0160',
            'development: the SHA-224 SVID is not refused for its hash ' +
            '(it is refused later, by an authority that did not issue it)',
            JSON.stringify(devSvid));

    // -----------------------------------------------------------------------
    t.log.info('E. an RFC 9440 forwarded certificate');
    // -----------------------------------------------------------------------
    const forwarded = require('../common/forwarded_client_certificate');
    const fcc = new forwarded.ForwardedClientCertificate(
      forwarded.ForwardedClientCertificate.defaultDeps());
    const der = function (pem) {
      log.debug("Entering der().");
      log.debug("Leaving der().");
      return new crypto.X509Certificate(pem).raw;
    };
    config.setOverride('global.mode', 'product');
    t.check(/SHA-224/.test(fcc.weakHashProblem({ leaf: der(sha224.cert),
                                                 chain: [] })),
            'product: a forwarded SHA-224 leaf is refused, by name');
    t.check(/depth 1.*SHA-224/.test(fcc.weakHashProblem({
      leaf: der(underWeak.cert), chain: [der(weakIntermediate.cert)] })),
            'product: a forwarded SHA-224 Intermediate is refused');
    t.equal(fcc.weakHashProblem({ leaf: der(control.cert),
                                  chain: [der(root.cert)] }), '',
            'product: the SHA-256 control and its Root are not');
    const weakRoot = issue(scratch, ext, 'weakroot', null, 'sha224', 'ca');
    t.equal(fcc.weakHashProblem({ leaf: der(control.cert),
                                  chain: [der(weakRoot.cert)] }), '',
            'a self-issued certificate above the leaf is an anchor, whose ' +
            'own signature is not asked');
    const verdict = await fcc.verify({ leaf: der(sha224.cert), chain: [] });
    t.check(!verdict.ok && /SHA-224/.test(String(verdict.why)),
            'product: verify() refuses it for its hash, before a path is ' +
            'built', JSON.stringify(verdict));
    config.setOverride('global.mode', 'development');
    t.equal(fcc.weakHashProblem({ leaf: der(sha224.cert), chain: [] }), '',
            'development: the hash is not what refuses it');

    // -----------------------------------------------------------------------
    t.log.info('F. tls.acceptSha224ClientCertificates admits them in ' +
               'product, each said once (#3081)');
    // -----------------------------------------------------------------------
    // crypto.js's logger writes to standard output, so the warning is read
    // there while this section runs.
    const said = [];
    const write = process.stdout.write;
    process.stdout.write = function (chunk) {
      if (String(chunk).indexOf('STS-TLS-0105') >= 0) {
        said.push(String(chunk));
      }
      return write.apply(process.stdout, arguments);
    };
    const fingerprint = function (pem) {
      log.debug("Entering fingerprint().");
      log.debug("Leaving fingerprint().");
      return crypto.createHash('sha256')
        .update(new crypto.X509Certificate(pem).raw).digest('hex');
    };
    const saidOf = function (pem) {
      log.debug("Entering saidOf().");
      const hex = fingerprint(pem);
      log.debug("Leaving saidOf().");
      return said.filter(function (line) {
        return line.indexOf(hex) >= 0;
      }).length;
    };
    try {
      config.setOverride('global.mode', 'product');
      t.equal(config.value('tls.acceptSha224ClientCertificates'), false,
              'the setting is off by default');
      const turned = config.setOverride('tls.acceptSha224ClientCertificates',
                                        true);
      t.check(!turned || turned.ok !== false, 'the setting is turned on',
              JSON.stringify(turned));
      for (const [what, material] of cases) {
        const seen = await overHttps(httpsListener, material);
        t.equal(seen.line, 'verified', 'product with the setting on, the ' +
                'main port: ' + what + ' verifies (' + seen.error + ')');
      }
      const onTls = await overTls(tlsListener, chained);
      t.equal(onTls.line, 'verified', 'product with the setting on, the ' +
              'LDAPS shape: the SHA-224 Intermediate chain verifies (' +
              onTls.error + ')');
      t.equal(saidOf(sha224.cert), 1, 'the SHA-224 leaf is logged as weak, ' +
              'STS-TLS-0105, once');
      t.equal(saidOf(weakIntermediate.cert), 1, 'the SHA-224 Intermediate ' +
              'is logged once, though two listeners accepted it');
      t.equal(saidOf(sha3.cert) + saidOf(pss.cert) + saidOf(ecdsa224.cert),
              3, 'and the SHA3-224, RSASSA-PSS and ECDSA leaves once each');
      t.equal(saidOf(control.cert), 0, 'the SHA-256 control is not');
      await overHttps(httpsListener, sha224);
      t.equal(saidOf(sha224.cert), 1, 'a second connection with the same ' +
              'certificate adds no line');
      const onSvid = svidVerdict(sha224.cert);
      t.check(onSvid.errorCode !== 'STS-SPIFFE-0160', 'product with the ' +
              'setting on: the SPIRE Server API does not refuse the SHA-224 ' +
              'SVID for its hash', JSON.stringify(onSvid));
      t.equal(fcc.weakHashProblem({ leaf: der(underWeak.cert),
                                    chain: [der(weakIntermediate.cert)] }),
              '', 'product with the setting on: a forwarded SHA-224 ' +
              'Intermediate is not refused for its hash');
      config.clearOverride('tls.acceptSha224ClientCertificates');
      const offAgain = await overHttps(httpsListener, sha224);
      t.equal(offAgain.line, 'unverified', 'turned off again, the SHA-224 ' +
              'leaf is unverified at once (' + offAgain.error + ')');
      t.check(/SHA-224/.test(fcc.weakHashProblem({ leaf: der(sha224.cert),
                                                   chain: [] })),
              'and a forwarded one is refused again');
    } finally {
      process.stdout.write = write;
    }
  } finally {
    config.clearOverride('global.mode');
    config.clearOverride('tls.acceptSha224ClientCertificates');
    config.clearOverride('ldap.ldapsDisableOptionalClientCertificate');
    if (before) {
      tlsServer.truststore.list().anchors.forEach(function (one) {
        if (!before.has(one.fingerprint256)) {
          tlsServer.truststore.remove(one.fingerprint256);
        }
      });
    }
    for (const listener of [httpsListener, tlsListener]) {
      if (listener) {
        tlsServer.forgetListener(listener);
        await stopListener(listener);
      }
    }
    fs.rmSync(scratch, { recursive: true, force: true });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'tls_weak_hash_client_chain',
  describe: 'a TLS client certificate chain signed over SHA-224 or ' +
            'SHA3-224 is unverified in product and verified in ' +
            'development, on the main port\'s shape and LDAPS\', resumed ' +
            'or not, and refused by the SPIRE Server API and a forwarded ' +
            'certificate in product (#3070), unless ' +
            'tls.acceptSha224ClientCertificates admits them, logged once ' +
            '(#3081)',
  run: run
};
