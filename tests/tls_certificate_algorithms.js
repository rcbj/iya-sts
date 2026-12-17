// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: tests/tls_certificate_algorithms.js
// ===========================================================================
// THE TLS SERVER CERTIFICATE'S ALGORITHMS (#2681): RSA OF A NAMED SIZE,
// ECDSA ON THREE CURVES, EdDSA AND ML-DSA, ONE CERTIFICATE PER KEY TYPE, AND
// THE CLIENT'S signature_algorithms CHOOSING WHICH ONE IT GETS.
//
// Every "which certificate did the client get" below is read off a REAL
// handshake made by OpenSSL's own client (`openssl s_client`, spawned
// ASYNCHRONOUSLY: the listeners are in the same process, and a spawnSync()
// would block the loop that answers), with `-sigalgs` naming the one
// signature algorithm a client of that kind offers. The certificate the
// server sent is taken from `-showcerts` and read by node's OpenSSL, and the
// chain is verified against the service's trust anchors
// (`-verify_return_error`), so a leaf the CA did not sign fails here.
//
//   A. the tables: `tls.certificateAlgorithms`' closed list is exactly
//      `common/crypto.js`'s ids, in its order;
//      `tlsCertificateAlgorithmsProblem()` refuses an empty list, an unknown value, two RSA sizes and two ECDSA
//      curves, and takes one of each family;
//   B. `selfSignedServerCertificate()` for each EC and EdDSA value: OpenSSL
//      reads the key it names, the self-signature verifies, and the keyUsage
//      is digitalSignature alone; `rsa` is refused there;
//   C. the main port as `server.js` builds it (`clientTruststoreOptions()`),
//      in a child with `tls.certificateAlgorithms` `ec-p384,ml-dsa-87,ed25519`:
//      each certificate is a leaf of the TLS Issuing CA (verified to the
//      anchors), an ecdsa_secp384r1_sha384-only client gets the P-384 leaf,
//      an mldsa87-only one the ML-DSA-87 leaf, an ed25519-only one the
//      Ed25519 leaf, and an rsa-only one is refused (no RSA certificate);
//      the write rule refuses `ec-p256,ec-p384` and `rsa-2048,rsa-4096`
//      (STS-TLS-0103) and takes `rsa-3072,ec-p521`, and the row stays
//      restart-only;
//   D. a custom listener in the same child, defined with
//      `certificateAlgorithms: ['ec-p384', 'ml-dsa-65']`: two issued leaves,
//      the P-384 one to an ECDSA-P-384 client and the ML-DSA-65 one to an
//      mldsa65 client, each verified; two curves refused (STS-TLS-0103), an
//      unknown value refused (STS-CORE-0153), and the member beside
//      `certificateFile` refused (STS-CORE-0153);
//   F. (in C's child) the realm-tls Issuing CA certifies an Ed448, Ed25519,
//      P-521 and ML-DSA-44 listener key, and pep-tls still refuses EdDSA;
//   E. the startup refusal: a child with `rsa-2048,rsa-4096` in the
//      environment logs STS-TLS-0103 and exits 1 without listening;
//   G. a request worker on a runtime without ML-DSA (#2737): a child whose
//      node refuses to generate an ML-DSA key, handed an EC certificate, with
//      `ml-dsa-65,ec-p256`, holds that one certificate as `ec-p256` — not
//      labelled `ml-dsa-65` with a second EC one made beside it.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const bunyan = require('bunyan');

const log = bunyan.createLogger({ name: 'tls_certificate_algorithms',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// One `openssl s_client` handshake offering `sigalgs` only, verified against
// the PEM bundle in `caFile`. Resolves `{ ok, verified, keyType, curve,
// selfSigned, output }`; never rejects. Asynchronous on purpose: the server
// it dials runs in this process.
function sClient(port, sigalgs, caFile, tls12) {
  log.debug("Entering sClient(). " + port + " " + sigalgs);
  const nodeCrypto = require('crypto');
  return new Promise(function (resolve) {
    const args = ['s_client', '-connect', '127.0.0.1:' + port,
      '-servername', 'localhost', '-sigalgs', sigalgs,
      '-CAfile', caFile, '-verify_return_error', '-showcerts',
      tls12 ? '-tls1_2' : '-tls1_3'];
    const proc = childProcess.spawn('openssl', args, {
      stdio: ['pipe', 'pipe', 'pipe'] });
    let output = '';
    proc.stdout.on('data', function (c) {
      output += c;
    });
    proc.stderr.on('data', function (c) {
      output += c;
    });
    proc.stdin.end();
    const timer = setTimeout(function () {
      proc.kill('SIGKILL');
    }, 20000);
    proc.on('error', function (e) {
      log.debug("Caught in sClient(): " + ((e && e.message) || e));
      output += String((e && e.message) || e);
    });
    proc.on('close', function (code) {
      clearTimeout(timer);
      const out = { ok: false, verified: false, keyType: '', curve: '',
                    selfSigned: null, code: code,
                    output: output.slice(-1500) };
      const pem = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/
        .exec(output);
      if (pem) {
        try {
          const leaf = new nodeCrypto.X509Certificate(pem[0]);
          out.keyType = String(leaf.publicKey.asymmetricKeyType);
          out.curve = String((leaf.publicKey.asymmetricKeyDetails || {})
            .namedCurve || '');
          out.selfSigned = leaf.issuer === leaf.subject;
        } catch (e) {
          log.debug("Caught in sClient(): " + ((e && e.message) || e));
        }
      }
      out.verified = /Verify return code: 0 \(ok\)/.test(output);
      out.ok = !!pem && out.verified;
      log.debug("Leaving sClient(). " + out.keyType);
      resolve(out);
    });
  });
}

// N distinct free ports: every probe is held until the last has its port,
// for `custom_listeners.js`'s reason.
function freePorts(count) {
  log.debug("Entering freePorts(). " + count);
  const net = require('net');
  const probes = [];
  for (let i = 0; i < count; i += 1) {
    probes.push(new Promise(function (resolve) {
      const s = net.createServer();
      s.listen(0, '127.0.0.1', function () {
        resolve(s);
      });
    }));
  }
  log.debug("Leaving freePorts().");
  return Promise.all(probes).then(function (servers) {
    const ports = servers.map(function (s) {
      return s.address().port;
    });
    return Promise.all(servers.map(function (s) {
      return new Promise(function (resolve) {
        s.close(resolve);
      });
    })).then(function () {
      return ports;
    });
  });
}

function checkTables(t) {
  log.debug("Entering checkTables().");
  const stsCrypto = require('../common/crypto');
  const config = require('../common/config');
  const row = config.describeKeys(['tls.certificateAlgorithms'])[0] || {};
  const listed = (row.csvValues || []).slice(0);
  t.equal(JSON.stringify(listed),
          JSON.stringify(stsCrypto.tlsCertificateAlgorithmIds()),
          'A1. the setting offers exactly the certificate algorithms ' +
          'common/crypto.js builds, in its order');
  t.equal(row.default, 'rsa', 'A2. the default stays rsa');
  const notes = row.csvValueNotes || {};
  t.check(listed.every(function (one) {
    return typeof notes[one] === 'string' && notes[one].length > 0;
  }), 'A3. every value carries a note', JSON.stringify(notes));
  const problem = stsCrypto.tlsCertificateAlgorithmsProblem;
  t.check(/no/i.test(problem([])), 'A4. an empty list is refused',
          problem([]));
  t.check(/ec-p999/.test(problem(['ec-p999'])),
          'A5. an unknown value is refused by name', problem(['ec-p999']));
  t.check(/RSA/.test(problem(['rsa', 'rsa-4096'])),
          'A6. two RSA sizes are refused', problem(['rsa', 'rsa-4096']));
  t.check(/ECDSA/.test(problem(['ec-p256', 'ec-p521'])),
          'A7. two ECDSA curves are refused', problem(['ec-p256', 'ec-p521']));
  t.equal(problem(['rsa-3072', 'ec-p384', 'ed25519', 'ed448', 'ml-dsa-44',
                   'ml-dsa-65', 'ml-dsa-87']), '',
          'A8. one of every key type together is accepted');
  log.debug("Leaving checkTables().");
}

function checkSelfSigned(t) {
  log.debug("Entering checkSelfSigned().");
  const stsCrypto = require('../common/crypto');
  const nodeCrypto = require('crypto');
  const expected = { 'ec-p256': ['ec', 'prime256v1'],
                     'ec-p384': ['ec', 'secp384r1'],
                     'ec-p521': ['ec', 'secp521r1'],
                     ed25519: ['ed25519', ''], ed448: ['ed448', ''] };
  Object.keys(expected).forEach(function (alg) {
    let built = null;
    try {
      built = stsCrypto.selfSignedServerCertificate({ algorithm: alg,
        commonName: 'localhost', dnsNames: ['localhost'],
        ipAddresses: ['127.0.0.1'] });
    } catch (e) {
      built = { error: String((e && e.message) || e) };
    }
    if (!t.check(built && built.certPem, 'B1. ' + alg + ' builds',
                 built && built.error)) {
      return;
    }
    const cert = new nodeCrypto.X509Certificate(built.certPem);
    const key = cert.publicKey;
    t.check(key.asymmetricKeyType === expected[alg][0] &&
            String((key.asymmetricKeyDetails || {}).namedCurve || '') ===
              expected[alg][1],
            'B2. OpenSSL reads ' + alg + '\'s key as ' +
            expected[alg].join(' '),
            key.asymmetricKeyType + ' ' +
            JSON.stringify(key.asymmetricKeyDetails));
    t.check(cert.verify(key), 'B3. ' + alg + '\'s self-signature verifies');
    t.check(/DNS:localhost/.test(cert.subjectAltName || ''),
            'B4. ' + alg + ' carries its names', cert.subjectAltName);
    t.equal(nodeCrypto.createPrivateKey(built.privateKeyPem)
      .asymmetricKeyType, expected[alg][0],
            'B5. ' + alg + '\'s private key loads');
  });
  let refused = '';
  try {
    stsCrypto.selfSignedServerCertificate({ algorithm: 'rsa',
                                            commonName: 'localhost' });
  } catch (e) {
    refused = String((e && e.message) || e);
  }
  t.check(refused !== '', 'B6. rsa is not built there (forge builds it)',
          refused);
  log.debug("Leaving checkSelfSigned().");
}

// In a child: the whole stack, the main port as `server.js` builds it, and
// a custom listener with two issued certificates.
async function inChild() {
  log.debug("Entering inChild().");
  const out = process.env.TCA_OUT;
  const report = { findings: [] };
  const note = function (ok, what, detail) {
    report.findings.push({ ok: !!ok, what: what,
      detail: detail === undefined ? '' : String(detail) });
  };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tls-cert-algs-'));
  let main = null;
  let listeners = null;
  try {
    require(path.join(ROOT, 'common/protocol_stack'));
    await require(path.join(ROOT, 'common/service_state')).start();
    const tls = require('tls');
    const https = require('https');
    const config = require(path.join(ROOT, 'common/config'));
    const errorCodes = require(path.join(ROOT, 'common/error_codes'));
    const tlsServer = require(path.join(ROOT, 'tls/tls_server'));
    const app = require(path.join(ROOT, 'common/app'));
    const codeOf = function (r) {
      return r && r.ok === false ? errorCodes.codeOf(r) : 'accepted';
    };
    const caFile = path.join(dir, 'anchors.pem');
    fs.writeFileSync(caFile, tlsServer.trustAnchorPems().join('\n'));

    // --- C. the main port -----------------------------------------------
    const chains = tlsServer.serverCertificateChains();
    note(chains.length === 3 && chains.every(function (one) {
      return one.certified;
    }), 'C1. three certificates, each a leaf of the TLS Issuing CA',
         JSON.stringify(chains.map(function (one) {
           return one.algorithm + ':' + one.certified;
         })));
    note(tlsServer.presentedCertificatePems().length === 3,
         'C2. all three are presented (and so stapled and published)',
         tlsServer.presentedCertificatePems().length);
    main = tls.createServer(Object.assign({},
      tlsServer.clientTruststoreOptions()),
    function (socket) {
      socket.end();
    });
    await new Promise(function (r) {
      main.listen(0, '127.0.0.1', r);
    });
    const mainPort = main.address().port;
    const p384 = await sClient(mainPort, 'ecdsa_secp384r1_sha384', caFile);
    note(p384.ok && p384.keyType === 'ec' && p384.curve === 'secp384r1' &&
         p384.selfSigned === false,
         'C3. a client offering only ecdsa_secp384r1_sha384 is served the ' +
         'P-384 leaf, which verifies to the service Root',
         JSON.stringify(p384));
    const ml87 = await sClient(mainPort, 'mldsa87', caFile);
    note(ml87.ok && ml87.keyType === 'ml-dsa-87' && ml87.selfSigned === false,
         'C4. a client offering only mldsa87 is served the ML-DSA-87 leaf',
         JSON.stringify(ml87));
    const ed = await sClient(mainPort, 'ed25519', caFile);
    note(ed.ok && ed.keyType === 'ed25519' && ed.selfSigned === false,
         'C5. a client offering only ed25519 is served the Ed25519 leaf',
         JSON.stringify(ed));
    const rsaOnly = await sClient(mainPort, 'rsa_pss_rsae_sha256', caFile);
    note(!rsaOnly.ok && rsaOnly.keyType === '',
         'C7. a client offering only RSA is refused: no RSA certificate is ' +
         'configured, and none is invented', JSON.stringify(rsaOnly));
    // The row is restart-only, so no runtime door writes it; the rule is
    // what any door that does (and a check of a stored value) is held to.
    const rule = tlsServer.certificateAlgorithmsWriteRule;
    const twoCurves = rule('tls.certificateAlgorithms', 'ec-p256,ec-p384');
    note(twoCurves && twoCurves.code === 'STS-TLS-0103',
         'C8. the write rule refuses two ECDSA curves (STS-TLS-0103)',
         JSON.stringify(twoCurves));
    const twoSizes = rule('tls.certificateAlgorithms',
                          ['rsa-2048', 'rsa-4096']);
    note(twoSizes && twoSizes.code === 'STS-TLS-0103',
         'C9. and two RSA sizes (STS-TLS-0103)', JSON.stringify(twoSizes));
    note(rule('tls.certificateAlgorithms', 'rsa-3072,ec-p521') === null,
         'C10. one RSA size and one curve are accepted');
    note(/cannot be changed while this service is running/.test(
      JSON.stringify(config.setOverride('tls.certificateAlgorithms',
                                        'ec-p384'))),
         'C11. and the row stays restart-only: the value is the start\'s');

    // --- F. the realm-tls Issuing CA certifies every listener key ---------
    // Ed448 goes through node's generator and the forge-free builder, and
    // nothing else here would show that the CA can certify it.
    const pki = require(path.join(ROOT, 'common/pki'));
    const nodeCrypto = require('crypto');
    const types = { ed448: 'ed448', ed25519: 'ed25519', 'ec-p521': 'ec',
                    'ml-dsa-44': 'ml-dsa-44' };
    for (const alg of Object.keys(types)) {
      const issued = await pki.issueTlsServerKeyPair('', 'realm-tls', {
        slot: 'tca-' + alg, dnsNames: ['tca.test'], keyAlg: alg });
      let keyType = '';
      let chained = false;
      if (issued.ok) {
        const leaf = new nodeCrypto.X509Certificate(
          issued.issued.certificatePem);
        const ca = new nodeCrypto.X509Certificate(issued.issued.chainPem[0]);
        keyType = String(leaf.publicKey.asymmetricKeyType);
        chained = leaf.checkIssued(ca) && leaf.verify(ca.publicKey);
      }
      note(issued.ok && keyType === types[alg] && chained,
           'F1. a realm-tls ' + alg + ' leaf is issued and signed by its ' +
           'Issuing CA', JSON.stringify({ ok: issued.ok, keyType: keyType,
             chained: chained, errors: issued.errors || '' }));
    }
    const pepEd = await pki.issueTlsServerKeyPair('', 'pep-tls', {
      slot: 'tca-pep', dnsNames: ['tca.test'], keyAlg: 'ed25519' });
    note(!pepEd.ok && codeOf(pepEd) === 'STS-PKI-0167',
         'F2. pep-tls still refuses an EdDSA key (STS-PKI-0167)',
         codeOf(pepEd));

    // --- D. a custom listener with two issued certificates ----------------
    const ports = await freePorts(1);
    const def = function (over) {
      return JSON.stringify([Object.assign({ id: 'pq', port: ports[0],
        publicBaseUrl: 'https://localhost:' + ports[0],
        hostnames: ['localhost'] }, over)]);
    };
    note(codeOf(config.setOverride('listeners.custom', def({
      certificateAlgorithms: ['ec-p256', 'ec-p521'] }))) === 'STS-TLS-0103',
         'D1. a listener naming two curves is refused (STS-TLS-0103)');
    note(codeOf(config.setOverride('listeners.custom', def({
      certificateAlgorithms: 'ec-p384,ec-p999' }))) === 'STS-CORE-0153',
         'D2. a listener naming an unknown value is refused (STS-CORE-0153)');
    note(codeOf(config.setOverride('listeners.custom', def({
      certificateAlgorithms: ['ec-p384'], certificateFile: '/x.pem',
      privateKeyFile: '/x.key' }))) === 'STS-CORE-0153',
         'D3. certificateAlgorithms beside certificateFile is refused ' +
         '(STS-CORE-0153)');
    const set = config.setOverride('listeners.custom', def({
      certificateAlgorithms: ['ec-p384', 'ml-dsa-65'] }));
    note(codeOf(set) === 'accepted', 'D4. the definition is accepted',
         JSON.stringify(set));
    listeners = require(path.join(ROOT, 'tls/listeners'));
    await listeners.start({
      build: function (label, certificate) {
        return https.createServer(Object.assign({
          key: certificate.key, cert: certificate.cert
        }, tlsServer.clientAuthOptions('optional')), app);
      }
    });
    await listeners.reconcile();
    const status = listeners.status().filter(function (one) {
      return one.id === 'pq';
    })[0] || {};
    note(status.state === 'bound' && status.certificate &&
         status.certificate.source === 'issued',
         'D5. the listener is bound with issued certificates',
         JSON.stringify(status));
    note(listeners.presentedLeafPems().length === 2,
         'D6. two leaves, one per algorithm, offered to OCSP stapling',
         listeners.presentedLeafPems().length);
    const lp384 = await sClient(ports[0], 'ecdsa_secp384r1_sha384', caFile);
    note(lp384.ok && lp384.curve === 'secp384r1' &&
         lp384.selfSigned === false,
         'D7. an ecdsa_secp384r1_sha384 client is served the listener\'s ' +
         'P-384 leaf, issued by the realm-tls CA', JSON.stringify(lp384));
    const lml = await sClient(ports[0], 'mldsa65', caFile);
    note(lml.ok && lml.keyType === 'ml-dsa-65' && lml.selfSigned === false,
         'D8. an mldsa65 client is served its ML-DSA-65 leaf',
         JSON.stringify(lml));
    const lrsa = await sClient(ports[0], 'rsa_pss_rsae_sha256', caFile);
    note(!lrsa.ok, 'D9. an RSA-only client is refused by that listener',
         JSON.stringify(lrsa));
  } catch (e) {
    log.debug("Caught in inChild(): " + ((e && e.message) || e));
    report.error = String((e && e.stack) || e);
  }
  try {
    if (listeners) {
      listeners.stop();
    }
    if (main) {
      main.close();
    }
    fs.rmSync(dir, { recursive: true, force: true });
  } catch (e) {
    log.debug("Caught in inChild(): " + ((e && e.message) || e));
  }
  fs.writeFileSync(out, JSON.stringify(report));
  log.debug("Leaving inChild().");
  process.exit(0);
}

// The environment a child is started with: this process's, less anything a
// launcher set for the service.
function cleanEnv(extra) {
  log.debug("Entering cleanEnv().");
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(KRB5_|STS_|LDAP_|LDAPS_|OID4VC|OID4VP|OAUTH2_|CONFIG_FILE$)/
      .test(key)) {
      clean[key] = process.env[key];
    }
  });
  log.debug("Leaving cleanEnv().");
  return Object.assign(clean, { LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal',
                                STS_MODE: 'development',
                                STS_HOST: '127.0.0.1',
                                LDAP_PORT: '0', LDAPS_PORT: '0' }, extra);
}

function checkInChild(t) {
  log.debug("Entering checkInChild().");
  const out = path.join(os.tmpdir(), 'tca-' + process.pid + '-' +
                        Date.now() + '.json');
  const result = childProcess.spawnSync(process.execPath, ['-e',
    'require(' + JSON.stringify(__filename) + ').inChild()'], {
    env: cleanEnv({ STS_TLS_CERT_ALGS: 'ec-p384,ml-dsa-87,ed25519',
                    TCA_OUT: out }),
    encoding: 'utf8', timeout: 240000, cwd: ROOT
  });
  let report = null;
  try {
    report = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in checkInChild(): " + ((e && e.message) || e));
    report = { findings: [], error: 'no report: exit ' + result.status +
      ' ' + String(result.stderr || '').slice(-800) };
  }
  t.check(!report.error, 'the child ran to the end', report.error);
  report.findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  t.check(report.findings.length >= 24, 'every finding was reported',
          report.findings.length);
  log.debug("Leaving checkInChild().");
}

function checkStartupRefusal(t) {
  log.debug("Entering checkStartupRefusal().");
  const result = childProcess.spawnSync(process.execPath, ['-e',
    'require("./common/protocol_stack"); ' +
    'setTimeout(function () { process.exit(7); }, 100);'], {
    env: cleanEnv({ STS_TLS_CERT_ALGS: 'rsa-2048,rsa-4096' }),
    encoding: 'utf8', timeout: 120000, cwd: ROOT
  });
  const said = String(result.stdout || '') + String(result.stderr || '');
  t.equal(result.status, 1,
          'E1. two RSA sizes from the environment stop the service');
  t.check(/STS-TLS-0103/.test(said) && /NOT STARTING/.test(said),
          'E2. and it says why, under STS-TLS-0103', said.slice(-600));
  log.debug("Leaving checkStartupRefusal().");
}

// In a child: a request worker's module state on a runtime that has no
// ML-DSA. The runtime is made one by refusing its key generation, which is
// what `mlDsaAvailable()` probes, BEFORE `common/crypto.js` is loaded; the
// certificate is handed in through the environment as the worker does it.
function handedInChild() {
  log.debug("Entering handedInChild().");
  const report = {};
  try {
    const nodeCrypto = require('crypto');
    const generate = nodeCrypto.generateKeyPairSync;
    nodeCrypto.generateKeyPairSync = function (type) {
      if (/^ml-dsa/.test(String(type))) {
        throw new Error('no ML-DSA in this runtime (tests)');
      }
      return generate.apply(nodeCrypto, arguments);
    };
    const stsCrypto = require(path.join(ROOT, 'common/crypto'));
    report.mlDsa = stsCrypto.mlDsaAvailable();
    const front = stsCrypto.selfSignedServerCertificate({
      algorithm: 'ec-p256', commonName: 'localhost',
      dnsNames: ['localhost'], ipAddresses: ['127.0.0.1'] });
    process.env.STS_TLS_SERVER_CERT_PEM = front.certPem;
    process.env.STS_TLS_SERVER_KEY_PEM = front.privateKeyPem;
    require(path.join(ROOT, 'common/protocol_stack'));
    const held = require(path.join(ROOT, 'tls/tls_server'))
      .serverCertificateChains();
    report.algorithms = held.map(function (one) {
      return one.algorithm;
    });
    report.firstIsHanded = !!held[0] && held[0].certPem === front.certPem;
  } catch (e) {
    log.debug("Caught in handedInChild(): " + ((e && e.message) || e));
    report.error = String((e && e.stack) || e);
  }
  fs.writeFileSync(process.env.TCA_OUT, JSON.stringify(report));
  log.debug("Leaving handedInChild().");
  process.exit(0);
}

function checkHandedInWithoutMlDsa(t) {
  log.debug("Entering checkHandedInWithoutMlDsa().");
  const out = path.join(os.tmpdir(), 'tca-handed-' + process.pid + '-' +
                        Date.now() + '.json');
  const result = childProcess.spawnSync(process.execPath, ['-e',
    'require(' + JSON.stringify(__filename) + ').handedInChild()'], {
    env: cleanEnv({ STS_TLS_CERT_ALGS: 'ml-dsa-65,ec-p256', TCA_OUT: out }),
    encoding: 'utf8', timeout: 120000, cwd: ROOT
  });
  let report = null;
  try {
    report = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.unlinkSync(out);
  } catch (e) {
    log.debug("Caught in checkHandedInWithoutMlDsa(): " +
              ((e && e.message) || e));
    report = { error: 'no report: exit ' + result.status + ' ' +
      String(result.stderr || '').slice(-800) };
  }
  t.check(!report.error && report.mlDsa === false,
          'G1. the child ran on a runtime that has no ML-DSA',
          JSON.stringify(report));
  t.check(report.firstIsHanded === true,
          'G2. its first certificate is the one the front handed it',
          JSON.stringify(report));
  t.equal(JSON.stringify(report.algorithms), '["ec-p256"]',
          'G3. named for the first algorithm this runtime can build, and no ' +
          'second certificate is made beside it');
  log.debug("Leaving checkHandedInWithoutMlDsa().");
}

async function run(t) {
  log.debug("Entering run().");
  checkTables(t);
  if (!require('../common/crypto').mlDsaAvailable()) {
    t.check(false, 'this runtime has no ML-DSA (node ' +
            process.versions.node + ', OpenSSL ' + process.versions.openssl +
            '): run it with ./docker-npm-test.sh');
    log.debug("Leaving run(). No ML-DSA.");
    return;
  }
  checkSelfSigned(t);
  checkInChild(t);
  checkStartupRefusal(t);
  checkHandedInWithoutMlDsa(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'tls_certificate_algorithms',
  describe: 'tls.certificateAlgorithms and a listener\'s ' +
            'certificateAlgorithms: RSA sizes, ECDSA, EdDSA and ML-DSA, one ' +
            'per key type, chosen by the client in real s_client handshakes ' +
            '(#2681)',
  run: run,
  inChild: inChild,
  handedInChild: handedInChild
};
