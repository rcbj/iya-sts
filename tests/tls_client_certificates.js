// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tls_client_certificates.js
//
// ===========================================================================
// A PERSON'S TLS CLIENT CERTIFICATE, AND THE GATE THAT MAKES TRUSTING THE
// SERVICE ROOT SAFE (2026-09-13).
//
// `/portal/signing-key` issues a TLS client certificate from the realm's
// `tls-client` Issuing CA, and the main port's client truststore holds the
// service Root so that it verifies. `common/tls_client_certificates.js` is what
// stops that Root from turning EVERY key pair this service issued into a
// sign-in. What is here is what no request to the portal can show on its own:
//
//   A. THE CERTIFICATE: clientAuth, the person's CN and urn:sts:person: name,
//      the rfc822Name, issued by THIS realm's TLS Client Issuing CA, the key
//      the certificate's, and the refusals (key algorithm, label, the cap).
//   B. THE FILES: a PKCS#12 OpenSSL opens with the password and whose leaf is
//      the certificate, and an encrypted PEM key that opens with the same
//      password and holds the certificate's key.
//   C. THE GATE, in process: a TLS client leaf is an identity in its realm; an
//      RFC 7523 person key pair — same Root, same realm, same person — is not;
//      an unverified chain is not this module's business; another realm's
//      certificate is refused at a main-port door; `mtls.peerVerified()` says
//      the same thing.
//   D. THE DOOR, over a real handshake: the Root is in the client truststore;
//      `GET /tls/sign-in` signs the TLS client certificate's holder in, IN ITS
//      REALM; the assertion key pair starts no session there and says why; a
//      revocation by somebody else is refused and one by the holder stops the
//      certificate signing anybody in.
//
// **SECTION D WAS THE 8443 AND 9443 LISTENERS UNTIL 2026-09-16, AND THEY ARE
// GONE.** It dialled `/tls/whoami` on each and asserted 9443's sign-in, its
// 403 for an assertion key pair, and 8443's 200-with-no-session. What replaced
// both is one route on the MAIN port — `GET /tls/sign-in`, running the same
// `startCertificateSession()` — so the same four claims are made against it.
// **What is not made any more is the HANDSHAKE REFUSAL**: 9443 required a
// client certificate that verified before any code here ran, and the main port
// asks for one and requires none because it carries every other protocol. A
// certificate that does not verify is refused where it is USED, which is what
// the rest of this file asserts. The 403 status is gone with it — the route
// answers 200 and says `signedIn: false`, which is a report rather than a
// refusal, so the assertions are about the SESSION and never about the status.
//
// THE CHILD BUILDS ITS OWN HTTPS LISTENER over `common/app`, the way
// `tests/rfc8705_mtls.js` section 3 does, because this module has no listener
// of its own any more: `clientAuthOptions('optional')` over
// `clientTruststoreOptions()`, which is the main port's posture in `server.js`
// — a client certificate asked for and verified by the service after the
// handshake, the listener's own certificate verified by every client.
//
// ALL OF IT RUNS IN ONE CHILD PROCESS, for `tests/revocation_status.js`'s
// reason: the certificate authority, the realm and the revocation register are
// process state another file in `run.js`'s single process would otherwise
// inherit.
//
// MUTATION-TESTED, and the first round is why section C has three fixtures
// that each break ONE rule. Nine mutants: the use-case check, the clientAuth
// check, the CN-equals-SAN check, the realm comparison at a main-port door,
// the Root in the truststore, the realm the session is started in, and the
// identity gate's refusal all go red — but the use-case, clientAuth and CN
// checks SURVIVED at first, because the only refused fixture was an assertion
// key pair failing two rules at once, so deleting either left the other
// refusing it.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const fs = require('fs');
const http2 = require('http2');
const https = require('https');
const nodeCrypto = require('crypto');
const os = require('os');
const path = require('path');
// The run-time CA section D's listener presents a certificate under.
const testCa = require('./protocol/outbound_test_ca');
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');
// That CA's certificate, which every ask below verifies the listener
// against; set when the listener is built.
const LISTENER_CA = { value: '' };
const CHILD_FLAG = 'STS_TLS_CLIENT_CERT_CHILD';
const REALM = 'tlsclient-a';
const PERSON = 'tlsalice';
const PASSWORD = 'correct horse battery';

const log = require('bunyan').createLogger({ name: 'tls_client_certificates',
  level: process.env.LOG_LEVEL || 'info' });

// A recording harness: the child cannot reach the parent's `t`, so it keeps
// every assertion and hands the list back.
function recorder() {
  log.debug("Entering recorder().");
  const rows = [];
  log.debug("Leaving recorder().");
  return {
    rows: rows,
    check: function (ok, what, detail) {
      log.debug("Entering check().");
      rows.push({ ok: !!ok, what: what,
                  detail: detail === undefined ? '' : String(detail) });
      log.debug("Leaving check().");
    }
  };
}

function ask(port, cert, key) {
  log.debug("Entering ask().");
  log.debug("Leaving ask().");
  return new Promise(function (resolve) {
    const req = https.request({ host: '127.0.0.1', port: port,
      path: '/tls/sign-in', method: 'GET', cert: cert, key: key,
      ca: [LISTENER_CA.value], agent: false }, function (res) {
      let text = '';
      res.on('data', function (c) { text += c; });
      res.on('end', function () {
        let body = {};
        try {
          body = JSON.parse(text);
        } catch (e) {
          log.debug("Caught in a callback in ask(): " +
                    ((e && e.message) || e));
          body = { raw: text.slice(0, 300) };
        }
        resolve({ status: res.statusCode, body: body });
      });
    });
    req.on('error', function (e) {
      resolve({ status: 0, body: { error: e.message } });
    });
    req.end();
  });
}

function hasOpenssl() {
  log.debug("Entering hasOpenssl().");
  try {
    childProcess.execFileSync('openssl', ['version'], { stdio: 'pipe' });
    log.debug("Leaving hasOpenssl(). Yes.");
    return true;
  } catch (e) {
    log.debug("Caught in hasOpenssl(): " + ((e && e.message) || e));
    log.debug("Leaving hasOpenssl(). No.");
    return false;
  }
}

// A socket-shaped object for the doors that read one: what
// `revocation_status.fromSocket()` needs, and nothing else.
function fakeSocket(certPem, chainPems, authorized) {
  log.debug("Entering fakeSocket().");
  const der = new nodeCrypto.X509Certificate(certPem).raw;
  log.debug("Leaving fakeSocket().");
  return {
    authorized: authorized,
    getPeerCertificate: function () {
      return { raw: der, subject: { CN: PERSON },
               issuerChain: (chainPems || []).map(function (pem) {
                 return new nodeCrypto.X509Certificate(pem).raw
                   .toString('base64');
               }) };
    }
  };
}

// The same question over HTTP/2 (#407): one session per ask, so each is a
// handshake of its own presenting `cert`, as `ask()` is with `agent: false`.
function askH2(port, cert, key) {
  log.debug("Entering askH2().");
  log.debug("Leaving askH2().");
  return new Promise(function (resolve) {
    const session = http2.connect('https://127.0.0.1:' + port,
      { cert: cert, key: key, ca: [LISTENER_CA.value] });
    session.on('error', function (e) {
      resolve({ status: 0, body: { error: e.message } });
    });
    const stream = session.request({ ':method': 'GET',
                                     ':path': '/tls/sign-in' });
    let status = 0;
    let text = '';
    stream.on('response', function (h) {
      status = h[':status'];
    });
    stream.setEncoding('utf8');
    stream.on('data', function (c) { text += c; });
    stream.on('end', function () {
      let body = {};
      try {
        body = JSON.parse(text);
      } catch (e) {
        log.debug("Caught in a callback in askH2(): " +
                  ((e && e.message) || e));
        body = { raw: text.slice(0, 300) };
      }
      session.close();
      resolve({ status: status, body: body });
    });
    stream.on('error', function (e) {
      session.close();
      resolve({ status: 0, body: { error: e.message } });
    });
    stream.end();
  });
}

// Over each protocol the main port speaks, labelled for the assertion.
const OVER = [{ label: 'HTTP/1.1', ask: ask }, { label: 'HTTP/2', ask: askH2 }];

async function childBody() {
  log.debug("Entering childBody().");
  const t = recorder();
  const keystore = require('../common/keystore');
  const pki = require('../common/pki');
  const helpers = require('../common/helpers');
  const realms = require('../common/realms');
  const config = require('../common/config');
  const errorCodes = require('../common/error_codes');
  const tlsClient = require('../common/tls_client_certificates');

  await keystore.start();
  if (!realms.get(REALM)) {
    realms.create({ id: REALM, name: REALM });
  }
  await pki.start({ realmIds: ['', REALM],
    keySetFor: function (id) {
      log.debug("Entering keySetFor().");
      log.debug("Leaving keySetFor().");
      return helpers.stsKeysFor.of(id);
    },
    keySetHeldFor: function () {
      log.debug("Entering keySetHeldFor().");
      log.debug("Leaving keySetHeldFor().");
      return false;
    } });
  await pki.ensureScope(REALM);
  const inRealm = function (fn) {
    log.debug("Entering inRealm().");
    log.debug("Leaving inRealm().");
    return realms.run(realms.get(REALM), fn);
  };

  // -------------------------------------------------------------------------
  // A. THE CERTIFICATE
  // -------------------------------------------------------------------------
  t.check(pki.useCasesFor('realm').some(function (one) {
    return one.id === 'tls-client';
  }), 'A: tls-client is a REALM use case');
  const made = await inRealm(function () {
    return tlsClient.issue(undefined, { username: PERSON, label: 'laptop',
                                        keyAlg: 'ec-p256',
                                        email: 'alice@example.com' });
  });
  t.check(made.ok, 'A: a TLS client certificate is issued',
          JSON.stringify(made.errors || ''));
  const issued = made.issued;
  const leaf = new nodeCrypto.X509Certificate(issued.certificatePem);
  t.check((leaf.keyUsage || []).indexOf('1.3.6.1.5.5.7.3.2') >= 0,
          'A: it carries clientAuth', JSON.stringify(leaf.keyUsage));
  t.check((leaf.keyUsage || []).indexOf('1.3.6.1.5.5.7.3.1') < 0,
          'A: and not serverAuth');
  t.check(/(^|\n)CN=tlsalice(\n|$)/.test(leaf.subject),
          'A: its CN is the person', leaf.subject);
  t.check(!/(^|\n)UID=/.test(leaf.subject),
          'A: a portal issue keeps the common-name subject', leaf.subject);
  const modeled = tlsClient.personDirectorySubject('tlsalice',
    'uid=tlsalice,ou=users,dc=example,dc=com', 'iya-sts', 'US');
  t.check(modeled.map(function (one) {
    return one.name;
  }).join(',') === 'CN,UID,OU,DC,DC,O,C' &&
          modeled[2].value === 'users' && modeled[3].value === 'example' &&
          modeled[4].value === 'com' && modeled[5].value === 'iya-sts' &&
          modeled[6].value === 'US',
          'A: a directory subject bookends the entry with CN and O, C',
          JSON.stringify(modeled));
  const escaped = tlsClient.personDirectorySubject('tlsalice',
    'uid=tlsalice,ou=Example\\, Ltd,dc=example,dc=com', 'iya-sts', '');
  t.check(escaped.some(function (one) {
    return one.name === 'OU' && one.value === 'Example, Ltd';
  }) && escaped[escaped.length - 1].name === 'O',
          'A: an escaped comma stays one RDN, and no country is added when ' +
          'the realm names none', JSON.stringify(escaped));
  const dirMade = await inRealm(function () {
    return tlsClient.issue(undefined, {
      username: 'tlsbob', label: 'pep', keyAlg: 'ec-p256',
      directorySubject: true,
      entryDn: 'uid=tlsbob,ou=people,dc=example,dc=com',
      initiatingEntity: 'admin', via: '/admin/users'
    });
  });
  t.check(dirMade.ok, 'A: a directory-subject certificate is issued',
          JSON.stringify(dirMade.errors || ''));
  if (dirMade.ok) {
    const dirLeaf = new nodeCrypto.X509Certificate(
      dirMade.issued.certificatePem);
    t.check(/(^|\n)CN=tlsbob(\n|$)/.test(dirLeaf.subject) &&
            /(^|\n)UID=tlsbob(\n|$)/.test(dirLeaf.subject) &&
            /(^|\n)OU=people(\n|$)/.test(dirLeaf.subject) &&
            /(^|\n)DC=example(\n|$)/.test(dirLeaf.subject) &&
            /(^|\n)DC=com(\n|$)/.test(dirLeaf.subject) &&
            /(^|\n)O=iya-sts(\n|$)/.test(dirLeaf.subject),
            'A: its subject is the entry plus the realm organisation',
            dirLeaf.subject);
    const stored = pki.certificatesFor(REALM, 'tls-client').filter(
      function (one) {
        return String(one.label || '') === 'pep';
      });
    t.check(stored.length === 1 && stored[0].issuedAs &&
            Array.isArray(stored[0].issuedAs.subject) &&
            stored[0].issuedAs.subject.some(function (one) {
              return one.name === 'UID' && one.value === 'tlsbob';
            }) && stored[0].issuedAs.subject.some(function (one) {
              return one.name === 'OU' && one.value === 'people';
            }),
            'A: the register keeps the directory subject for a renewal',
            stored.length ? JSON.stringify(stored[0].issuedAs) : '');
  }
  const badSubject = await inRealm(function () {
    return tlsClient.issue(undefined, {
      username: 'tlsbob',
      subject: [{ name: 'CN', value: 'other' },
                { name: 'O', value: 'iya-sts' }]
    });
  });
  t.check(!badSubject.ok && errorCodes.codeOf(badSubject) === 'STS-PKI-0168',
          'A: a subject whose CN is not the holder is refused');
  const appDir = await inRealm(function () {
    return tlsClient.issue(undefined, {
      kind: 'application', application: 'pep-app',
      directorySubject: true,
      entryDn: 'cn=pep-app,ou=apps,dc=example,dc=com'
    });
  });
  t.check(!appDir.ok && errorCodes.codeOf(appDir) === 'STS-PKI-0168',
          'A: a directory subject is refused for an application');
  t.check(String(leaf.subjectAltName).indexOf('URI:urn:sts:person:tlsalice') >=
          0 && String(leaf.subjectAltName).indexOf('alice@example.com') >= 0,
          'A: its subjectAltName names the person and their mail',
          leaf.subjectAltName);
  t.check(!leaf.ca, 'A: it is not a certificate authority');
  const issuing = pki.rawRowFor(REALM).issuing['tls-client'];
  t.check(leaf.verify(new nodeCrypto.X509Certificate(issuing.certificatePem)
    .publicKey), 'A: it was signed by THIS realm\'s TLS Client Issuing CA');
  t.check(issued.chainPem.length === 2 &&
          issued.chainPem[0] === issuing.certificatePem,
          'A: the chain is the Issuing CA then the Intermediate, no Root');
  t.check(nodeCrypto.createPublicKey(issued.privateKeyPem)
            .export({ type: 'spki', format: 'der' })
            .equals(leaf.publicKey.export({ type: 'spki', format: 'der' })),
          'A: the private key handed back is the certificate\'s');
  // The person's own record: `tlsbob`'s directory-subject certificate above
  // is in the same register.
  const stored = pki.certificatesFor(REALM, 'tls-client').filter(
    function (one) {
      return tlsClient.holderOfSlot(one.slot) === PERSON;
    });
  t.check(stored.length === 1 && !stored[0].privateKeyPem,
          'A: the register holds the certificate and no private key');
  const listed = tlsClient.listFor(REALM, PERSON);
  t.check(listed.length === 1 && listed[0].state === 'valid',
          'A: the person\'s list holds it, valid', JSON.stringify(listed));
  t.check(tlsClient.listFor(REALM, 'bob').length === 0,
          'A: nobody else\'s list does');
  const badAlg = await inRealm(function () {
    return tlsClient.issue(undefined, { username: PERSON, keyAlg: 'ed25519' });
  });
  t.check(!badAlg.ok && errorCodes.codeOf(badAlg) === 'STS-PKI-0169',
          'A: a key algorithm a browser does not present is refused');
  const badLabel = await inRealm(function () {
    return tlsClient.issue(undefined, { username: PERSON,
                                        label: '<script>' });
  });
  t.check(!badLabel.ok && errorCodes.codeOf(badLabel) === 'STS-PKI-0169',
          'A: a label that is not a short name is refused');
  config.setOverride('pki.personTlsClientCertificateMax', '1');
  const capped = await inRealm(function () {
    return tlsClient.issue(undefined, { username: PERSON });
  });
  t.check(!capped.ok && errorCodes.codeOf(capped) === 'STS-PKI-0170',
          'A: the cap refuses a second valid certificate',
          JSON.stringify(capped.errors));
  config.clearOverride('pki.personTlsClientCertificateMax');

  // -------------------------------------------------------------------------
  // B. THE FILES
  // -------------------------------------------------------------------------
  const files = await tlsClient.bundle(issued, PASSWORD);
  t.check(/\.p12$/.test(files.pkcs12.name) && files.pkcs12.base64.length > 100,
          'B: a PKCS#12 is built', files.pkcs12.name);
  const opened = nodeCrypto.createPrivateKey({ key: files.key.text,
                                               format: 'pem',
                                               passphrase: PASSWORD });
  t.check(/ENCRYPTED PRIVATE KEY/.test(files.key.text) &&
          nodeCrypto.createPublicKey(opened).export({ type: 'spki',
                                                      format: 'der' })
            .equals(leaf.publicKey.export({ type: 'spki', format: 'der' })),
          'B: the PEM key is encrypted and opens with the file password');
  t.check(files.chain.text.split('BEGIN CERTIFICATE').length - 1 === 3,
          'B: the chain file holds the leaf and its two issuers');
  t.check(tlsClient.pkcs12PasswordProblem('short') !== '' &&
          tlsClient.pkcs12PasswordProblem(PASSWORD, 'other') !== '' &&
          tlsClient.pkcs12PasswordProblem(PASSWORD, PASSWORD) === '',
          'B: a short or mismatched file password is refused');
  if (hasOpenssl()) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tls-client-p12-'));
    const p12Path = path.join(dir, 'client.p12');
    fs.writeFileSync(p12Path, Buffer.from(files.pkcs12.base64, 'base64'));
    let text = '';
    try {
      text = childProcess.execFileSync('openssl', ['pkcs12', '-in', p12Path,
        '-passin', 'pass:' + PASSWORD, '-nokeys', '-clcerts'],
        { stdio: 'pipe', encoding: 'utf8' });
    } catch (e) {
      text = 'openssl refused: ' + String(e.stderr || e.message);
    }
    fs.rmSync(dir, { recursive: true, force: true });
    const inside = (/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/
      .exec(text) || [''])[0];
    t.check(inside && new nodeCrypto.X509Certificate(inside).fingerprint256 ===
            leaf.fingerprint256,
            'B: OpenSSL opens the PKCS#12 with the password and its client ' +
            'certificate is the one issued', text.slice(0, 200));
  }

  // -------------------------------------------------------------------------
  // C. THE GATE
  // -------------------------------------------------------------------------
  const asInput = function (pem, chain, verified) {
    log.debug("Entering asInput().");
    log.debug("Leaving asInput().");
    return { leaf: new nodeCrypto.X509Certificate(pem).raw,
             chain: (chain || []).map(function (one) {
               return new nodeCrypto.X509Certificate(one).raw;
             }),
             verified: verified };
  };
  const accepted = tlsClient.identityOf(asInput(issued.certificatePem,
                                                issued.chainPem, true));
  t.check(accepted.issuedHere && accepted.accepted &&
          accepted.realm === REALM && accepted.username === PERSON &&
          accepted.kind === 'person',
          'C: the TLS client certificate is an identity, in its realm',
          JSON.stringify(accepted));
  const leafOnly = tlsClient.identityOf(asInput(issued.certificatePem, [],
                                                true));
  t.check(leafOnly.accepted,
          'C: and so is the leaf presented without its chain, which is what ' +
          'a browser commonly sends');
  if (dirMade.ok) {
    const dirAccepted = tlsClient.identityOf(asInput(
      dirMade.issued.certificatePem, dirMade.issued.chainPem, true));
    t.check(dirAccepted.accepted && dirAccepted.username === 'tlsbob',
            'C: a directory-subject leaf is still that person',
            JSON.stringify(dirAccepted));
  }
  const assertion = await pki.issueSigningKeyPair(REALM, {
    identifier: PERSON, purpose: 'jwt', subjectKind: 'person',
    commonName: PERSON });
  t.check(assertion.ok, 'C: an RFC 7523 key pair is issued to the same person');
  const refused = tlsClient.identityOf(asInput(
    assertion.issued.certificatePem, assertion.issued.chainPem, true));
  t.check(refused.issuedHere && !refused.accepted &&
          refused.error === 'NOT_A_TLS_CLIENT_CERTIFICATE',
          'C: that key pair — same Root, same realm, same person — is NOT an ' +
          'identity', JSON.stringify(refused));
  // TWO LEAVES THAT FAIL ONE RULE EACH. The assertion key pair above fails two
  // at once — wrong authority AND no clientAuth — so with either check deleted
  // it is still refused by the other, and the first mutation run of this file
  // showed exactly that: both mutants survived. So: a clientAuth leaf naming
  // the person from the WRONG authority, and a leaf from the RIGHT authority
  // with no clientAuth.
  const makeLeaf = async function (useCaseId, usages, sanName) {
    log.debug("Entering makeLeaf().");
    const pair = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const publicKeyPem = pair.publicKey.export({ type: 'spki', format: 'pem' });
    const extensions = { subjectAltName: { present: true, critical: false,
      names: [{ kind: 'uri',
                value: 'urn:sts:person:' + (sanName || PERSON) }] } };
    if (usages) {
      extensions.extKeyUsage = { present: true, critical: false,
                                 usages: usages };
    }
    const one = await pki.certify(REALM, useCaseId, {
      slot: 'fixture:' + useCaseId + ':' + (usages ? 'eku' : 'none') + ':' +
            (sanName || PERSON),
      commonName: PERSON, keyAlg: 'ec-p256', publicKeyPem: publicKeyPem,
      keyUsage: ['digitalSignature'], extensions: extensions });
    log.debug("Leaving makeLeaf().");
    return one.record;
  };
  const wrongAuthority = await makeLeaf('assertions', ['clientAuth']);
  const wrongGot = tlsClient.identityOf(asInput(wrongAuthority.certificatePem,
                                                wrongAuthority.chainPem, true));
  t.check(wrongGot.issuedHere && !wrongGot.accepted,
          'C: a clientAuth leaf naming the person from ANOTHER authority is ' +
          'not an identity', JSON.stringify(wrongGot));
  const noEku = await makeLeaf('tls-client', null);
  const noEkuGot = tlsClient.identityOf(asInput(noEku.certificatePem,
                                                noEku.chainPem, true));
  t.check(noEkuGot.issuedHere && !noEkuGot.accepted,
          'C: a leaf from the TLS client authority with no clientAuth is not ' +
          'an identity', JSON.stringify(noEkuGot));
  const otherName = await makeLeaf('tls-client', ['clientAuth'], 'bob');
  const otherNameGot = tlsClient.identityOf(asInput(otherName.certificatePem,
                                                    otherName.chainPem, true));
  t.check(otherNameGot.issuedHere && !otherNameGot.accepted,
          'C: a TLS client leaf whose CN and urn:sts:person: name disagree ' +
          'is ' +
          'not an identity', JSON.stringify(otherNameGot));
  const unverified = tlsClient.identityOf(asInput(issued.certificatePem,
                                                  issued.chainPem, false));
  t.check(!unverified.issuedHere && !unverified.accepted,
          'C: an unverified chain is not the gate\'s business');
  const sock = fakeSocket(issued.certificatePem, issued.chainPem, true);
  const elsewhere = tlsClient.checkSocket(sock);
  t.check(!elsewhere.ok && elsewhere.error === 'OTHER_REALM',
          'C: at a main-port door in another realm it is refused',
          JSON.stringify(elsewhere));
  const home = inRealm(function () { return tlsClient.checkSocket(sock); });
  t.check(home.ok, 'C: in its own realm it is accepted');
  const mtls = require('../oauth-oidc/mtls');
  const verdictHome = inRealm(function () {
    return mtls.peerVerified({ socket: sock });
  });
  t.check(verdictHome.verified === true,
          'C: mtls.peerVerified() verifies it in its realm',
          JSON.stringify(verdictHome));
  const assertionSock = fakeSocket(assertion.issued.certificatePem,
                                   assertion.issued.chainPem, true);
  const verdictAssertion = inRealm(function () {
    return mtls.peerVerified({ socket: assertionSock });
  });
  t.check(verdictAssertion.verified === false &&
          verdictAssertion.error === 'NOT_A_TLS_CLIENT_CERTIFICATE',
          'C: and refuses the assertion key pair that OpenSSL verified',
          JSON.stringify(verdictAssertion));

  // -------------------------------------------------------------------------
  // D. THE DOOR: GET /tls/sign-in, over a real handshake
  // -------------------------------------------------------------------------
  const tls = require('../tls/tls_server');
  const expressApp = require('../common/app');
  const root = pki.serviceRoot();
  t.check(tls.clientTruststoreOptions().ca.some(function (pem) {
    return String(pem).trim() === String(root.certificatePem).trim();
  }), 'D: the service Root is in the client truststore');
  // THE MAIN PORT'S POSTURE, built here because this module binds nothing any
  // more: a client certificate ASKED FOR and never required, over the same
  // truststore and the same protocol policy `server.js` uses — and, since
  // #407, the same kind of server, HTTP/2 beside HTTP/1.1, so every claim
  // below is made over each: `getPeerCertificate()` on an HTTP/2 request is
  // node's proxy to the session's socket. `clientAuthOptions('optional')`
  // is the function `server.js` builds that posture with.
  //
  // The listener presents a certificate under a CA of this test's own —
  // handed to `trustClientCertificatesOn()` too, so a truststore change
  // re-applies it — and both clients verify it against that CA: the
  // server's certificate is not the subject, and nothing here dials
  // unverified.
  const listenerCa = await testCa.makeCa();
  const listenerLeaf = await testCa.listenerCertificate(listenerCa,
                                                        '127.0.0.1');
  LISTENER_CA.value = listenerCa.certPem;
  const listener = http2.createSecureServer(Object.assign({
    allowHTTP1: true,
    cert: listenerLeaf.cert, key: listenerLeaf.key,
    ca: tls.clientTruststoreOptions().ca,
    ...tls.clientAuthOptions('optional')
  }, tls.protocolOptions()), expressApp);
  tls.trustClientCertificatesOn(listener,
    'the tls_client_certificates test listener', function () {
      log.debug("Entering the listener's certificateOf().");
      log.debug("Leaving the listener's certificateOf().");
      return { key: listenerLeaf.key, cert: listenerLeaf.cert };
    });
  await new Promise(function (ok) {
    listener.listen(0, '127.0.0.1', ok);
  });
  const port = listener.address().port;
  const clientCert = issued.certificatePem + issued.chainPem.join('');
  const assertionCert = assertion.issued.certificatePem +
                        assertion.issued.chainPem.join('');
  for (const over of OVER) {
    const signedIn = await over.ask(port, clientCert, issued.privateKeyPem);
    const session = signedIn.body.session || {};
    t.check(signedIn.status === HttpStatus.OK && signedIn.body
      .signedIn === true &&
            session.started === true &&
            session.username === PERSON && session.realm === REALM,
            'D (' + over.label + '): /tls/sign-in signs the holder in, in ' +
            'the certificate\'s realm',
            JSON.stringify({ status: signedIn.status, session: session,
                             raw: signedIn.body.raw,
                             error: signedIn.body.error }));
    t.check((signedIn.body.clientCertificate || {}).presented === true &&
            (signedIn.body.clientCertificate || {}).verified === true,
            'D (' + over.label + '): and reports the certificate as ' +
            'presented and verified',
            JSON.stringify(signedIn.body.clientCertificate));
    const refusedAsIdentity = await over.ask(port, assertionCert,
                                             assertion.issued.privateKeyPem);
    // NO STATUS IS ASSERTED HERE AND THAT IS THE POINT: 9443 answered 403
    // because the socket itself refused, and this route reports rather than
    // refuses. What must be true is that NO SESSION STARTED and the answer
    // says which rule stopped it.
    t.check(refusedAsIdentity.status === HttpStatus.OK &&
            refusedAsIdentity.body.signedIn === false &&
            (refusedAsIdentity.body.session || {}).refusedAsIdentity === true,
            'D (' + over.label + '): the assertion key pair verifies, ' +
            'starts NO session, and is reported as not an identity',
            JSON.stringify({ status: refusedAsIdentity.status,
                             session: refusedAsIdentity.body.session }));
  }
  const notTheirs = tlsClient.revoke(REALM, 'bob', issued.serialHex,
                                     'keyCompromise');
  t.check(!notTheirs.ok && errorCodes.codeOf(notTheirs) === 'STS-PKI-0171',
          'D: somebody else cannot revoke it');
  const revoked = tlsClient.revoke(REALM, PERSON, issued.serialHex,
                                   'keyCompromise');
  t.check(revoked.ok && tlsClient.listFor(REALM, PERSON)[0].state === 'revoked',
          'D: the holder revokes it', JSON.stringify(revoked.errors || ''));
  for (const over of OVER) {
    const afterRevoke = await over.ask(port, clientCert, issued.privateKeyPem);
    t.check(afterRevoke.status === HttpStatus.OK && afterRevoke.body
      .signedIn === false &&
            (afterRevoke.body.session || {}).refusedOnRevocation === true,
            'D (' + over.label + '): and from then on it signs nobody in, ' +
            'refused on revocation — the chain still VERIFIES, which is why ' +
            'the refusal has to be made here rather than by the handshake',
            JSON.stringify({ status: afterRevoke.status,
                             session: afterRevoke.body.session,
                             revocation: afterRevoke.body.revocation }));
  }
  // -------------------------------------------------------------------------
  // E. THE CAP COUNTS EVERY UNEXPIRED CERTIFICATE, REVOKED ONES INCLUDED
  // (ASVS 5.0.0 5.2.4, #2373), from the holder index, one issuance per
  // holder at a time
  // -------------------------------------------------------------------------
  t.check(tlsClient.heldCount(REALM, PERSON) === 1,
          'E: the index counts the person\'s one certificate, revoked as it ' +
          'is', String(tlsClient.heldCount(REALM, PERSON)));
  config.setOverride('pki.personTlsClientCertificateMax', '1');
  const reissued = await inRealm(function () {
    return tlsClient.issue(undefined, { username: PERSON });
  });
  t.check(!reissued.ok && errorCodes.codeOf(reissued) === 'STS-PKI-0170',
          'E: revoke-and-issue-again is refused at the cap: the revoked ' +
          'certificate still counts', JSON.stringify(reissued.errors));
  config.clearOverride('pki.personTlsClientCertificateMax');
  const realNow = Date.now;
  Date.now = function () {
    return realNow() + 4000 * 86400 * 1000;
  };
  try {
    t.check(tlsClient.heldCount(REALM, PERSON) === 0,
            'E: once it expires it stops counting, and the place is free');
  } finally {
    Date.now = realNow;
  }
  const both = await inRealm(function () {
    return Promise.all([
      tlsClient.issue(undefined, { username: 'tlsbob', label: 'one' }),
      tlsClient.issue(undefined, { username: 'tlsbob', label: 'two' })]);
  });
  const codes = both.map(function (one) {
    return one.ok ? 'ok' : errorCodes.codeOf(one);
  }).sort().join(',');
  t.check(codes === 'STS-PKI-0317,ok',
          'E: two issuances to one holder at once: one is issued and the ' +
          'other refused STS-PKI-0317, so the cap is counted once each',
          codes);
  t.check(both.filter(function (one) {
    return !one.ok;
  }).every(function (one) {
    return one.status === HttpStatus.TOO_MANY_REQUESTS;
  }), 'E: and that refusal says 429');
  const after = await inRealm(function () {
    return tlsClient.issue(undefined, { username: 'tlsbob', label: 'three' });
  });
  t.check(after.ok, 'E: the holder\'s lock is given back when its issuance ' +
          'ends', JSON.stringify(after.errors || ''));
  // A ROTATION IS EXEMPT (rcbj's decision on #2373): an issuance naming
  // the certificates it replaces counts as if they were gone, revokes them
  // under the same lock, and they stop counting at once.
  const validOf = function (who) {
    return tlsClient.listFor(REALM, who).filter(function (one) {
      return one.state === 'valid';
    });
  };
  const capNow = tlsClient.heldCount(REALM, 'tlsbob');
  config.setOverride('pki.personTlsClientCertificateMax', String(capNow));
  try {
    const turns = [];
    for (let i = 0; i < capNow + 1; i++) {
      const from = validOf('tlsbob')[0];
      const turned = await inRealm(function () {
        return tlsClient.issue(undefined, { username: 'tlsbob',
          label: 'turn ' + i, replaces: [from.serialHex] });
      });
      turns.push({ ok: turned.ok, replaced: (turned.replaced || []).length,
                   code: turned.ok ? '' : errorCodes.codeOf(turned) });
    }
    t.check(turns.every(function (one) {
      return one.ok && one.replaced === 1;
    }), 'R1. ' + (capNow + 1) + ' rotations naming what they replace, at a ' +
        'cap of ' + capNow + ', all succeed', JSON.stringify(turns));
    t.check(tlsClient.heldCount(REALM, 'tlsbob') === capNow,
            'R2. and the count stays at the cap: each replaced one stopped ' +
            'counting', String(tlsClient.heldCount(REALM, 'tlsbob')));
    const notTheirs = await inRealm(function () {
      return tlsClient.issue(undefined, { username: 'tlsbob',
        replaces: ['00deadbeef'] });
    });
    t.check(!notTheirs.ok && errorCodes.codeOf(notTheirs) === 'STS-PKI-0320',
            'R3. a serial that is not a valid certificate of the holder\'s ' +
            'refuses the issuance before anything is made (STS-PKI-0320)',
            errorCodes.codeOf(notTheirs));
    const victim = validOf('tlsbob')[0];
    const byHand = tlsClient.revoke(REALM, 'tlsbob', victim.serialHex,
                                    'cessationOfOperation');
    const separate = await inRealm(function () {
      return tlsClient.issue(undefined, { username: 'tlsbob' });
    });
    t.check(byHand.ok && !separate.ok &&
            errorCodes.codeOf(separate) === 'STS-PKI-0170',
            'R4. a certificate revoked on its own and a separate issue is ' +
            'still refused at the cap: the revoked one counts until it ' +
            'expires', errorCodes.codeOf(separate));
  } finally {
    config.clearOverride('pki.personTlsClientCertificateMax');
  }
  // -------------------------------------------------------------------------
  // O. A REVOCATION THIS MODULE OWES IS WRITTEN DOWN FIRST AND MADE BY
  // `pki.tls-owed-revocations` WITH NOBODY ACTING (#2373's follow-up). The
  // job is driven through its own definition.
  // -------------------------------------------------------------------------
  const pkiRevocation = require('../common/pki_revocation');
  const holderLock = require('../common/holder_lock');
  const owedJob = tlsClient.owedJobSpec();
  const realRevoke = pkiRevocation.revoke;
  const awayRevoke = function () {
    return { ok: false, errors: ['the authority is away (the test)'] };
  };
  const stateOf = function (who, serial) {
    return (tlsClient.listFor(REALM, who).filter(function (one) {
      return one.serialHex === serial;
    })[0] || {}).state;
  };
  const runOwed = function () {
    return inRealm(function () {
      return owedJob.run({ realm: REALM, stillOwner: function () {
        return true;
      } });
    });
  };
  const owedNow = function () {
    return owedJob.off(REALM) === '';
  };
  t.check(!owedNow(), 'O1. with nothing owed the job is off',
          owedJob.off(REALM));
  // O2-O4: a certificate made after its holder's lock ran out, whose
  // revocation fails, is owed and revoked by the job.
  const realStillHeld = holderLock.stillHeld;
  holderLock.stillHeld = function () {
    return false;
  };
  pkiRevocation.revoke = awayRevoke;
  let lapsed = null;
  let lapsedSerial = '';
  try {
    lapsed = await inRealm(function () {
      return tlsClient.issue(undefined, { username: 'tlscarol',
                                          label: 'lapsed' });
    });
    lapsedSerial = (tlsClient.listFor(REALM, 'tlscarol')[0] || {}).serialHex;
  } finally {
    holderLock.stillHeld = realStillHeld;
    pkiRevocation.revoke = realRevoke;
  }
  t.check(!lapsed.ok && errorCodes.codeOf(lapsed) === 'STS-PKI-0319' &&
          !!lapsedSerial && stateOf('tlscarol', lapsedSerial) === 'valid' &&
          owedNow(),
          'O2. a certificate made after the lock ran out whose revocation ' +
          'failed is left owed, not forgotten (the job turns on)',
          JSON.stringify([errorCodes.codeOf(lapsed),
                          stateOf('tlscarol', lapsedSerial), owedNow()]));
  const firstRun = await runOwed();
  t.check(stateOf('tlscarol', lapsedSerial) === 'revoked' && !owedNow() &&
          /^1 made/.test(String(firstRun.summary)),
          'O3. the job revokes it with nobody acting, and is off again',
          JSON.stringify([firstRun, stateOf('tlscarol', lapsedSerial)]));
  // O4-O6: a rotation's replaced certificate is owed BEFORE it is revoked
  // (a process that stops between the new certificate's note and the
  // revocation leaves it owed), and a failed revocation is made by the job.
  const before = await inRealm(function () {
    return tlsClient.issue(undefined, { username: 'tlsdan', label: 'old' });
  });
  const oldSerial = before.ok ? before.issued.serialHex : '';
  let owedAtRevocation = null;
  pkiRevocation.revoke = function () {
    owedAtRevocation = owedNow();
    return awayRevoke();
  };
  let rotated = null;
  try {
    rotated = await inRealm(function () {
      return tlsClient.issue(undefined, { username: 'tlsdan', label: 'new',
                                          replaces: [oldSerial] });
    });
  } finally {
    pkiRevocation.revoke = realRevoke;
  }
  t.check(rotated && rotated.ok && owedAtRevocation === true &&
          (rotated.notReplaced || []).indexOf(oldSerial) >= 0,
          'O4. the replaced certificate is written down as owed before its ' +
          'revocation is attempted',
          JSON.stringify([rotated && rotated.ok, owedAtRevocation,
                          rotated && rotated.notReplaced]));
  const heldBefore = tlsClient.heldCount(REALM, 'tlsdan');
  t.check(stateOf('tlsdan', oldSerial) === 'valid' && heldBefore === 2,
          'O5. until it is revoked it still counts', String(heldBefore));
  await runOwed();
  t.check(stateOf('tlsdan', oldSerial) === 'revoked' &&
          tlsClient.heldCount(REALM, 'tlsdan') === 1 && !owedNow(),
          'O6. the job revokes it, it stops counting, nothing is owed',
          JSON.stringify([stateOf('tlsdan', oldSerial),
                          tlsClient.heldCount(REALM, 'tlsdan')]));
  // O7: an index filled again from the register (a marker lost to a
  // restore) does not count a replaced certificate again.
  const countsBefore = ['tlsbob', 'tlsdan'].map(function (who) {
    return tlsClient.heldCount(REALM, who);
  });
  await tlsClient.refill(REALM, 'tls-client');
  const countsAfter = ['tlsbob', 'tlsdan'].map(function (who) {
    return tlsClient.heldCount(REALM, who);
  });
  t.check(JSON.stringify(countsBefore) === JSON.stringify(countsAfter),
          'O7. filled again from the register, the counts are the same: a ' +
          'replaced certificate is skipped by the walk',
          JSON.stringify([countsBefore, countsAfter]));
  // O7b: every key the walk left in the persisted index is one a store
  // can hold. The walk's marker was `'\u0000backfilled|'`, which no
  // postgres text column holds, so it was dropped at every flush and,
  // since #2454, the issuance that wrote it was answered 500
  // (STS-STORE-0183).
  const unstorable = realms.handleFor('tls_client_certificates.held')
    .dump(REALM).map(function (row) {
      return String(row.key);
    }).filter(function (key) {
      return key.indexOf('\u0000') >= 0;
    });
  t.check(unstorable.length === 0,
          'O7b. the index holds no key a store cannot hold (no NUL), the ' +
          'walk\'s marker included', JSON.stringify(unstorable));
  // O8-O9: a realm whose register is too large to read during a request is
  // refused while its index is filled, and no request walks the register.
  const BIG = 'tlsclient-big';
  if (!realms.get(BIG)) {
    realms.create({ id: BIG, name: BIG });
  }
  const realRawRow = pki.rawRowFor;
  const realCertificatesFor = pki.certificatesFor;
  const bigCerts = {};
  for (let i = 0; i < 260; i++) {
    bigCerts['tls-client:person:big' + i + ':aaaaaaaaaaaa'] = {
      slot: 'person:big' + i + ':aaaaaaaaaaaa',
      serialHex: (1000 + i).toString(16),
      notAfter: new Date(Date.now() + 86400000).toISOString() };
  }
  let walks = 0;
  pki.rawRowFor = function (id) {
    return String(id) === BIG ? { certs: bigCerts } : realRawRow(id);
  };
  pki.certificatesFor = function (id, useCase) {
    walks += 1;
    return realCertificatesFor(id, useCase);
  };
  let big = null;
  let countedBefore = 0;
  let filledLater = null;
  const persistenceModule = require('../persistence/persistence');
  const realCommitThrough = persistenceModule.commitThrough;
  let commitWaits = 0;
  persistenceModule.commitThrough = function () {
    commitWaits += 1;
    return typeof realCommitThrough === 'function'
      ? realCommitThrough.apply(persistenceModule, arguments)
      : Promise.resolve([]);
  };
  try {
    big = await realms.run(realms.get(BIG), function () {
      return tlsClient.issue(undefined, { username: 'tlserin' });
    });
    countedBefore = tlsClient.heldCount(BIG, 'tlserin');
    for (let i = 0; i < 50 && filledLater === null; i++) {
      await new Promise(function (ok) {
        setTimeout(ok, 20);
      });
      filledLater = tlsClient.heldCount(BIG, 'tlserin');
    }
    // The walk again, alone, so only its own commits are counted.
    commitWaits = 0;
    await tlsClient.refill(BIG, 'tls-client');
  } finally {
    pki.rawRowFor = realRawRow;
    pki.certificatesFor = realCertificatesFor;
    persistenceModule.commitThrough = realCommitThrough;
  }
  t.check(countedBefore === null,
          'O8a. while the index is being filled the count is not known: ' +
          'null, never a number standing in for one', String(countedBefore));
  t.check(commitWaits >= 2,
          'O8b. the walk writes its 260 holders a slice at a time, each ' +
          'committed before the next, not in one flush', String(commitWaits));
  t.check(!big.ok && big.status === HttpStatus.SERVICE_UNAVAILABLE &&
          errorCodes.codeOf(big) === 'STS-PKI-0324' && walks === 0,
          'O8. a large register not yet counted refuses the issuance 503 ' +
          '(STS-PKI-0324), and the request walks no register',
          JSON.stringify([big.status, errorCodes.codeOf(big), walks]));
  t.check(filledLater === 0,
          'O9. the walk fills the index in the background and the next ' +
          'attempt is counted', String(filledLater));
  // O10-O12: AN ISSUANCE READS NO REGISTER-WIDE LISTING (#2373's
  // follow-up): the holder's own rows give the count, the expiry and the
  // replaced serials, and an expired certificate still frees its place and
  // leaves the register.
  let registerReads = 0;
  const countReads = function (id, useCase) {
    registerReads += 1;
    return realCertificatesFor(id, useCase);
  };
  const fayFirst = await inRealm(function () {
    return tlsClient.issue(undefined, { username: 'tlsfay', days: 1 });
  });
  config.setOverride('pki.personTlsClientCertificateMax', '1');
  const realNowO = Date.now;
  let fayAgain = null;
  let fayRotated = null;
  let rotateReads = -1;
  pki.certificatesFor = countReads;
  try {
    Date.now = function () {
      return realNowO() + 2 * 86400 * 1000;
    };
    fayAgain = await inRealm(function () {
      return tlsClient.issue(undefined, { username: 'tlsfay' });
    });
    const issueReads = registerReads;
    fayRotated = fayAgain.ok ? await inRealm(function () {
      return tlsClient.issue(undefined, { username: 'tlsfay',
        replaces: [fayAgain.issued.serialHex] });
    }) : null;
    rotateReads = registerReads - issueReads;
    registerReads = issueReads;
  } finally {
    Date.now = realNowO;
    pki.certificatesFor = realCertificatesFor;
    config.clearOverride('pki.personTlsClientCertificateMax');
  }
  t.check(fayFirst.ok && fayAgain && fayAgain.ok && registerReads === 0,
          'O10. at a cap of one, a certificate that has expired frees its ' +
          'place, and the issuance reads no register-wide listing',
          JSON.stringify([fayFirst.ok, fayAgain && fayAgain.ok,
                          errorCodes.codeOf(fayAgain || {}), registerReads]));
  t.check(!tlsClient.listFor(REALM, 'tlsfay').some(function (one) {
    return fayFirst.ok && one.serialHex === fayFirst.issued.serialHex;
  }), 'O11. and the expired one has left the register, pruned from the ' +
      'holder\'s own rows');
  t.check(!!fayRotated && fayRotated.ok &&
          (fayRotated.replaced || []).length === 1 && rotateReads === 0 &&
          stateOf('tlsfay', fayAgain.issued.serialHex) === 'revoked',
          'O12. a rotation naming what it replaces is checked and revoked ' +
          'without a register-wide listing',
          JSON.stringify([fayRotated && fayRotated.ok,
                          fayRotated && fayRotated.replaced, rotateReads]));
  // O13-O14: AN ISSUANCE THAT STOPPED AFTER ITS CERTIFICATION is settled
  // from the one record its mark names (#2382's follow-up): no register
  // walk, and the certificate it made is revoked by the job.
  const realCertify = pki.certify;
  let crashedSerial = '';
  pki.certify = async function () {
    const out = await realCertify.apply(pki, arguments);
    crashedSerial = out && out.record ? out.record.serialHex : '';
    throw new Error('the process stopped (the test)');
  };
  try {
    await inRealm(function () {
      return tlsClient.issue(undefined, { username: 'tlsgus' });
    });
  } catch (e) {
    log.debug('Caught in childBody(): ' + ((e && e.message) || e));
  } finally {
    pki.certify = realCertify;
  }
  const settleNow = Date.now;
  let settleReads = 0;
  pki.certificatesFor = function (id, useCase) {
    settleReads += 1;
    return realCertificatesFor(id, useCase);
  };
  let settled = null;
  try {
    Date.now = function () {
      return settleNow() + 10 * 60 * 1000;
    };
    settled = await runOwed();
  } finally {
    Date.now = settleNow;
    pki.certificatesFor = realCertificatesFor;
  }
  t.check(!!crashedSerial && stateOf('tlsgus', crashedSerial) === 'revoked' &&
          / 1 settled/.test(String(settled && settled.summary)) &&
          settleReads === 0,
          'O13. the job settles an issuance that stopped after its ' +
          'certification: the one certificate its mark names is revoked, ' +
          'with no register-wide read',
          JSON.stringify([crashedSerial, stateOf('tlsgus', crashedSerial),
                          settled, settleReads]));
  t.check(!owedNow(), 'O14. and nothing is owed after it');
  // O15: a row's slot whose register record now carries another serial is
  // not forgotten when the row's serial expires.
  const hal = await inRealm(function () {
    return tlsClient.issue(undefined, { username: 'tlshal', days: 1 });
  });
  const halSlot = hal.ok
    ? (Object.keys(realRawRow(REALM).certs || {}).filter(function (key) {
      return (realRawRow(REALM).certs[key] || {}).serialHex ===
             hal.issued.serialHex;
    })[0] || '') : '';
  const realForget = pki.forgetCertificate;
  const forgotten = [];
  pki.forgetCertificate = function (scopeId, useCase, slot) {
    forgotten.push(String(slot));
    return realForget.apply(pki, arguments);
  };
  pki.rawRowFor = function (id) {
    const row = realRawRow(id);
    if (String(id) !== REALM || !row || !halSlot) {
      return row;
    }
    const certs = Object.assign({}, row.certs);
    certs[halSlot] = Object.assign({}, certs[halSlot],
                                   { serialHex: 'ab' + hal.issued.serialHex });
    return Object.assign({}, row, { certs: certs });
  };
  const halNow = Date.now;
  let halAgain = null;
  try {
    Date.now = function () {
      return halNow() + 2 * 86400 * 1000;
    };
    halAgain = await inRealm(function () {
      return tlsClient.issue(undefined, { username: 'tlshal' });
    });
  } finally {
    Date.now = halNow;
    pki.rawRowFor = realRawRow;
    pki.forgetCertificate = realForget;
  }
  t.check(!!halSlot && halAgain && halAgain.ok &&
          forgotten.indexOf(halSlot.replace(/^[^:]+:/, '')) < 0,
          'O15. a slot whose record carries another serial is not forgotten ' +
          'when the row\'s serial expires',
          JSON.stringify([halSlot, forgotten]));
  await new Promise(function (ok) {
    listener.close(ok);
  });
  log.debug("Leaving childBody().");
  return t.rows;
}

function spawnChild() {
  log.debug("Entering spawnChild().");
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(KRB5_|STS_|LDAP_|LDAPS_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  clean[CHILD_FLAG] = '1';
  clean.LOG_LEVEL = 'fatal';
  const result = childProcess.spawnSync(process.execPath, [__filename], {
    cwd: ROOT, env: clean, encoding: 'utf8', timeout: 240000,
    maxBuffer: 64 * 1024 * 1024
  });
  const line = String(result.stdout || '').split('\n').filter(function (one) {
    return one.indexOf('TLS-CLIENT-CHILD ') === 0;
  })[0];
  if (!line) {
    log.debug("Leaving spawnChild(). No result.");
    return { error: 'the child produced no result (exit ' + result.status +
                    '): ' + String(result.stderr || '').slice(-1500) };
  }
  log.debug("Leaving spawnChild().");
  return { rows: JSON.parse(line.slice('TLS-CLIENT-CHILD '.length)) };
}

function run(t) {
  log.debug("Entering run().");
  t.log.info('=== a person\'s TLS client certificate, its files, the ' +
             'identity gate and GET /tls/sign-in ===');
  const got = spawnChild();
  if (got.error) {
    t.bad('the child did not run', got.error);
    log.debug("Leaving run(). No child.");
    return;
  }
  got.rows.forEach(function (row) {
    t.check(row.ok, row.what, row.detail);
  });
  log.debug("Leaving run().");
}

if (require.main === module && process.env[CHILD_FLAG]) {
  childBody().then(function (rows) {
    process.stdout.write('\nTLS-CLIENT-CHILD ' + JSON.stringify(rows) + '\n');
    process.exit(0);
  }, function (e) {
    process.stderr.write('child failed: ' + String((e && e.stack) || e) +
                         '\n');
    process.exit(1);
  });
}

module.exports = {
  name: 'tls_client_certificates',
  describe: 'A person\'s TLS client certificate: clientAuth from the ' +
            'realm\'s ' +
            'TLS Client Issuing CA, a PKCS#12 OpenSSL opens, the gate that ' +
            'refuses every other key pair under the same Root, and GET ' +
            '/tls/sign-in on the main port signing the holder in to their ' +
            'realm until they revoke it',
  run: run
};
