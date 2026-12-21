// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: tests/credential_seeds_no_entry.js
// ===========================================================================
// A CERTIFICATE, A WALLET PRESENTATION AND AN SVID SEED NO DIRECTORY ENTRY IN
// PRODUCT (#414, 2026-10-02).
//
// Every accepted credential reaches `stats.recordAuthentication()`, and the
// directory's observer (`ldap_server.js`'s `autoCreateUser()`) turns the name
// it carries into an entry — in development, where `ldap.autocreateUsers` is
// the demonstration's "the first person to claim a name gets it". Product
// never creates a person because a credential named one
// (`mode.autoCreates()`), and a session needs an entry to be the subject of,
// so there a credential naming somebody nobody provisioned signs nobody in.
// Nothing asserted it for the three doors whose credential names its holder
// itself (#113 item 10; `tests/stable_subject.js` B5 is development, and about
// a `urn:uuid` subject):
//
//   A. `GET /tls/sign-in`, over a real handshake, with a client certificate
//      from a CA in the client truststore that this service did not build —
//      since #1061 it is an identity only as the one entry storing it, so in
//      BOTH modes it signs nobody in and seeds nothing;
//   B. an OpenID4VP presentation at `/authn/wallet` of an SD-JWT VC from a
//      trusted foreign issuer (`oid4vp.trustedIssuerCertificates`) whose `sub`
//      names somebody — it verifies and signs nobody in (STS-VC-0058) in both
//      modes, and the identity it carries is recorded;
//   C. an X509-SVID minted by the realm's SPIFFE authority, presented as a
//      SPIRE Server API caller — `spiffe_auth.ts`'s `callerOf()` over a call
//      carrying the certificate, then `spiffe_grpc.ts`'s `policyRefusal()`
//      (which starts the caller's session) and `recordCaller()`, the steps
//      the Server API's wrapper takes for an authorized call.
//
// In a CHILD PROCESS with the whole stack, each door twice, with a name of
// its own each time: in DEVELOPMENT, the control — the door is reached, the
// certificate signs its holder in, and an entry appears for each name; then
// in PRODUCT, the same doors: the certificate signs nobody in (the session
// refused STS-AUTHN-0180, no entry to be the subject of), the presentation
// signs nobody in, the SVID's caller is authenticated and its session is a
// record naming no subject — and NO entry appears for any of the three: no
// entry added while it ran names the subject (not a count of the whole
// directory, which other writes in this process move; 2026-11-11).
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');
const nodeCrypto = require('crypto');
const kit = require('./wallet_kit');

const log = require('bunyan').createLogger({ name: 'credential_seeds_no_entry',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const STAMP = nodeCrypto.randomBytes(4).toString('hex');

function childMain() {
  /* eslint-disable no-console */
  const ROOT = process.env.WSI_ROOT;
  const OUT = process.env.WSI_OUT;
  const M = JSON.parse(process.env.CS_MATERIAL);
  const https = require('https');
  const http = require('http');
  const nodeCrypto = require('crypto');
  const walletKit = require(ROOT + '/tests/wallet_kit');

  // GET /tls/sign-in over a real handshake, presenting `cert` and `key`.
  // The listener is VERIFIED against the anchors this process gives a
  // loopback caller (tls_server.js's trustAnchorPems()). It is the test's
  // own client, not a dialer of the service's, so paranoid mode's outbound
  // gate, in force while a case runs in product, is not its business.
  function signInWith(port, cert, key) {
    const anchors = require(ROOT + '/tls/tls_server').trustAnchorPems();
    return new Promise(function (resolve) {
      const req = https.request({ host: '127.0.0.1', port: port,
        path: '/tls/sign-in', method: 'GET', cert: cert, key: key,
        ca: anchors, stsOutboundGate: false, agent: false },
      function (res) {
        let text = '';
        res.on('data', function (c) { text += c; });
        res.on('end', function () {
          let body = {};
          try {
            body = JSON.parse(text);
          } catch (e) {
            body = { raw: text.slice(0, 300), parseError: e.message };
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

  walletKit.boot().then(async function (w) {
    try {
      await doors(w);
    } catch (e) {
      w.note(false, 'the child ran to the end', e && (e.stack || e.message));
    }
    await w.finish(OUT);
    process.exit(0);
  }).catch(function (e) {
    require('fs').writeFileSync(OUT, JSON.stringify([
      { ok: false, what: 'the child booted', detail: e && e.stack }]));
    process.exit(0);
  });

  async function doors(w) {
    const m = w.m;
    const note = w.note;
    await require(ROOT + '/common/service_state').start();
    const pki = require(ROOT + '/common/pki');
    await pki.ensureScope('');
    const tls = require(ROOT + '/tls/tls_server');
    const audit = require(ROOT + '/common/audit');
    const ca = require(ROOT + '/spiffe/spiffe_ca');
    const auth = require(ROOT + '/spiffe/spiffe_auth');
    const grpc = require(ROOT + '/spiffe/spiffe_grpc');

    // THE MAIN PORT'S POSTURE, as `tests/rfc8705_mtls.js` builds it: a
    // client certificate asked for and never required, over the client
    // truststore — which holds the foreign CA from here on.
    const serverCert = tls.serverCertificate();
    const listener = https.createServer(Object.assign({
      cert: tls.presentedBundlePem(serverCert),
      key: serverCert.privateKeyPem,
      ca: tls.clientTruststoreOptions().ca
    }, tls.clientAuthOptions('optional'), tls.protocolOptions()), m.app);
    tls.trustClientCertificatesOn(listener, 'the #414 test listener');
    await new Promise(function (r) { listener.listen(0, '127.0.0.1', r); });
    const tlsPort = listener.address().port;
    // THE FOREIGN CA'S CRL, at the address its leaves name (run
    // 45236493306). Product requires a VERIFIED revocation status at a
    // certificate sign-in (#2012, `certSignIn.requireRevocation`'s `auto`),
    // and that refusal comes first (`certificateRefusal()`): a leaf naming
    // no distribution point was refused for that and never reached the
    // #1061 question A1 asks. So the CA publishes an empty list here, the
    // status is `good`, and what refuses the sign-in is that no entry
    // stores the certificate.
    const crlBytes = fs.readFileSync(M.crl);
    const crlServer = http.createServer(function (req, res) {
      if (req.url === '/ca.crl') {
        res.writeHead(HttpStatus.OK, { 'Content-Type':
                      'application/pkix-crl' });
        res.end(crlBytes);
        return;
      }
      // error-code: none — a test fixture, not the service
      res.writeHead(HttpStatus.NOT_FOUND);
      res.end();
    });
    await new Promise(function (r) {
      crlServer.listen(M.crlPort, '127.0.0.1', r);
    });
    const anchored = tls.addAnchors(fs.readFileSync(M.caCert, 'utf8'));
    note(anchored.added === 1, 'setup: the foreign CA is a client trust ' +
         'anchor', JSON.stringify(anchored));

    // THE FOREIGN ISSUER, trusted for presentations and exempt from the
    // status reference it does not publish — `tests/oid4vp_sign_in.js` 6h's
    // arrangement.
    const partner = m.stsCrypto.selfSignedRsaCertificate(
      { commonName: 'cs partner issuer', bits: 3072 });
    w.inRealm(function () {
      m.config.setOverride('oid4vp.trustedIssuerCertificates',
                           partner.certPem);
      m.config.setOverride('oid4vp.statusOptionalIssuers',
        m.stsCrypto.certificateThumbprint(partner.certPem,
                                          { format: 'hex' }));
    });
    // The Client Identifier a sign-in signs under, the audience a holder
    // proves for: x509_hash's since 2026-10-12 (`w.signInAudience()`).
    const aud = await w.signInAudience();
    const partnerSigner = { privateKey:
      nodeCrypto.createPrivateKey(partner.privateKeyPem) };
    const presentAs = async function (sub) {
      const holder = w.holderKey();
      const now = Math.floor(Date.now() / 1000);
      const credential = w.jws({ alg: 'RS256', typ: 'dc+sd-jwt' },
        { iss: 'https://partner.example', vct: m.vcConfigs.VCI_VCT,
          sub: sub, cnf: { jwk: holder.jwk }, nbf: now - 5, exp: now + 600,
          _sd_alg: 'sha-256', _sd: [] }, partnerSigner) + '~';
      const who = w.browser();
      const one = await w.start(who, w.pendingSignIn());
      if (!one.requestObject) {
        return { ok: false, code: 'no request object',
                 page: one.started || {} };
      }
      const presentation = await w.present('dc+sd-jwt', credential, holder,
                                           one.requestObject.nonce, aud);
      const answered = await w.respond(one, presentation,
                                       { format: 'dc+sd-jwt' });
      const page = await w.collect(who, one);
      return { ok: page.status === HttpStatus.SEE_OTHER, code: page.code, page:
        page,
               answered: answered, session: w.sessionOf(who) };
    };

    // A SPIRE Server API caller presenting `svid`, as grpc-js hands the call
    // to `spiffe_grpc.ts`: the TLS auth context carrying the peer's leaf.
    const callWith = function (svid) {
      const leaf = new nodeCrypto.X509Certificate(svid.certificatePem);
      const peerCertificate = leaf.toLegacyObject();
      return {
        getAuthContext: function () {
          return { transportSecurityType: 'ssl',
                   sslPeerCertificate: peerCertificate };
        },
        getPeer: function () {
          return 'ipv4:127.0.0.1:41414';
        }
      };
    };
    // THE ENTRIES, NOT THEIR COUNT (2026-11-11). Run 16's cluster mode read
    // 85 where 84 had been: the realm's whole directory, groups and
    // applications too, is counted, and anything this process writes in the
    // background between the two reads moved it. What each check means is
    // that the sign-in made no entry FOR ITS NAME, so the entries added are
    // compared, and one counts against the sign-in only when its DN or a
    // value names the subject. The added DNs are in the detail either way.
    const entryCount = function () {
      return w.inRealm(function () {
        return new Set(Array.from(m.ldap.entries.keys()));
      });
    };
    const addedFor = function (before, name) {
      const wanted = String(name).toLowerCase();
      return w.inRealm(function () {
        const out = [];
        m.ldap.entries.forEach(function (entry, dn) {
          if (before.has(dn)) {
            return;
          }
          const text = (dn + ' ' + JSON.stringify((entry &&
            entry.attributes) || {})).toLowerCase();
          if (text.indexOf(wanted) >= 0) {
            out.push(dn);
          }
        });
        return out;
      });
    };
    const added = function (before) {
      return w.inRealm(function () {
        return Array.from(m.ldap.entries.keys()).filter(function (dn) {
          return !before.has(dn);
        });
      });
    };
    const holds = function (name) {
      return w.inRealm(function () {
        return !!m.ldap.existingUserEntry(name) ||
               !!m.helpers.userFor(name).sub;
      });
    };
    const refusedForNoEntry = function (name) {
      return audit.list().some(function (row) {
        return row.action === 'session.refuse' && row.actor === name &&
               row.errorCode === 'STS-AUTHN-0180';
      });
    };

    for (const mode of ['development', 'product']) {
      const PRODUCT = mode === 'product';
      const label = PRODUCT ? 'PRODUCT' : 'DEVELOPMENT';
      if (PRODUCT) {
        m.config.setOverride('global.mode', 'product');
        // SOFT-FAIL, WHAT A DEPLOYMENT WHOSE PRIVATE CA PUBLISHES NO CRL
        // SETS: product's `auto` is hard-fail, which refuses this file's CA's
        // certificates for naming no distribution point before a session is
        // asked for — a refusal that would read as the one under test. A
        // revoked certificate is still refused under soft-fail.
        m.config.setOverride('pki.revocationCheck', 'soft-fail');
      }
      try {
        // --- A. the certificate ------------------------------------------
        const certName = M.names[mode];
        let before = entryCount();
        const signed = await signInWith(tlsPort,
          fs.readFileSync(M.leaf[mode], 'utf8'),
          fs.readFileSync(M.key[mode], 'utf8'));
        const session = signed.body.session || {};
        const cert = signed.body.clientCertificate || {};
        note(cert.presented === true && cert.verified === true,
             'A0. ' + label + ': the foreign certificate naming ' + certName +
             ' is presented and verifies', JSON.stringify(cert));
        // IN BOTH MODES SINCE #1061 (rcbj, 2026-10-27): a certificate from
        // an outside authority is the one entry storing it in
        // userCertificate, and its common name is never read as a name. It
        // was the development control here — it signed its CN in and made
        // an entry — until then; now it signs nobody in, refused for being
        // stored on no entry before a session is asked for, and no entry
        // appears in either mode.
        note(signed.status === HttpStatus.OK && signed.body
          .signedIn === false &&
             session.started !== true &&
             session.refusedAsStored === 'NOT_STORED',
             'A1. ' + label + ': GET /tls/sign-in signs nobody in — the ' +
             'certificate is stored on no entry, and its CN ' + certName +
             ' is not a name (#1061)',
             JSON.stringify({ status: signed.status, session: session }));
        note(!refusedForNoEntry(certName),
             'A2. ' + label + ': no session was even asked for ' + certName +
             ' (no STS-AUTHN-0180): the certificate names nobody');
        note(!holds(certName) && addedFor(before, certName).length === 0,
             'A3. ' + label + ': and no entry was made for ' + certName,
             JSON.stringify(added(before)));

        // --- B. the wallet presentation ----------------------------------
        const walletName = 'cs-wallet-' + mode.slice(0, 4) + '-' + M.stamp;
        before = entryCount();
        const presented = await presentAs(walletName);
        note(!presented.ok && presented.code === 'STS-VC-0058' &&
             !presented.session,
             'B1. ' + label + ': a trusted foreign issuer\'s presentation ' +
             'naming ' + walletName + ' verifies and signs nobody in ' +
             '(STS-VC-0058)', presented.code + ' ' +
             (presented.page.status || '') + ' ' +
             JSON.stringify(presented.answered && presented.answered.json));
        if (!PRODUCT) {
          note(holds(walletName) && addedFor(before, walletName).length > 0,
               'B2. ' + label + ': and the identity it carries is recorded, ' +
               'which makes an entry for ' + walletName + ' (the control)',
               JSON.stringify(added(before)));
        } else {
          note(!holds(walletName) &&
               addedFor(before, walletName).length === 0,
               'B2. ' + label + ': and no entry is made for ' + walletName,
               JSON.stringify(added(before)));
        }

        // --- C. the SVID -------------------------------------------------
        const svidId = 'spiffe://' + w.inRealm(function () {
          return ca.trustDomain();
        }) + '/cs-svid-' + mode.slice(0, 4) + '-' + M.stamp;
        before = entryCount();
        const svid = await w.inRealm(function () {
          return ca.mintX509Svid(svidId, { ttl: 600 });
        });
        const caller = w.inRealm(function () {
          return auth.callerOf(callWith(svid), 'server');
        });
        // `prepareCall()`'s two steps for an authorized caller: the access
        // policy's question (which starts the caller's session through
        // `sessionForCaller()`), then the recording.
        const refused = w.inRealm(function () {
          return grpc.policyRefusal(caller,
                                    'spire.api.server.entry.v1.Entry/' +
                                    'ListEntries');
        });
        w.inRealm(function () {
          auth.recordCaller(caller);
        });
        const svidSession = w.inRealm(function () {
          return m.authn.sessionsOf(svidId)[0] || null;
        });
        note(caller.authenticated === true && caller.spiffeId === svidId,
             'C1. ' + label + ': the X509-SVID for ' + svidId + ' is an ' +
             'authenticated SPIRE Server API caller',
             JSON.stringify({ id: caller.spiffeId, refusal: caller.refusal,
                              policy: refused }));
        if (!PRODUCT) {
          note(holds(svidId) && added(before).length > 0,
               'C2. ' + label + ': and the caller is recorded, which makes ' +
               'an entry for ' + svidId + ' (the control)',
               JSON.stringify(added(before)));
        } else {
          note(!holds(svidId) && addedFor(before, svidId).length === 0,
               'C2. ' + label + ': and no entry is made for ' + svidId,
               JSON.stringify(added(before)));
          note(!svidSession || !(svidSession.user && svidSession.user.sub),
               'C3. ' + label + ': its session is a record of the call and ' +
               'names no subject — nobody is signed in as a person',
               JSON.stringify(svidSession && svidSession.user));
        }
      } finally {
        if (PRODUCT) {
          m.config.clearOverride('pki.revocationCheck');
          m.config.clearOverride('global.mode');
        }
      }
    }
    listener.close();
    crlServer.close();
  }
}

// THE CERTIFICATES NOBODY HERE ISSUED, made with OpenSSL: a CA and, signed by
// it, one client certificate per mode, each naming a person nobody created —
// `tests/rfc8705_mtls.js`'s arrangement. Made per run and removed after it.
function openssl(dir, args) {
  log.debug("Entering openssl().");
  childProcess.execFileSync('openssl', args, { cwd: dir, stdio: 'pipe' });
  log.debug("Leaving openssl().");
}

// A free loopback port for the CRL the child serves: the leaves name it, so
// it is chosen before they are signed.
function freePort() {
  log.debug("Entering freePort().");
  return new Promise(function (resolve, reject) {
    const probe = require('net').createServer();
    probe.on('error', reject);
    probe.listen(0, '127.0.0.1', function () {
      const port = probe.address().port;
      probe.close(function () {
        log.debug("Leaving freePort(). " + port);
        resolve(port);
      });
    });
  });
}

function makeMaterial(crlPort) {
  log.debug("Entering makeMaterial().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cs-414-'));
  const ec = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
              '-nodes'];
  openssl(dir, ['req', '-x509'].concat(ec, ['-keyout', 'ca.key', '-out',
    'ca.pem', '-days', '2', '-subj', '/CN=Issue 414 Test Foreign CA',
    '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign']));
  fs.writeFileSync(path.join(dir, 'leaf.cnf'),
    'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n' +
    'extendedKeyUsage=clientAuth\n' +
    'crlDistributionPoints=URI:http://127.0.0.1:' + crlPort + '/ca.crl\n');
  // AN EMPTY CRL from the CA (`openssl ca -gencrl`, as
  // `tests/revocation_status.js` makes one), served by the child as DER.
  fs.writeFileSync(path.join(dir, 'index.txt'), '');
  fs.writeFileSync(path.join(dir, 'crlnumber'), '01\n');
  fs.writeFileSync(path.join(dir, 'ca.cnf'),
    '[ca]\ndefault_ca=d\n[d]\ndatabase=' + path.join(dir, 'index.txt') +
    '\ncrlnumber=' + path.join(dir, 'crlnumber') +
    '\ndefault_md=sha256\ndefault_crl_days=1\nunique_subject=no\n');
  openssl(dir, ['ca', '-config', 'ca.cnf', '-gencrl', '-keyfile', 'ca.key',
    '-cert', 'ca.pem', '-out', 'crl.pem']);
  openssl(dir, ['crl', '-in', 'crl.pem', '-outform', 'DER', '-out',
    'ca.crl']);
  const material = { dir: dir, stamp: STAMP,
                     caCert: path.join(dir, 'ca.pem'),
                     crl: path.join(dir, 'ca.crl'), crlPort: crlPort,
                     names: {}, leaf: {}, key: {} };
  ['development', 'product'].forEach(function (mode) {
    const name = 'cs-cert-' + mode.slice(0, 4) + '-' + STAMP;
    openssl(dir, ['req'].concat(ec, ['-keyout', mode + '.key', '-out',
      mode + '.csr', '-subj', '/CN=' + name]));
    openssl(dir, ['x509', '-req', '-in', mode + '.csr', '-CA', 'ca.pem',
      '-CAkey', 'ca.key', '-CAcreateserial', '-out', mode + '.pem',
      '-days', '1', '-extfile', 'leaf.cnf']);
    material.names[mode] = name;
    material.leaf[mode] = path.join(dir, mode + '.pem');
    material.key[mode] = path.join(dir, mode + '.key');
  });
  log.debug("Leaving makeMaterial().");
  return material;
}

async function run(t) {
  log.debug("Entering run().");
  let material = null;
  try {
    material = makeMaterial(await freePort());
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    t.bad('openssl made the foreign CA and its client certificates',
          (e && e.message) || String(e));
    log.debug("Leaving run(). No openssl.");
    return;
  }
  try {
    kit.inAChild(t, childMain, 'credential-seeds-no-entry',
                 { CS_MATERIAL: JSON.stringify(material) });
  } finally {
    fs.rmSync(material.dir, { recursive: true, force: true });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'credential_seeds_no_entry',
  describe: 'a client certificate at GET /tls/sign-in, a wallet ' +
            'presentation and an X509-SVID naming nobody provisioned make ' +
            'an entry in development and none in product, where they sign ' +
            'nobody in (#414)',
  run: run
};
