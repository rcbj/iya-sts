// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: wstrust_saml_pqc.js
//
// ===========================================================================
// POST-QUANTUM WS-TRUST AND SAML, END TO END (#2601).
//
// A WS-Trust request signed with a person's ML-DSA message-signing
// certificate, its Body encrypted to the application's ML-KEM decryption
// key, answered signed with the realm's ML-DSA XML signer and encrypted to
// an ML-KEM recipient; a SAML assertion signed with ML-DSA and encrypted to
// a service provider's ML-KEM certificate from its metadata. Keys are made
// at run time; the realm is in `keys.signerModel = hybrid-groups` with
// `saml.signatureAlgorithm = ml-dsa-65`. Asserted:
//
//   A. issuance: a message-signing certificate with ML-DSA-44/65/87 for a
//      person and an application (PKCS#12 and all), digitalSignature only;
//      a TLS client certificate still is not (STS-PKI-0169); an
//      application's WS-Trust decryption key with ML-KEM-512/768/1024,
//      keyEncipherment only (RFC 9935); a federation encryption key still
//      is not (STS-PKI-0192); an uploaded ML-KEM pair is a decryption key
//      pair, another key is a mismatch;
//   B. XML Encryption: each ML-KEM parameter set round trips through
//      `encryptElement()` and `decryptElement()` in both modes, in the
//      wire form the debugger's engine (`xmldsig.js`) writes and reads, in
//      both directions; a short ciphertext (STS-KEYS-0277), no derivation
//      or a KeyLength that is not the cipher's (0276), a key of another
//      parameter set (0277), HMAC-SHA-1 in product (0278) and the wrong key
//      of the right type (0022) are refused; RSA is unchanged; the `pk:`
//      handle a DEREncodedKeyValue names is the certificate's;
//   C. WS-Trust: a request whose Body is encrypted to the application's
//      ML-KEM key, in this service's form and in the engine's, is
//      answered; product: signed with ML-DSA-65 over the encrypted Body,
//      the answer signed with ML-DSA-65 (SHA-384 references) and encrypted
//      to an ML-KEM-768 recipient, opened and verified;
//   D. SAML: metadata whose use="encryption" key is ML-KEM is consumed; the
//      assertion is signed with ML-DSA-65 and encrypted to that key, in
//      development and product, and opens and verifies; an ML-DSA
//      certificate is not an encryption certificate.
//
// IN A CHILD PROCESS, for `wstrust_message_signature.js`'s reason: it loads
// the stack and builds a certificate authority, both process state `run.js`
// shares with every other file.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const nodeCrypto = require('crypto');
const path = require('path');
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');
const CHILD_FLAG = 'STS_WSTRUST_SAML_PQC_CHILD';
const MARK = 'WSTRUST-SAML-PQC-CHILD ';

const WST = 'http://docs.oasis-open.org/ws-sx/ws-trust/200512';
const WSSE = 'http://docs.oasis-open.org/wss/2004/01/' +
  'oasis-200401-wss-wssecurity-secext-1.0.xsd';
const WSU = 'http://docs.oasis-open.org/wss/2004/01/' +
  'oasis-200401-wss-wssecurity-utility-1.0.xsd';
const X509V3 = 'http://docs.oasis-open.org/wss/2004/01/' +
  'oasis-200401-wss-x509-token-profile-1.0#X509v3';
const BASE64 = 'http://docs.oasis-open.org/wss/2004/01/' +
  'oasis-200401-wss-soap-message-security-1.0#Base64Binary';
const SOAP12 = 'http://www.w3.org/2003/05/soap-envelope';
const XENC = 'http://www.w3.org/2001/04/xmlenc#';
const DSNS = 'http://www.w3.org/2000/09/xmldsig#';
const MORE = 'http://www.w3.org/2026/08/xmldsig-more#';
const AES256GCM = 'http://www.w3.org/2009/xmlenc11#aes256-gcm';
const HMAC_SHA1 = 'http://www.w3.org/2000/09/xmldsig#hmac-sha1';
const SHA384 = 'http://www.w3.org/2001/04/xmldsig-more#sha384';
const NS_SAMLP = 'urn:oasis:names:tc:SAML:2.0:protocol';
const NS_SAML = 'urn:oasis:names:tc:SAML:2.0:assertion';
const NS_MD = 'urn:oasis:names:tc:SAML:2.0:metadata';
const B_POST = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST';
const REALM = 'pqwst';
const APP = 'pqback';
const BACK = 'https://pq-back.example';
const BASE = 'https://sts.example';

const log = require('bunyan').createLogger({
  name: 'wstrust_saml_pqc',
  level: process.env.LOG_LEVEL || 'info' });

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

function stripPem(pem) {
  log.debug("Entering stripPem().");
  log.debug("Leaving stripPem().");
  return String(pem || '').replace(/-----[^-]+-----/g, '')
    .replace(/\s+/g, '');
}

// An RST for BACK: a UsernameToken naming `who`, or a BinarySecurityToken
// carrying `certPem` for a signature to reference.
function envelope(opts) {
  log.debug("Entering envelope().");
  const now = Date.now();
  log.debug("Leaving envelope().");
  return '<s:Envelope xmlns:s="' + SOAP12 + '" xmlns:wsse="' + WSSE +
    '" xmlns:wsu="' + WSU + '"><s:Header><wsse:Security>' +
    '<wsu:Timestamp wsu:Id="ts"><wsu:Created>' +
    new Date(now).toISOString() + '</wsu:Created><wsu:Expires>' +
    new Date(now + 300000).toISOString() + '</wsu:Expires>' +
    '</wsu:Timestamp>' +
    (opts.certPem ? '<wsse:BinarySecurityToken wsu:Id="x509" ValueType="' +
      X509V3 + '" EncodingType="' + BASE64 + '">' + stripPem(opts.certPem) +
      '</wsse:BinarySecurityToken>'
      : '<wsse:UsernameToken><wsse:Username>' + opts.who +
        '</wsse:Username><wsse:Password>x</wsse:Password>' +
        '</wsse:UsernameToken>') +
    '</wsse:Security></s:Header><s:Body wsu:Id="body">' +
    '<wst:RequestSecurityToken xmlns:wst="' + WST + '" Context="urn:uuid:' +
    nodeCrypto.randomUUID() + '">' +
    '<wst:RequestType>' + WST + '/Issue</wst:RequestType>' +
    '<wsp:AppliesTo xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/' +
    'policy"><wsa:EndpointReference xmlns:wsa="http://www.w3.org/2005/' +
    '08/addressing"><wsa:Address>' + BACK + '</wsa:Address>' +
    '</wsa:EndpointReference></wsp:AppliesTo>' +
    '</wst:RequestSecurityToken></s:Body></s:Envelope>';
}

// A KEM primitive in the shape the engine takes, over node's OpenSSL: the
// lattice is the caller's there, as it is the debugger's.
function engineKem(privateKey) {
  log.debug("Entering engineKem().");
  log.debug("Leaving engineKem().");
  return {
    encapsulate: function (raw) {
      log.debug("Entering encapsulate().");
      const type = { 800: 'ml-kem-512', 1184: 'ml-kem-768',
                     1568: 'ml-kem-1024' }[raw.length];
      // node 24 takes the raw FIPS 203 key (`pq_native.js` reads it so).
      const key = nodeCrypto.createPublicKey(/** @type {any} */ ({
        key: Buffer.from(raw), format: 'raw-public',
        asymmetricKeyType: type }));
      const out = nodeCrypto.encapsulate(key);
      log.debug("Leaving encapsulate().");
      return { ciphertext: out.ciphertext, sharedSecret: out.sharedKey };
    },
    decapsulate: function (ciphertext) {
      log.debug("Entering decapsulate().");
      log.debug("Leaving decapsulate().");
      return nodeCrypto.decapsulate(privateKey, Buffer.from(ciphertext));
    }
  };
}

async function childBody() {
  log.debug("Entering childBody().");
  const t = recorder();
  require(ROOT + '/common/protocol_stack');
  const keystore = require(ROOT + '/common/keystore');
  const pki = require(ROOT + '/common/pki');
  const helpers = require(ROOT + '/common/helpers');
  const config = require(ROOT + '/common/config');
  const realms = require(ROOT + '/common/realms');
  const errorCodes = require(ROOT + '/common/error_codes');
  const ldap = require(ROOT + '/ldap/ldap_server');
  const applications = require(ROOT + '/common/applications');
  const adminActions = require(ROOT + '/admin-core/admin_actions');
  const tlsClient = require(ROOT + '/common/tls_client_certificates');
  const xmldsig = require(ROOT + '/common/crypto_impl/xmldsig.js');
  const stsCrypto = require(ROOT + '/common/crypto');
  const authn = require(ROOT + '/authn/authn');
  const saml2sso = require(ROOT + '/saml/saml2_sso');
  const spMetadata = require(ROOT + '/saml/sp_metadata');
  const WebWsProtection = require(ROOT + '/ws-trust/web_ws_protection');
  const kit = require('./tools/saml_signing_kit');
  const xmldom = require('@xmldom/xmldom');
  const wstrustModule = require(ROOT + '/ws-trust/wstrust');
  const wstrust = new wstrustModule.WsTrust(
    wstrustModule.WsTrust.defaultDeps());
  const direct = new saml2sso.Saml2Sso(saml2sso.Saml2Sso.defaultDeps());

  await keystore.start();
  if (!realms.get(REALM)) {
    realms.create({ id: REALM, name: REALM,
                    description: 'Created by ' + __filename });
  }
  realms.setOverride(REALM, 'keys.signerModel', 'hybrid-groups');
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
  // A realm's group keys are made in the background, and XML is signed with
  // the per-algorithm RSA key until they exist: waited for here, or C5 and D3
  // race them.
  const groupKeys = await helpers.warmSignerGroups(REALM);
  t.check(groupKeys.length > 0, 'precondition: the realm holds its group keys',
          String(groupKeys.length));
  realms.setOverride(REALM, 'saml.signatureAlgorithm', 'ml-dsa-65');
  const inRealm = function (fn) {
    log.debug("Entering inRealm().");
    log.debug("Leaving inRealm().");
    return realms.run(realms.get(REALM), fn);
  };
  const inMode = async function (m, fn) {
    log.debug("Entering inMode(). " + m);
    config.setOverride('global.mode', m);
    try {
      log.debug("Leaving inMode().");
      return await fn();
    } finally {
      config.clearOverride('global.mode');
    }
  };
  const parseX = function (xml) {
    log.debug("Entering parseX().");
    log.debug("Leaving parseX().");
    return new xmldom.DOMParser().parseFromString(String(xml), 'text/xml');
  };
  const serial = function (node) {
    log.debug("Entering serial().");
    log.debug("Leaving serial().");
    return new xmldom.XMLSerializer().serializeToString(node);
  };
  const ctx = { actor: 'pqtester', via: 'test' };

  const made = await inRealm(async function () {
    ldap.createUser('pqalice', { invent: false });
    const out = [applications.createApplication({ identifier: APP,
      protocols: ['wstrust'],
      fields: { oauthClientId: APP, wstrustAppliesTo: [BACK] } }),
                 applications.createApplication({ identifier: 'pqsigner',
      protocols: ['wstrust'], fields: { oauthClientId: 'pqsigner' } })];
    out.push(applications.updateApplication(APP, { mode: 'set',
      attribute: 'wstrustAcceptEncryptedElements', value: 'TRUE' }));
    return out;
  });
  t.check(made.every(function (one) {
    return one && one.ok;
  }), 'precondition: the person and the applications exist',
          JSON.stringify(made));
  // -------------------------------------------------------------------------
  // A. ISSUANCE
  // -------------------------------------------------------------------------
  const signing = {};
  for (const alg of ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']) {
    const r = await inRealm(function () {
      return adminActions.usersAction({ action: 'issue-signing-certificate',
        user: 'pqalice', password: 'correct horse battery', keyAlg: alg,
        label: alg }, ctx);
    });
    const issued = r && r.ok ? (r.issued || r.certificate || r) : null;
    const pem = issued && (issued.certificatePem ||
      (r.certificate && r.certificate.certificatePem));
    const facts = pem ? stsCrypto.certificateFacts(pem) : {};
    t.check(r && r.ok && pem && new nodeCrypto.X509Certificate(pem)
              .publicKey.asymmetricKeyType === alg &&
            JSON.stringify(facts.keyUsage) === '["digitalSignature"]' &&
            !!(r.files && r.files.pkcs12 && r.files.pkcs12.base64),
            'A1. ' + alg + ': a person\'s message-signing certificate, ' +
            'digitalSignature only, with its PKCS#12',
            JSON.stringify(r && (r.errors || Object.keys(r))));
  }
  const appSigned = await inRealm(function () {
    return adminActions.applicationsAction({
      action: 'issue-signing-certificate', application: 'pqsigner',
      password: 'correct horse battery', keyAlg: 'ml-dsa-87' }, [], ctx);
  });
  t.check(appSigned && appSigned.ok,
          'A2. an application\'s message-signing certificate with ML-DSA-87',
          JSON.stringify(appSigned && appSigned.errors));
  const alice = await tlsClient.issue(REALM, { label: 'pq',
    keyAlg: 'ml-dsa-65', purpose: 'message-signing', username: 'pqalice' });
  t.check(alice.ok, 'precondition: an ML-DSA-65 message-signing ' +
          'certificate with its key', JSON.stringify(alice.errors || ''));
  signing.certPem = alice.ok ? alice.issued.certificatePem : '';
  signing.keyPem = alice.ok ? alice.issued.privateKeyPem : '';
  const tls = await tlsClient.issue(REALM, { label: 'pqtls',
    keyAlg: 'ml-dsa-65', purpose: 'tls-client', username: 'pqalice' });
  t.check(!tls.ok && errorCodes.codeOf(tls) === 'STS-PKI-0169',
          'A3. a TLS client certificate is still not issued with ML-DSA ' +
          '(STS-PKI-0169)', JSON.stringify(tls.errors || ''));

  const kemKeys = {};
  for (const alg of ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024']) {
    const r = await inRealm(function () {
      return pki.issueEncryptionKeyPair(undefined, {
        identifier: 'pq-' + alg, encryptionHolder: 'application',
        keyAlg: alg, commonName: 'pq-' + alg + '-encrypt' });
    });
    const pem = r && r.ok ? r.issued.certificatePem : '';
    const facts = pem ? stsCrypto.certificateFacts(pem) : {};
    let opens = false;
    try {
      opens = nodeCrypto.createPrivateKey(r.issued.privateKeyPem)
        .asymmetricKeyType === alg;
    } catch (e) {
      log.debug("Caught in childBody(): " + ((e && e.message) || e));
      opens = false;
    }
    t.check(r && r.ok && new nodeCrypto.X509Certificate(pem).publicKey
              .asymmetricKeyType === alg &&
            JSON.stringify(facts.keyUsage) === '["keyEncipherment"]' && opens,
            'A4. ' + alg + ': an application encryption key pair, ' +
            'keyEncipherment alone (RFC 9935)',
            JSON.stringify(r && (r.errors || facts.keyUsage)));
    kemKeys[alg] = r && r.ok ? { certPem: pem,
                                 keyPem: r.issued.privateKeyPem } : null;
  }
  const fedKem = await inRealm(function () {
    return pki.issueEncryptionKeyPair(undefined, {
      identifier: 'pq-federation', keyAlg: 'ml-kem-768' });
  });
  t.check(!fedKem.ok && errorCodes.codeOf(fedKem) === 'STS-PKI-0192',
          'A5. any other holder\'s encryption key pair is still not ML-KEM ' +
          '(STS-PKI-0192)', JSON.stringify(fedKem.errors || ''));
  const appKey = await inRealm(function () {
    return adminActions.applicationsAction({
      action: 'issue-wstrust-decryption-key', application: APP,
      keyAlg: 'ml-kem-768' }, [], ctx);
  });
  const appPem = appKey && appKey.ok
    ? appKey.wstrustDecryption.certificatePem : '';
  t.check(appKey && appKey.ok && appKey.wstrustDecryption.certificate
            .keyType === 'ml-kem-768' &&
          JSON.stringify(appKey.wstrustDecryption.certificate.keyUsage) ===
            '["keyEncipherment"]',
          'A6. issue-wstrust-decryption-key with ml-kem-768 gives the ' +
          'application an ML-KEM-768 decryption key pair',
          JSON.stringify(appKey && (appKey.errors ||
                                    appKey.wstrustDecryption)));
  const pair = kemKeys['ml-kem-1024'];
  const checked = stsCrypto.decryptionKeyPairProblem(pair.certPem,
                                                     pair.keyPem);
  const crossed = stsCrypto.decryptionKeyPairProblem(pair.certPem,
    kemKeys['ml-kem-768'].keyPem);
  t.check(checked.ok && checked.keyType === 'ml-kem-1024' &&
          !crossed.ok && /mismatch|algorithm/.test(crossed.problem),
          'A7. an ML-KEM pair is a decryption key pair; another key is not',
          JSON.stringify([checked, crossed]));

  // -------------------------------------------------------------------------
  // B. XML ENCRYPTION
  // -------------------------------------------------------------------------
  const plain = '<x:Secret xmlns:x="urn:pq-test">quantum-safe</x:Secret>';
  for (const alg of ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024']) {
    const keys = kemKeys[alg];
    const sealed = stsCrypto.encryptElement(plain, keys.certPem,
      { bare: true, algorithm: 'aes256-gcm', keyTransport: 'rsa-oaep' });
    for (const m of ['development', 'product']) {
      const opened = await inMode(m, function () {
        return stsCrypto.decryptElement(sealed, keys.keyPem);
      });
      t.check(sealed.indexOf('Algorithm="' + MORE + alg + '"') > 0 &&
              /HKDFParams/.test(sealed) && opened.ok &&
              opened.xml === plain && opened.keyTransport === alg,
              'B1. ' + alg + ' (' + m + '): encapsulated, derived with ' +
              'HKDF, and opened', JSON.stringify(opened));
    }
    const engineOpened = xmldsig.decryptXml(sealed, {
      kem: engineKem(nodeCrypto.createPrivateKey(keys.keyPem)),
      kemPrivateKey: Buffer.from([1]) });
    t.check(engineOpened === plain,
            'B2. ' + alg + ': the engine (the debugger\'s) opens what this ' +
            'service encrypted', String(engineOpened).slice(0, 200));
    const raw = new nodeCrypto.X509Certificate(keys.certPem).publicKey
      .export({ format: 'raw-public' });
    const fromEngine = xmldsig.encryptXml(plain, { keyAlg: MORE + alg,
      dataAlg: AES256GCM, kem: engineKem(null), kemPublicKey: raw });
    const read = stsCrypto.decryptElement(fromEngine, keys.keyPem);
    t.check(read.ok && read.xml === plain && read.keyTransport === alg,
            'B3. ' + alg + ': this service opens what the engine encrypted ' +
            '(a DEREncodedKeyValue recipient)', JSON.stringify(read));
    const handle = stsCrypto.wssKeyValueHandle(Buffer.from(raw)
      .toString('base64'));
    const spki = stsCrypto.wssKeyValueHandle(new nodeCrypto.X509Certificate(
      keys.certPem).publicKey.export({ format: 'der', type: 'spki' })
      .toString('base64'));
    t.check(!!handle && handle === spki &&
            stsCrypto.wssCertificateHandles(keys.certPem).indexOf(handle) >= 0,
            'B4. ' + alg + ': a DEREncodedKeyValue, raw or SPKI, names the ' +
            'certificate\'s pk: handle', handle);
  }
  const k768 = kemKeys['ml-kem-768'];
  const sealed768 = stsCrypto.encryptElement(plain, k768.certPem,
    { bare: true, algorithm: 'aes256-gcm' });
  const doctor = function (fn) {
    log.debug("Entering doctor().");
    const doc = parseX(sealed768);
    fn(doc);
    log.debug("Leaving doctor().");
    return serial(doc);
  };
  const keyCipher = function (doc) {
    log.debug("Entering keyCipher().");
    const key = doc.getElementsByTagNameNS(XENC, 'EncryptedKey')[0];
    log.debug("Leaving keyCipher().");
    return key.getElementsByTagNameNS(XENC, 'CipherValue')[0];
  };
  const negatives = [
    ['B5. a short ML-KEM ciphertext', 'STS-KEYS-0277', 'product',
     function (doc) {
       const cv = keyCipher(doc);
       cv.textContent = Buffer.from(cv.textContent, 'base64').subarray(1)
         .toString('base64');
     }, k768.keyPem],
    ['B6. no KeyDerivationMethod', 'STS-KEYS-0278', 'product',
     function (doc) {
       const kdm = doc.getElementsByTagNameNS('*', 'KeyDerivationMethod')[0];
       kdm.parentNode.removeChild(kdm);
     }, k768.keyPem],
    ['B6. a KeyLength that is not the cipher\'s', 'STS-KEYS-0278', 'product',
     function (doc) {
       doc.getElementsByTagNameNS('*', 'KeyLength')[0].textContent = '16';
     }, k768.keyPem],
    ['B7. a key of another parameter set', 'STS-KEYS-0279', 'product',
     function () {
       return null;
     }, kemKeys['ml-kem-512'].keyPem],
    ['B8. HMAC-SHA-1 as the PRF, in product', 'STS-KEYS-0280', 'product',
     function (doc) {
       doc.getElementsByTagNameNS('*', 'PRF')[0].setAttribute('Algorithm',
                                                              HMAC_SHA1);
     }, k768.keyPem],
    ['B9. the wrong ML-KEM-768 key: the GCM tag refuses it', 'STS-KEYS-0022',
     'product', function () {
       return null;
     }, null]
  ];
  const stranger = await inRealm(function () {
    return pki.issueEncryptionKeyPair(undefined, {
      identifier: 'pq-stranger', encryptionHolder: 'application',
      keyAlg: 'ml-kem-768' });
  });
  for (const row of negatives) {
    const r = await inMode(row[2], function () {
      return stsCrypto.decryptElement(doctor(row[3]),
        row[4] || stranger.issued.privateKeyPem);
    });
    t.check(!r.ok && errorCodes.codeOf(r) === row[1],
            row[0] + ' is ' + row[1], JSON.stringify(r));
  }
  const rsaCert = stsCrypto.selfSignedRsaCertificate({ commonName: 'pq-rsa',
                                                       bits: 3072 });
  const rsaSealed = stsCrypto.encryptElement(plain, rsaCert.certPem,
    { bare: true, keyTransport: 'rsa-oaep' });
  const rsaOpened = stsCrypto.decryptElement(rsaSealed,
                                             rsaCert.privateKeyPem);
  t.check(/xmlenc11#rsa-oaep/.test(rsaSealed) &&
          !/xmldsig-more#ml-kem/.test(rsaSealed) && rsaOpened.ok &&
          rsaOpened.keyTransport === 'rsa-oaep',
          'B10. an RSA recipient is still RSA-OAEP key transport',
          rsaSealed.slice(0, 300));

  // -------------------------------------------------------------------------
  // C. WS-TRUST
  // -------------------------------------------------------------------------
  const ask = function (m, xml) {
    log.debug("Entering ask(). " + m);
    log.debug("Leaving ask().");
    return inMode(m, function () {
      return inRealm(async function () {
        const req = {};
        await wstrust.prepareMessageSignature(req, parseX(xml));
        return wstrust.handleRst(xml, 'application/soap+xml', {
          base: BASE,
          connection: { socket: null, revocation: null,
                        signature: req.stsMessageSignature || null } });
      });
    });
  };
  const brief = function (r) {
    log.debug("Entering brief().");
    log.debug("Leaving brief().");
    return JSON.stringify({ status: r.status, errorCode: r.errorCode,
                            body: String(r.body || '').slice(0, 700) });
  };
  // The RST encrypted in place: this service's form (the Body's content) or
  // the engine's (the RST element, its recipient a DEREncodedKeyValue).
  const sealedBody = function (xml, engine) {
    log.debug("Entering sealedBody().");
    const doc = parseX(xml);
    const body = doc.getElementsByTagNameNS(SOAP12, 'Body')[0];
    let inner = '';
    for (let i = 0; i < body.childNodes.length; i++) {
      inner += serial(body.childNodes[i]);
    }
    let data;
    if (engine) {
      data = parseX(xmldsig.encryptXml(inner, { keyAlg: MORE + 'ml-kem-768',
        dataAlg: AES256GCM, kem: engineKem(null),
        kemPublicKey: new nodeCrypto.X509Certificate(appPem).publicKey
          .export({ format: 'raw-public' }) })).documentElement;
    } else {
      data = parseX(stsCrypto.encryptElement(inner, appPem,
        { bare: true, algorithm: 'aes256-gcm' })).documentElement;
      data.setAttribute('Type', XENC + 'Content');
    }
    data.setAttribute('Id', 'ED-body');
    while (body.firstChild) {
      body.removeChild(body.firstChild);
    }
    body.appendChild(doc.importNode(data, true));
    log.debug("Leaving sealedBody().");
    return serial(doc);
  };
  const signedBy = function (xml) {
    log.debug("Entering signedBy().");
    const key = nodeCrypto.createPrivateKey(signing.keyPem);
    const signed = xmldsig.signWsSecurity(xml, { sigAlg: MORE + 'ml-dsa-65',
      signTimestamp: true, keyInfoXml: '',
      signer: function (octets) {
        log.debug("Entering signer().");
        log.debug("Leaving signer().");
        return nodeCrypto.sign(null, Buffer.from(octets, 'binary'), key);
      } });
    log.debug("Leaving signedBy().");
    return signed.replace(/<ds:KeyInfo\/>|<ds:KeyInfo>[\s\S]*?<\/ds:KeyInfo>/,
      '<ds:KeyInfo><wsse:SecurityTokenReference><wsse:Reference ' +
      'URI="#x509" ValueType="' + X509V3 + '"/>' +
      '</wsse:SecurityTokenReference></ds:KeyInfo>');
  };
  let r = await ask('development', sealedBody(envelope({ who: 'pqalice' }),
                                              false));
  t.check(r.status === HttpStatus.OK && />pqalice</.test(String(r.body)),
          'C1. a request whose Body is encrypted to the application\'s ' +
          'ML-KEM-768 key, in this service\'s form, is answered', brief(r));
  r = await ask('development', sealedBody(envelope({ who: 'pqalice' }), true));
  t.check(r.status === HttpStatus.OK && />pqalice</.test(String(r.body)),
          'C2. and in the engine\'s form, its recipient a ' +
          'DEREncodedKeyValue', brief(r));
  r = await ask('product', signedBy(envelope({ certPem: signing.certPem })));
  t.check(r.status === HttpStatus.OK && />pqalice</.test(String(r.body)),
          'C3. product: a request signed with ML-DSA-65 authenticates the ' +
          'person', brief(r));
  r = await ask('product', signedBy(sealedBody(envelope(
    { certPem: signing.certPem }), false)));
  t.check(r.status === HttpStatus.OK && />pqalice</.test(String(r.body)),
          'C4. product: signed with ML-DSA-65 over a Body encrypted to ' +
          'ML-KEM-768', brief(r));

  const set = function (attribute, value) {
    log.debug("Entering set(). " + attribute);
    log.debug("Leaving set().");
    return inRealm(function () {
      if (Array.isArray(value)) {
        const app = applications.get(APP);
        [].concat((app && app.fields && app.fields[attribute]) || [])
          .forEach(function (one) {
            applications.updateApplication(APP, { mode: 'remove',
              attribute: attribute, value: one });
          });
        return value.every(function (one) {
          const out = applications.updateApplication(APP, { mode: 'add',
            attribute: attribute, value: one });
          return !!(out && out.ok);
        });
      }
      const out = applications.updateApplication(APP, { mode: 'set',
        attribute: attribute, value: value });
      return !!(out && out.ok);
    });
  };
  const tokenPemOf = function (body) {
    log.debug("Entering tokenPemOf().");
    const found = /<wsse:BinarySecurityToken[^>]*X509v3[^>]*>([^<]+)</
      .exec(String(body));
    log.debug("Leaving tokenPemOf().");
    return found ? '-----BEGIN CERTIFICATE-----\n' +
      (found[1].match(/.{1,64}/g) || []).join('\n') +
      '\n-----END CERTIFICATE-----\n' : '';
  };
  t.check(set('wstrustSignResponse', 'true'),
          'precondition: the application signs its answers');
  for (const m of ['development', 'product']) {
    r = await ask(m, signedBy(envelope({ certPem: signing.certPem })));
    const pem = tokenPemOf(r.body);
    const v = pem ? stsCrypto.verifyWsSecuritySignature(String(r.body),
                                                         { certPem: pem })
                  : { ok: false, why: 'no token' };
    t.check(r.status === HttpStatus.OK && v.ok &&
            String(r.body).indexOf('Algorithm="' + MORE + 'ml-dsa-65"') > 0 &&
            String(r.body).indexOf('Algorithm="' + SHA384 + '"') > 0 &&
            new nodeCrypto.X509Certificate(pem).publicKey
              .asymmetricKeyType === 'ml-dsa-65',
            'C5. ' + m + ': the answer is signed with the realm\'s ML-DSA-65 ' +
            'key, SHA-384 references, and verifies',
            (v.why || '') + ' ' + brief(r));
  }
  const recipient = kemKeys['ml-kem-768'];
  t.check(set('wstrustEncryptResponse', 'true') &&
          set('wstrustEncryptResponseElements', WebWsProtection.expressions(
            'wstrustEncryptResponseElements', 'body')) &&
          set('wstrustEncryptionCertificate', recipient.certPem),
          'precondition: the application\'s answers are encrypted to an ' +
          'ML-KEM-768 certificate');
  // The Body opened with the recipient's key and put back, as a receiver
  // does before it verifies the signature made first.
  const opened = function (body) {
    log.debug("Entering opened().");
    const doc = parseX(body);
    const data = doc.getElementsByTagNameNS(XENC, 'EncryptedData')[0];
    const out = stsCrypto.decryptElement(String(body), recipient.keyPem);
    if (!data || !out.ok) {
      log.debug("Leaving opened(). Not opened.");
      return { xml: '', why: JSON.stringify(out) };
    }
    const holder = parseX('<w xmlns:wst="' + WST + '">' + out.xml + '</w>')
      .documentElement;
    const parent = data.parentNode;
    while (holder.firstChild) {
      parent.insertBefore(doc.importNode(holder.firstChild, true), data);
      holder.removeChild(holder.firstChild);
    }
    parent.removeChild(data);
    const keys = doc.getElementsByTagNameNS(XENC, 'EncryptedKey');
    for (let i = keys.length - 1; i >= 0; i--) {
      keys[i].parentNode.removeChild(keys[i]);
    }
    log.debug("Leaving opened().");
    return { xml: serial(doc), keyTransport: out.keyTransport };
  };
  // Product's paranoid PKI asks a CA-issued recipient for an authority in
  // the encryption-recipient truststore, an RSA one alike; the realm's own
  // CA is not in it, so the product half runs with that check off — it is
  // `certificate_trust.js`' to assert, and nothing post-quantum.
  realms.setOverride(REALM, 'pki.paranoid', 'off');
  for (const m of ['development', 'product']) {
    r = await ask(m, signedBy(envelope({ certPem: signing.certPem })));
    const body = String(r.body);
    const open = r.status === HttpStatus.OK ? opened(body) : { xml: '', why:
      '' };
    const v = open.xml ? stsCrypto.verifyWsSecuritySignature(open.xml,
      { certPem: tokenPemOf(open.xml) }) : { ok: false };
    t.check(r.status === HttpStatus.OK && /<xenc:EncryptedData/.test(body) &&
            body.indexOf('Algorithm="' + MORE + 'ml-kem-768"') > 0 &&
            !/>pqalice</.test(body) && open.keyTransport === 'ml-kem-768' &&
            />pqalice</.test(open.xml) && v.ok,
            'C6. ' + m + ': signed with ML-DSA-65, then encrypted to the ' +
            'ML-KEM-768 recipient; opened, the signature verifies',
            (open.why || '') + ' ' + (v.why || '') + ' ' + brief(r));
  }
  realms.clearOverride(REALM, 'pki.paranoid');
  set('wstrustEncryptResponse', '');
  set('wstrustEncryptResponseElements', []);
  set('wstrustEncryptionCertificate', '');
  set('wstrustSignResponse', '');

  // -------------------------------------------------------------------------
  // D. SAML
  // -------------------------------------------------------------------------
  const dsaPem = signing.certPem;
  t.check(spMetadata.certificateProblem(recipient.certPem) === '' &&
          spMetadata.certificateProblem(dsaPem) !== '',
          'D1. an ML-KEM certificate can be encrypted to; an ML-DSA one ' +
          'cannot', spMetadata.certificateProblem(dsaPem));
  const sp = 'https://pq-sp.example/saml';
  const entity = '<md:EntityDescriptor xmlns:md="' + NS_MD + '" ID="_pq' +
    nodeCrypto.randomBytes(4).toString('hex') + '" entityID="' + sp + '">' +
    '<md:SPSSODescriptor protocolSupportEnumeration="' + NS_SAMLP + '">' +
    '<md:KeyDescriptor use="encryption"><ds:KeyInfo xmlns:ds="' + DSNS +
    '"><ds:X509Data><ds:X509Certificate>' + stripPem(recipient.certPem) +
    '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>' +
    '<md:AssertionConsumerService Binding="' + B_POST + '" ' +
    'Location="https://pq-sp.example/acs" index="0"/>' +
    '</md:SPSSODescriptor></md:EntityDescriptor>';
  const uploaded = await inRealm(function () {
    const created = applications.createApplication({ identifier: sp,
      kind: 'saml2-service-provider', protocol: 'SAML 2.0',
      fields: { samlEntityId: sp } });
    return created && created.ok ? spMetadata.upload(sp, entity) : created;
  });
  t.check(uploaded && uploaded.ok,
          'D2. metadata whose use="encryption" key is ML-KEM-768 is ' +
          'consumed', JSON.stringify(uploaded && uploaded.errors));
  const cookies = [];
  const session = inRealm(function () {
    return authn.startSession({
      req: null,
      getHeader: function () {
        log.debug("Entering getHeader().");
        log.debug("Leaving getHeader().");
        return cookies.slice();
      },
      setHeader: function (name, value) {
        log.debug("Entering setHeader().");
        cookies.length = 0;
        [].concat(value).forEach(function (one) {
          cookies.push(one);
        });
        log.debug("Leaving setHeader().");
      }
    }, 'pqalice', [], '1', 'Test', {});
  });
  for (const m of ['development', 'product']) {
    const res = await inMode(m, function () {
      return inRealm(async function () {
        const out = kit.fakeRes();
        await direct.issueSignInResponse(out, {
          request: direct.readAuthnRequest('<samlp:AuthnRequest ' +
            'xmlns:samlp="' + NS_SAMLP + '" xmlns:saml="' + NS_SAML +
            '" ID="_pq' + m + '" Version="2.0" IssueInstant="' +
            new Date().toISOString() + '" Destination="https://idp.test/' +
            'saml2/sso"><saml:Issuer>' + sp + '</saml:Issuer>' +
            '</samlp:AuthnRequest>'),
          session: session, spEntityId: sp,
          idpEntityId: 'https://idp.test/saml2/metadata',
          acsUrl: 'https://pq-sp.example/acs', binding: B_POST,
          relayState: '' });
        return out;
      });
    });
    const found = /name="SAMLResponse" value="([^"]+)"/.exec(res.body);
    const xml = found ? Buffer.from(found[1], 'base64').toString('utf8') : '';
    const assertion = stsCrypto.decryptElement(xml, recipient.keyPem);
    const verdict = assertion.ok ? inRealm(function () {
      return helpers.verifyOwnXml(assertion.xml, { element: 'Assertion' });
    }) : null;
    t.check(/EncryptedAssertion/.test(xml) && !/<saml:Assertion\b/.test(xml) &&
            xml.indexOf('Algorithm="' + MORE + 'ml-kem-768"') > 0 &&
            assertion.ok &&
            assertion.xml.indexOf('Algorithm="' + MORE + 'ml-dsa-65"') > 0 &&
            verdict && verdict.ok,
            'D3. ' + m + ': the assertion is signed with ML-DSA-65 and ' +
            'encrypted to the service provider\'s ML-KEM-768 key, and ' +
            'opens and verifies', JSON.stringify(verdict) + ' ' +
            xml.slice(0, 400));
  }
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
  clean.STS_HTTPS = 'false';
  const result = childProcess.spawnSync(process.execPath, [__filename], {
    cwd: ROOT, env: clean, encoding: 'utf8', timeout: 300000,
    maxBuffer: 64 * 1024 * 1024
  });
  const line = String(result.stdout || '').split('\n').filter(function (one) {
    return one.indexOf(MARK) === 0;
  })[0];
  if (!line) {
    log.debug("Leaving spawnChild(). No result.");
    return { error: 'the child produced no result (exit ' + result.status +
                    '): ' + String(result.stderr || '').slice(-1500) };
  }
  log.debug("Leaving spawnChild().");
  return { rows: JSON.parse(line.slice(MARK.length)) };
}

function run(t) {
  log.debug("Entering run().");
  const got = spawnChild();
  if (got.error) {
    log.debug("Leaving run(). The child failed.");
    throw new Error(got.error);
  }
  got.rows.forEach(function (row) {
    t.check(row.ok, row.what, row.detail);
  });
  log.debug("Leaving run().");
}

if (process.env[CHILD_FLAG] === '1' && require.main === module) {
  childBody().then(function (rows) {
    process.stdout.write('\n' + MARK + JSON.stringify(rows) + '\n');
    process.exit(0);
  }, function (e) {
    process.stderr.write('child failed: ' + String((e && e.stack) || e) +
                         '\n');
    process.exit(1);
  });
}

module.exports = {
  name: 'wstrust_saml_pqc',
  describe: 'WS-Trust and SAML end to end with post-quantum keys: ML-DSA ' +
            'message-signing certificates and response signatures, ML-KEM ' +
            'XML Encryption to an application\'s decryption key, a ' +
            'response recipient and a service provider, in this ' +
            'service\'s and the debugger engine\'s wire form (#2601)',
  run: run
};
