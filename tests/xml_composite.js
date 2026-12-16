// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: xml_composite.js
//
// ===========================================================================
// COMPOSITE ML-DSA AND COMPOSITE ML-KEM ON EVERY XML SURFACE (#2696, rcbj's
// decisions of 2026-12-12).
//
// RFC 10073's ML-DSA-65-ES384 and ML-DSA-87-ES384 as XML signatures, and
// draft-ietf-lamps-pq-composite-kem's MLKEM768-X25519, MLKEM768-ECDH-P256
// and MLKEM1024-ECDH-P384 as XML Encryption key encapsulations, under the
// provisional identifiers `algorithm_registry.js`'s PROVISIONAL_XML holds,
// each ENABLED PER XML SURFACE (`<surface>.xmlComposites`) and off by
// default. Asserted:
//
//   A. off by default: every surface's `xmlComposites` and
//      `signatureAlgorithm` are empty; a composite is refused outside every
//      surface and on a surface that does not list it (STS-KEYS-0296), to
//      sign, verify, encrypt and decrypt; a surface that chose a composite
//      it does not list signs with saml.signatureAlgorithm; the realm-wide
//      lists never offer one;
//   B. the identifiers: the five URIs, in one constant, labelled
//      provisional; the engine's tables hold them;
//   C. signatures, per surface (WS-Trust, SAML 2.0, SAML 1.1,
//      WS-Federation) and per composite: the realm's derived key is
//      certified under its classical XML Issuing CA, the surface's choice
//      signs with it, the signature verifies on that surface, a different
//      composite certificate does not verify it, another surface that does
//      not list it refuses it, and a tampered document fails;
//   D. encryption, per surface and per composite KEM: an application
//      encryption key pair is issued (keyEncipherment), a uploaded pair is
//      a decryption key pair and a crossed one is not, encryptElement()
//      encapsulates to it under the provisional URI with HKDF and
//      AES-256-GCM, decryptElement() opens it, the wrong key of the right
//      type is refused (STS-KEYS-0022), a key of another composite is
//      refused (STS-KEYS-0279), a short ciphertext (STS-KEYS-0277), and a
//      surface that does not list it refuses both ways; the WS-Security
//      `pk:` handle of the certificate is its DEREncodedKeyValue's;
//   E. SAML 2.0 end to end: metadata whose use="encryption" key is a
//      composite ML-KEM is consumed, and the assertion is signed with
//      ML-DSA-87-ES384 and encrypted to that key, and opens and verifies;
//   F. concurrency: one derivation and one certificate however many ask at
//      once; four surfaces interleaved over awaits each keep their own
//      answer; parallel encryptions and decryptions;
//   G. the route middleware puts a request on its surface;
//   H. the published vectors (RFC 10073's, draft-ietf-lamps-pq-composite-
//      kem-24's Appendix G, as the debugger's tests/fixtures holds them):
//      each signature verifies under its XML method from its certificate,
//      each KEM vector decapsulates to its secret, and what this service
//      encrypts to a vector's certificate opens with its private key.
//
// IN A CHILD PROCESS, for `wstrust_saml_pqc.js`'s reason: it loads the
// stack and builds a certificate authority, both process state `run.js`
// shares with every other file.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const nodeCrypto = require('crypto');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const CHILD_FLAG = 'STS_XML_COMPOSITE_CHILD';
const MARK = 'XML-COMPOSITE-CHILD ';

const NS = 'http://www.w3.org/2026/08/xmldsig-more#';
const XENC = 'http://www.w3.org/2001/04/xmlenc#';
const DSNS = 'http://www.w3.org/2000/09/xmldsig#';
const HKDF = 'http://www.w3.org/2021/04/xmldsig-more#hkdf';
const AES256GCM = 'http://www.w3.org/2009/xmlenc11#aes256-gcm';
const NS_SAMLP = 'urn:oasis:names:tc:SAML:2.0:protocol';
const NS_SAML = 'urn:oasis:names:tc:SAML:2.0:assertion';
const NS_MD = 'urn:oasis:names:tc:SAML:2.0:metadata';
const B_POST = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST';
const SURFACES = ['wstrust', 'saml2', 'saml11', 'wsfed'];
const SIGS = ['ML-DSA-65-ES384', 'ML-DSA-87-ES384'];
const KEMS = ['ml-kem-768-x25519', 'ml-kem-768-p256', 'ml-kem-1024-p384'];
const URIS = {
  'ML-DSA-65-ES384': NS + 'ml-dsa-65-es384',
  'ML-DSA-87-ES384': NS + 'ml-dsa-87-es384',
  'ml-kem-768-x25519': NS + 'ml-kem-768-x25519',
  'ml-kem-768-p256': NS + 'ml-kem-768-p256',
  'ml-kem-1024-p384': NS + 'ml-kem-1024-p384'
};

const log = require('bunyan').createLogger({
  name: 'xml_composite',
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

// A SAML 2.0 assertion to sign, its ID fresh.
function assertionXml() {
  log.debug("Entering assertionXml().");
  const id = '_c' + nodeCrypto.randomBytes(8).toString('hex');
  log.debug("Leaving assertionXml().");
  return '<saml:Assertion xmlns:saml="' + NS_SAML + '" ID="' + id +
    '" Version="2.0" IssueInstant="' + new Date().toISOString() + '">' +
    '<saml:Issuer>https://idp.test/saml2/metadata</saml:Issuer>' +
    '<saml:Subject><saml:NameID>composite-alice</saml:NameID>' +
    '</saml:Subject></saml:Assertion>';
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
  const stsCrypto = require(ROOT + '/common/crypto');
  const signaturePolicy = require(ROOT + '/common/signature_policy');
  const registry = require(ROOT + '/common/crypto_impl/algorithm_registry');
  const xmldsig = require(ROOT + '/common/crypto_impl/xmldsig.js');
  const documentSettings = require(ROOT + '/saml/document_settings');
  const authn = require(ROOT + '/authn/authn');
  const saml2sso = require(ROOT + '/saml/saml2_sso');
  const spMetadata = require(ROOT + '/saml/sp_metadata');
  const kit = require('./tools/saml_signing_kit');
  const direct = new saml2sso.Saml2Sso(saml2sso.Saml2Sso.defaultDeps());

  await keystore.start();
  await pki.start({ realmIds: [''],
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
  await pki.ensureScope(realms.currentId());
  const on = signaturePolicy.withXmlSurface;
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
  const enable = function (surface, list, signature) {
    log.debug("Entering enable(). " + surface);
    if (list === null) {
      config.clearOverride(surface + '.xmlComposites');
    } else {
      config.setOverride(surface + '.xmlComposites', list.join(','));
    }
    if (signature === null || signature === undefined) {
      config.clearOverride(surface + '.signatureAlgorithm');
    } else {
      config.setOverride(surface + '.signatureAlgorithm', signature);
    }
    log.debug("Leaving enable().");
  };
  const codeOfThrow = function (fn) {
    log.debug("Entering codeOfThrow().");
    try {
      fn();
    } catch (e) {
      log.debug("Caught in codeOfThrow(): " + ((e && e.message) || e));
      log.debug("Leaving codeOfThrow(). Threw.");
      return errorCodes.codeOf(e) || 'threw: ' + e.message;
    }
    log.debug("Leaving codeOfThrow(). Did not throw.");
    return '';
  };

  // -------------------------------------------------------------------------
  // A. OFF BY DEFAULT
  // -------------------------------------------------------------------------
  SURFACES.forEach(function (s) {
    t.check(String(config.value(s + '.xmlComposites') || '') === '' &&
            String(config.value(s + '.signatureAlgorithm') || '') === '' &&
            on(s, function () {
              return signaturePolicy.xmlComposites();
            }).length === 0,
            'A1. ' + s + ': no composite is enabled by default, and the ' +
            'surface signs with saml.signatureAlgorithm');
  });
  const outside = signaturePolicy.xmlCompositeCause('ML-DSA-65-ES384');
  t.check(outside && outside.code === 'STS-KEYS-0296' &&
          signaturePolicy.xmlSurface() === '',
          'A2. outside every XML surface a composite is refused ' +
          '(STS-KEYS-0296)', JSON.stringify(outside));
  const notListed = on('saml2', function () {
    return [signaturePolicy.signCause('xml', URIS['ML-DSA-87-ES384']),
            signaturePolicy.acceptCause('xml', URIS['ML-DSA-87-ES384'])];
  });
  t.check(notListed.every(function (one) {
    return one && one.code === 'STS-KEYS-0296';
  }), 'A3. a surface that does not list a composite neither signs with nor ' +
      'accepts it', JSON.stringify(notListed));
  enable('saml11', [], 'ml-dsa-65-es384');
  const fellBack = on('saml11', function () {
    return [helpers.xmlSignatureChoice().name,
            documentSettings.signatureOptions().sigAlg];
  });
  t.check(fellBack[0] !== 'ml-dsa-65-es384' &&
          fellBack[1] !== URIS['ML-DSA-65-ES384'],
          'A4. a surface that chose a composite it does not list signs with ' +
          'saml.signatureAlgorithm (STS-CORE-0190)', JSON.stringify(fellBack));
  enable('saml11', null, null);
  const realmWide = config.SETTINGS.filter(function (row) {
    return row.key === 'saml.signatureAlgorithms' ||
      row.key === 'saml.acceptedSignatureAlgorithms';
  });
  t.check(realmWide.length === 2 && realmWide.every(function (row) {
    return SIGS.every(function (alg) {
      return row.csvValues.indexOf(alg) < 0;
    }) && row.csvValues.indexOf('ML-DSA-65') >= 0;
  }), 'A5. the realm-wide XML signing and accepted lists never offer a ' +
      'composite', JSON.stringify(realmWide.map(function (row) {
        return row.csvValues;
      })));
  const kemCert = await pki.issueEncryptionKeyPair(undefined, {
    identifier: 'composite-a', encryptionHolder: 'application',
    keyAlg: 'ml-kem-768-p256', commonName: 'composite-a-encrypt' });
  const sealOff = codeOfThrow(function () {
    on('wsfed', function () {
      return stsCrypto.encryptElement('<x:A xmlns:x="urn:x">1</x:A>',
        kemCert.issued.certificatePem, { bare: true,
                                          algorithm: 'aes256-gcm' });
    });
  });
  t.check(kemCert.ok && sealOff === 'STS-KEYS-0296',
          'A6. encrypting to a composite ML-KEM recipient is refused where ' +
          'the surface does not list it', sealOff + ' ' +
          JSON.stringify(kemCert.errors || ''));

  // -------------------------------------------------------------------------
  // B. THE IDENTIFIERS
  // -------------------------------------------------------------------------
  const ids = registry.provisionalXmlIds();
  t.check(Object.keys(URIS).every(function (name) {
    return ids.ids[name] === URIS[name];
  }) && Object.keys(ids.ids).length === 5 &&
          /draft-ietf-lamps-pq-composite-kem/.test(ids.revision.kems) &&
          /10073/.test(ids.revision.signatures),
          'B1. the five provisional URIs, in one constant',
          JSON.stringify(ids));
  t.check(SIGS.every(function (alg) {
    const m = xmldsig.SIG_METHODS[URIS[alg]];
    return m && m.provisional && m.alg === alg && /provisional/.test(m.label);
  }) && KEMS.every(function (kem) {
    const m = xmldsig.KEM_METHODS[URIS[kem]];
    return m && m.provisional && /provisional/.test(m.label);
  }), 'B2. the engine holds each, labelled provisional');

  // -------------------------------------------------------------------------
  // C. SIGNATURES, PER SURFACE AND PER COMPOSITE
  // -------------------------------------------------------------------------
  // A REPORT ASKS FOR NO CERTIFICATE (#2767): the same decision, and the key
  // is still uncertified after it.
  const pending = SURFACES.map(function (s) {
    enable(s, [SIGS[0]], SIGS[0].toLowerCase());
    const read = on(s, function () {
      return helpers.xmlSignatureChoice({ read: true });
    });
    enable(s, null, null);
    return read;
  });
  const unasked = helpers.xmlCompositeKeyFor(helpers.stsKeysFor(), SIGS[0]);
  t.check(pending.every(function (one) {
    return one.wanted === SIGS[0].toLowerCase() && one.name !== one.wanted &&
      one.view === null;
  }) && !pki.publishedCertificateFor(realms.currentId(), 'xml',
    'xml/' + SIGS[0], unasked.publicJwk.kid),
          'C0. a report of an uncertified composite names what signs instead ' +
          'and what it waits for, and asks for no certificate',
          JSON.stringify(pending));
  const certified = {};
  for (const alg of SIGS) {
    const done = await helpers.certifyXmlCompositeKey(undefined, alg);
    const derived = helpers.xmlCompositeKeyFor(helpers.stsKeysFor(), alg);
    const held = pki.publishedCertificateFor(realms.currentId(), 'xml',
      'xml/' + alg, derived.publicJwk.kid);
    const issuer = held ? new nodeCrypto.X509Certificate(
      held.chainPem[0] || held.certificatePem) : null;
    const issuerType = issuer ? String(issuer.publicKey.asymmetricKeyType)
      : '';
    t.check(done && done.ok && held && /rsa|ec/.test(issuerType) &&
            JSON.stringify(stsCrypto.certificateFacts(held.certificatePem)
              .keyUsage).indexOf('digitalSignature') >= 0,
            'C1. ' + alg + ': the realm\'s derived key is certified under ' +
            'its classical XML Issuing CA (' + issuerType + ')',
            JSON.stringify(done));
    certified[alg] = held ? held.certificatePem : '';
  }
  for (const s of SURFACES) {
    for (const alg of SIGS) {
      const other = SIGS.filter(function (one) {
        return one !== alg;
      })[0];
      enable(s, [alg], alg.toLowerCase());
      const signed = on(s, function () {
        const choice = helpers.xmlSignatureChoice();
        const read = helpers.xmlSignatureChoice({ read: true });
        t.check(read.name === choice.name && read.wanted === '' &&
                read.view === null,
                'C2a. ' + s + ' ' + alg + ': a report names the algorithm ' +
                'the signer uses, and carries no key', read.name);
        const how = documentSettings.signatureOptions();
        const view = helpers.STS.xmlSigner;
        return { name: choice.name, sigAlg: how.sigAlg,
                 xml: stsCrypto.signXml(assertionXml(), {
                   privateKey: view.privateKey, certPem: view.certPem,
                   sigAlg: how.sigAlg, c14nAlg: how.c14nAlg,
                   what: 'a composite test assertion' }) };
      });
      const verified = on(s, function () {
        return stsCrypto.verifyXmlSignature(signed.xml,
          { element: 'Assertion', certPem: certified[alg] });
      });
      const own = on(s, function () {
        return helpers.verifyOwnXml(signed.xml, { element: 'Assertion' });
      });
      enable(s, [alg, other], alg.toLowerCase());
      const wrongKey = on(s, function () {
        return stsCrypto.verifyXmlSignature(signed.xml,
          { element: 'Assertion', certPem: certified[other] });
      });
      const tampered = on(s, function () {
        return stsCrypto.verifyXmlSignature(signed.xml.replace(
          'composite-alice', 'composite-mallory'),
          { element: 'Assertion', certPem: certified[alg] });
      });
      enable(s, null, null);
      const elsewhere = SURFACES.filter(function (one) {
        return one !== s;
      })[0];
      const refused = on(elsewhere, function () {
        return stsCrypto.verifyXmlSignature(signed.xml,
          { element: 'Assertion', certPem: certified[alg] });
      });
      t.check(signed.name === alg.toLowerCase() &&
              signed.sigAlg === URIS[alg] &&
              signed.xml.indexOf('Algorithm="' + URIS[alg] + '"') > 0 &&
              verified && verified.ok && own && own.ok,
              'C2. ' + s + ' / ' + alg + ': the surface signs with it and ' +
              'the signature verifies there',
              JSON.stringify([signed.name, verified, own]).slice(0, 600));
      t.check(wrongKey && !wrongKey.ok && tampered && !tampered.ok,
              'C3. ' + s + ' / ' + alg + ': the other composite\'s ' +
              'certificate and a tampered document do not verify',
              JSON.stringify([wrongKey, tampered]).slice(0, 600));
      t.check(refused && !refused.ok &&
              (errorCodes.codeOf(refused) === 'STS-KEYS-0296' ||
               /provisional/.test(String(refused.why || ''))),
              'C4. ' + s + ' / ' + alg + ': ' + elsewhere + ', which does ' +
              'not list it, refuses it', JSON.stringify(refused));
    }
  }

  // -------------------------------------------------------------------------
  // D. ENCRYPTION, PER SURFACE AND PER COMPOSITE KEM
  // -------------------------------------------------------------------------
  const plain = '<x:Secret xmlns:x="urn:composite-test">hybrid</x:Secret>';
  const pairs = {};
  for (const kem of KEMS) {
    const mine = await pki.issueEncryptionKeyPair(undefined, {
      identifier: 'composite-' + kem, encryptionHolder: 'application',
      keyAlg: kem, commonName: 'composite-' + kem + '-encrypt' });
    const stranger = await pki.issueEncryptionKeyPair(undefined, {
      identifier: 'stranger-' + kem, encryptionHolder: 'application',
      keyAlg: kem, commonName: 'stranger-' + kem + '-encrypt' });
    const facts = mine.ok
      ? stsCrypto.certificateFacts(mine.issued.certificatePem) : {};
    t.check(mine.ok && stranger.ok &&
            JSON.stringify(facts.keyUsage) === '["keyEncipherment"]',
            'D1. ' + kem + ': an application encryption key pair, ' +
            'keyEncipherment alone', JSON.stringify(mine.errors ||
                                                    facts.keyUsage));
    pairs[kem] = { certPem: mine.issued.certificatePem,
                   keyPem: mine.issued.privateKeyPem,
                   strangerKeyPem: stranger.issued.privateKeyPem };
    const checked = stsCrypto.decryptionKeyPairProblem(
      pairs[kem].certPem, pairs[kem].keyPem);
    const crossed = stsCrypto.decryptionKeyPairProblem(
      pairs[kem].certPem, pairs[kem].strangerKeyPem);
    t.check(checked.ok && checked.keyType === kem && !crossed.ok &&
            crossed.problem === 'mismatch',
            'D2. ' + kem + ': the pair is a decryption key pair; another ' +
            'key is not', JSON.stringify([checked, crossed]));
  }
  for (const s of SURFACES) {
    enable(s, KEMS, null);
    for (const kem of KEMS) {
      const pair = pairs[kem];
      const other = KEMS.filter(function (one) {
        return one !== kem;
      })[0];
      const sealed = on(s, function () {
        return stsCrypto.encryptElement(plain, pair.certPem,
          { bare: true, algorithm: 'aes256-gcm' });
      });
      const results = await inMode('product', function () {
        return on(s, function () {
          const doctored = sealed.replace(/(<xenc:EncryptedKey[\s\S]*?<xenc:CipherValue>)([^<]+)/,
            function (whole, head, value) {
              return head + Buffer.from(value, 'base64').subarray(1)
                .toString('base64');
            });
          return {
            opened: stsCrypto.decryptElement(sealed, pair.keyPem),
            wrong: stsCrypto.decryptElement(sealed, pair.strangerKeyPem),
            crossed: stsCrypto.decryptElement(sealed, pairs[other].keyPem),
            short: stsCrypto.decryptElement(doctored, pair.keyPem)
          };
        });
      });
      t.check(sealed.indexOf('Algorithm="' + URIS[kem] + '"') > 0 &&
              sealed.indexOf(HKDF) > 0 && sealed.indexOf(AES256GCM) > 0 &&
              results.opened.ok && results.opened.xml === plain &&
              results.opened.keyTransport === kem,
              'D3. ' + s + ' / ' + kem + ': encapsulated under the ' +
              'provisional URI with HKDF and AES-256-GCM, and opened',
              JSON.stringify(results.opened).slice(0, 400));
      t.check(!results.wrong.ok &&
              errorCodes.codeOf(results.wrong) === 'STS-KEYS-0022' &&
              !results.crossed.ok &&
              errorCodes.codeOf(results.crossed) === 'STS-KEYS-0279' &&
              !results.short.ok &&
              errorCodes.codeOf(results.short) === 'STS-KEYS-0277',
              'D4. ' + s + ' / ' + kem + ': the wrong key of its type ' +
              '(STS-KEYS-0022), a key of another composite (0279) and a ' +
              'short ciphertext (0277) are refused',
              JSON.stringify([results.wrong, results.crossed,
                              results.short]).slice(0, 600));
    }
    enable(s, null, null);
    const decryptOff = on(s, function () {
      return stsCrypto.decryptElement(on('saml2', function () {
        enable('saml2', KEMS, null);
        const out = stsCrypto.encryptElement(plain,
          pairs['ml-kem-1024-p384'].certPem,
          { bare: true, algorithm: 'aes256-gcm' });
        enable('saml2', null, null);
        return out;
      }), pairs['ml-kem-1024-p384'].keyPem);
    });
    t.check(!decryptOff.ok &&
            errorCodes.codeOf(decryptOff) === 'STS-KEYS-0296',
            'D5. ' + s + ', not listing it, refuses to decrypt a composite ' +
            'ML-KEM (STS-KEYS-0296)', JSON.stringify(decryptOff));
  }
  const handles = KEMS.every(function (kem) {
    const spki = stsCrypto.parseCertificate(pairs[kem].certPem).raw;
    const handle = stsCrypto.wssCertificateHandles(pairs[kem].certPem)
      .filter(function (one) {
        return /^pk:/.test(one);
      })[0];
    const fromKeyValue = stsCrypto.wssKeyValueHandle(
      stsCrypto.recipientPublicKey(pairs[kem].certPem).export(
        { format: 'der', type: 'spki' }).toString('base64'));
    return spki && handle && handle === fromKeyValue;
  });
  t.check(handles, 'D6. a composite ML-KEM certificate\'s pk: handle is ' +
          'its DEREncodedKeyValue\'s');
  t.check(spMetadata.certificateProblem(pairs['ml-kem-768-x25519'].certPem)
            === '' && spMetadata.certificateProblem(certified[SIGS[0]]) !== '',
          'D7. a composite ML-KEM certificate can be encrypted to; a ' +
          'composite ML-DSA one cannot');

  // -------------------------------------------------------------------------
  // E. SAML 2.0 END TO END
  // -------------------------------------------------------------------------
  const recipient = pairs['ml-kem-1024-p384'];
  const sp = 'https://composite-sp.example/saml';
  const entity = '<md:EntityDescriptor xmlns:md="' + NS_MD + '" ID="_cs' +
    nodeCrypto.randomBytes(4).toString('hex') + '" entityID="' + sp + '">' +
    '<md:SPSSODescriptor protocolSupportEnumeration="' + NS_SAMLP + '">' +
    '<md:KeyDescriptor use="encryption"><ds:KeyInfo xmlns:ds="' + DSNS +
    '"><ds:X509Data><ds:X509Certificate>' + stripPem(recipient.certPem) +
    '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>' +
    '<md:AssertionConsumerService Binding="' + B_POST + '" ' +
    'Location="https://composite-sp.example/acs" index="0"/>' +
    '</md:SPSSODescriptor></md:EntityDescriptor>';
  const created = applications.createApplication({ identifier: sp,
    kind: 'saml2-service-provider', protocol: 'SAML 2.0',
    fields: { samlEntityId: sp } });
  const uploaded = created && created.ok ? spMetadata.upload(sp, entity)
    : created;
  t.check(uploaded && uploaded.ok,
          'E1. metadata whose use="encryption" key is a composite ML-KEM ' +
          'is consumed', JSON.stringify(uploaded && uploaded.errors));
  ldap.createUser('composite-alice', { invent: false });
  const cookies = [];
  const session = authn.startSession({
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
  }, 'composite-alice', [], '1', 'Test', {});
  enable('saml2', ['ML-DSA-87-ES384', 'ml-kem-1024-p384'],
         'ml-dsa-87-es384');
  for (const m of ['development', 'product']) {
    const res = await inMode(m, function () {
      return on('saml2', async function () {
        const out = kit.fakeRes();
        await direct.issueSignInResponse(out, {
          request: direct.readAuthnRequest('<samlp:AuthnRequest ' +
            'xmlns:samlp="' + NS_SAMLP + '" xmlns:saml="' + NS_SAML +
            '" ID="_cs' + m + '" Version="2.0" IssueInstant="' +
            new Date().toISOString() + '" Destination="https://idp.test/' +
            'saml2/sso"><saml:Issuer>' + sp + '</saml:Issuer>' +
            '</samlp:AuthnRequest>'),
          session: session, spEntityId: sp,
          idpEntityId: 'https://idp.test/saml2/metadata',
          acsUrl: 'https://composite-sp.example/acs', binding: B_POST,
          relayState: '' });
        return out;
      });
    });
    const found = /name="SAMLResponse" value="([^"]+)"/.exec(res.body);
    const xml = found ? Buffer.from(found[1], 'base64').toString('utf8') : '';
    const assertion = on('saml2', function () {
      return stsCrypto.decryptElement(xml, recipient.keyPem);
    });
    const verdict = assertion.ok ? on('saml2', function () {
      return stsCrypto.verifyXmlSignature(assertion.xml,
        { element: 'Assertion', certPem: certified['ML-DSA-87-ES384'] });
    }) : null;
    t.check(/EncryptedAssertion/.test(xml) &&
            xml.indexOf('Algorithm="' + URIS['ml-kem-1024-p384'] + '"') > 0 &&
            assertion.ok && assertion.xml.indexOf('Algorithm="' +
              URIS['ML-DSA-87-ES384'] + '"') > 0 && verdict && verdict.ok,
            'E2. ' + m + ': the assertion is signed with ML-DSA-87-ES384 and ' +
            'encrypted to the service provider\'s composite ML-KEM key, and ' +
            'opens and verifies', JSON.stringify(verdict) + ' ' +
            String(res.body || '').slice(0, 300) + ' ' + xml.slice(0, 300));
  }
  enable('saml2', null, null);

  // -------------------------------------------------------------------------
  // F. CONCURRENCY
  // -------------------------------------------------------------------------
  const many = await Promise.all(Array.from({ length: 8 }, function () {
    return helpers.certifyXmlCompositeKey(undefined, 'ML-DSA-65-ES384');
  }));
  const kids = new Set(Array.from({ length: 8 }, function () {
    return helpers.xmlCompositeKeyFor(helpers.stsKeysFor(),
      'ML-DSA-65-ES384').publicJwk.kid;
  }));
  t.check(many.every(function (one) {
    return one && one.ok;
  }) && kids.size === 1,
          'F1. eight certifications at once: every one answers, over one ' +
          'derived key', JSON.stringify(many.slice(0, 2)));
  SURFACES.forEach(function (s, i) {
    enable(s, [KEMS[i % KEMS.length]], null);
  });
  const interleaved = await Promise.all(SURFACES.map(function (s, i) {
    return on(s, async function () {
      const seen = [];
      for (let n = 0; n < 5; n++) {
        await new Promise(function (resolve) {
          setImmediate(resolve);
        });
        seen.push(signaturePolicy.xmlSurface() + ':' +
                  signaturePolicy.xmlComposites().join(','));
      }
      const kem = KEMS[i % KEMS.length];
      const sealed = stsCrypto.encryptElement(plain, pairs[kem].certPem,
        { bare: true, algorithm: 'aes256-gcm' });
      await new Promise(function (resolve) {
        setImmediate(resolve);
      });
      const opened = stsCrypto.decryptElement(sealed, pairs[kem].keyPem);
      return { s: s, seen: seen, opened: opened.ok && opened.xml === plain };
    });
  }));
  t.check(interleaved.every(function (one, i) {
    return one.opened && one.seen.every(function (x) {
      return x === one.s + ':' + KEMS[i % KEMS.length];
    });
  }), 'F2. four surfaces interleaved over awaits each keep their own ' +
      'surface and composites, and encrypt and decrypt in parallel',
          JSON.stringify(interleaved).slice(0, 600));
  SURFACES.forEach(function (s) {
    enable(s, null, null);
  });

  // -------------------------------------------------------------------------
  // H. THE PUBLISHED VECTORS, AND THE DEBUGGER'S RULES (rcbj/id-proto-
  // debugger#683): RFC 10073's for the two signatures, draft-ietf-lamps-pq-
  // composite-kem-24's Appendix G for the three KEMs, copied from the
  // debugger's tests/fixtures/composite_xml_vectors.json.
  // -------------------------------------------------------------------------
  const vectors = require('./fixtures/composite_xml/vectors.json');
  const b64 = function (v) {
    log.debug("Entering b64().");
    log.debug("Leaving b64().");
    return Buffer.from(String(v), 'base64');
  };
  const certOf = function (x5c) {
    log.debug("Entering certOf().");
    log.debug("Leaving certOf().");
    return '-----BEGIN CERTIFICATE-----\n' +
      (String(x5c).match(/.{1,64}/g) || []).join('\n') +
      '\n-----END CERTIFICATE-----\n';
  };
  const SIG_OF = { 'id-MLDSA65-ECDSA-P384-SHA512': 'ML-DSA-65-ES384',
                   'id-MLDSA87-ECDSA-P384-SHA512': 'ML-DSA-87-ES384' };
  vectors.signatures.tests.forEach(function (v) {
    const algName = SIG_OF[v.tcId];
    const key = stsCrypto.recipientPublicKey(certOf(v.x5c));
    const ok = stsCrypto.verifyXmlSignatureValue(URIS[algName], key,
      b64(vectors.signatures.m), b64(v.s));
    const flipped = Buffer.from(b64(v.s));
    flipped[flipped.length - 1] ^= 1;
    const bad = stsCrypto.verifyXmlSignatureValue(URIS[algName], key,
      b64(vectors.signatures.m), flipped);
    t.check(algName && key && Buffer.from(key.raw).equals(b64(v.pk)) &&
            ok === true && bad === false,
            'H1. ' + v.tcId + ': RFC 10073\'s vector verifies under the XML ' +
            'method, its key read from the vector\'s certificate; a changed ' +
            'signature does not', JSON.stringify([!!key, ok, bad]));
  });
  const KEM_OF = { 'id-MLKEM768-X25519-SHA3-256': 'ML-KEM-768-X25519',
                   'id-MLKEM768-ECDH-P256-SHA3-256': 'ML-KEM-768-P256',
                   'id-MLKEM1024-ECDH-P384-SHA3-256': 'ML-KEM-1024-P384' };
  const pqcX509 = require(ROOT + '/common/crypto_impl/pqc_x509.js');
  vectors.kems.tests.forEach(function (v) {
    const x509Id = KEM_OF[v.tcId];
    const kem = x509Id.toLowerCase();
    const secret = Buffer.from(pqcX509.compositeKemDecapsulate(x509Id,
      b64(v.c), b64(v.dk)));
    const read = pqcX509.decodePkcs8(b64(v.dk_pkcs8));
    const publicOk = Buffer.from(pqcX509.publicFromPrivate(x509Id,
      b64(v.dk))).equals(b64(v.ek));
    const certKey = stsCrypto.recipientPublicKey(certOf(v.x5c));
    t.check(secret.equals(b64(v.k)) && read && read.alg === x509Id &&
            Buffer.from(read.priv).equals(b64(v.dk)) && publicOk &&
            certKey && certKey.asymmetricKeyType === kem &&
            Buffer.from(certKey.raw).equals(b64(v.ek)),
            'H2. ' + v.tcId + ': -24\'s vector decapsulates to its secret, ' +
            'its PKCS#8 and certificate read as that composite, and its ' +
            'public key is its private key\'s',
            JSON.stringify([secret.toString('base64'), read && read.alg,
                            publicOk, certKey && certKey.asymmetricKeyType]));
    const keyPem = '-----BEGIN PRIVATE KEY-----\n' +
      (String(v.dk_pkcs8).match(/.{1,64}/g) || []).join('\n') +
      '\n-----END PRIVATE KEY-----\n';
    enable('wstrust', [kem], null);
    const crossed = on('wstrust', function () {
      const sealed = stsCrypto.encryptElement(plain, certOf(v.x5c),
        { bare: true, algorithm: 'aes256-gcm' });
      const doc = new (require('@xmldom/xmldom').DOMParser)()
        .parseFromString(sealed, 'text/xml');
      const encryptedKey = doc.getElementsByTagNameNS(XENC,
                                                      'EncryptedKey')[0];
      const cv = encryptedKey.getElementsByTagNameNS(XENC,
                                                     'CipherValue')[0];
      const ct = Buffer.from(cv.textContent, 'base64');
      const info = sealed.indexOf(URIS[kem] + '|' + AES256GCM) >= 0 ||
        sealed.indexOf(Buffer.from(URIS[kem] + '|' + AES256GCM)
          .toString('base64')) >= 0;
      const mine = Buffer.from(pqcX509.compositeKemDecapsulate(x509Id, ct,
                                                               b64(v.dk)));
      return { opened: stsCrypto.decryptElement(sealed, keyPem),
               ctLength: ct.length, info: info,
               handle: stsCrypto.wssKeyValueHandle(b64(v.ek)
                 .toString('base64')) ===
                 stsCrypto.wssCertificateHandles(certOf(v.x5c))
                   .filter(function (one) {
                     return /^pk:/.test(one);
                   })[0],
               secretLength: mine.length };
    });
    enable('wstrust', null, null);
    const ctWanted = b64(v.c).length;
    t.check(crossed.opened.ok && crossed.opened.xml === plain &&
            crossed.ctLength === ctWanted && crossed.secretLength === 32 &&
            crossed.info && crossed.handle,
            'H3. ' + v.tcId + ': what this service encrypts to the ' +
            'vector\'s certificate is a ' + ctWanted + '-octet composite ' +
            'ciphertext, its HKDF info the KEM URI | the cipher URI, opened ' +
            'with the vector\'s private key; a raw DEREncodedKeyValue of ' +
            'the key names the certificate',
            JSON.stringify(crossed).slice(0, 400));
  });

  // -------------------------------------------------------------------------
  // G. THE ROUTE MIDDLEWARE
  // -------------------------------------------------------------------------
  const routed = await Promise.all(SURFACES.map(function (s) {
    return new Promise(function (resolve) {
      signaturePolicy.xmlSurfaceMiddleware(s)({}, {}, function () {
        setImmediate(function () {
          resolve(signaturePolicy.xmlSurface());
        });
      });
    });
  }));
  t.check(JSON.stringify(routed) === JSON.stringify(SURFACES) &&
          signaturePolicy.xmlSurface() === '',
          'G1. each surface\'s middleware puts its request, and what it ' +
          'awaits, on that surface', JSON.stringify(routed));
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
  name: 'xml_composite',
  describe: 'Composite ML-DSA signatures and composite ML-KEM encryption ' +
            'on every XML surface, enabled per surface under provisional ' +
            'identifiers, off by default (#2696)',
  run: run
};
