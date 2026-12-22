// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: xml_signature_key_and_structure.js
//
// ===========================================================================
// WHAT AN ENVELOPED XML SIGNATURE IS VERIFIED WITH, AND WHICH OF ITS PARTS
// (2026-12-02).
//
// `common/crypto.js`'s `verifyXmlSignature()` judges a signature's
// algorithms and Reference, then hands the engine
// (`common/crypto_impl/xmldsig.js`'s `verifyXml()`) the caller's key. The
// claims:
//
//   A. a call naming no certificate and no public key (absent, '', null) is
//      refused STS-KEYS-0265, before anything is read, even though the
//      document's own KeyInfo carries the certificate that signed it; the
//      same call naming that certificate verifies; and
//      `verifyXmlElementSignature()` refuses the same way;
//   B. a Transforms or Transform outside the XML Signature namespace is
//      refused STS-KEYS-0266, by `verifyXmlSignature()` and by the engine,
//      with and without an allow list, before the signature value is asked
//      about; a ds:Transform outside the allow list is STS-KEYS-0266 too;
//   C. a ds:Signature carrying a SignedInfo or SignatureValue in another
//      namespace ahead of its own, or two of either, is refused STS-KEYS-0267
//      by `verifyXmlSignature()` and by the engine, even with a verifier that
//      answers yes to anything — the engine never verifies a SignedInfo
//      other than the one the policy judged;
//   D. the element digested is the element the caller reads: a genuine
//      signature over another element of the same ID is refused
//      STS-KEYS-0013, wherever that element is put.
// ===========================================================================

const nodeCrypto = require('crypto');

const stsCrypto = require('../common/crypto');
const errorCodes = require('../common/error_codes');
const kit = require('./tools/saml_signing_kit');

const log = require('bunyan').createLogger({
  name: 'xml_signature_key_and_structure',
  level: process.env.LOG_LEVEL || 'info' });

const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
const DS = 'http://www.w3.org/2000/09/xmldsig#';
const XPATH = 'http://www.w3.org/TR/1999/REC-xpath-19991116';

function request(id) {
  log.debug("Entering request().");
  log.debug("Leaving request().");
  return '<samlp:AuthnRequest ' +
    'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ' +
    'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="' + id + '" ' +
    'Version="2.0" IssueInstant="2026-12-02T00:00:00Z">' +
    '<saml:Issuer>https://sp.example.test/</saml:Issuer>' +
    '</samlp:AuthnRequest>';
}

// The verdict's code and outcome, for a check's detail.
function said(v) {
  log.debug("Entering said().");
  log.debug("Leaving said().");
  return JSON.stringify([!!(v && v.ok), errorCodes.codeOf(v) || '',
                         (v && v.why) || '']);
}

// The engine on its own, with the signature as `verifyXmlSignature()` hands
// it over and a verifier that answers yes to anything: what it refuses here
// it refuses on structure, not on cryptography.
function engine(signed, allowed) {
  log.debug("Entering engine().");
  const sig = signed.slice(signed.indexOf('<ds:Signature'),
                           signed.indexOf('</ds:Signature>') +
                           '</ds:Signature>'.length);
  // The signed element with its signature taken out, as
  // `verifyXmlSignature()` hands it over (the enveloped transform's own
  // effect, XMLDSIG section 6.6.4).
  const opts = {
    referencedXml: signed.replace(sig, ''),
    verifier: function () {
      return true;
    }
  };
  if (allowed) {
    opts.allowedTransforms = [DS + 'enveloped-signature',
                              'http://www.w3.org/2001/10/xml-exc-c14n#'];
  }
  const out = stsCrypto.xmldsig.verifyXml(sig, opts);
  log.debug("Leaving engine().");
  return out;
}

function keyCases(t, key, signed) {
  log.debug("Entering keyCases().");
  t.log.info('=== A. a key the caller names, never the document\'s ===');
  t.check(stsCrypto.verifyXmlSignature(signed,
    { element: 'AuthnRequest', certPem: key.cert.pem }).ok,
          'A0. the signature verifies against the certificate that made it');
  const unnamed = [
    ['absent', {}],
    ['empty', { certPem: '', publicKeyPem: '' }],
    ['null', { certPem: null, publicKeyPem: null }],
    ['undefined', { certPem: undefined }]
  ];
  unnamed.forEach(function (row, i) {
    const v = stsCrypto.verifyXmlSignature(signed,
      Object.assign({ element: 'AuthnRequest' }, row[1]));
    t.check(!v.ok && errorCodes.codeOf(v) === 'STS-KEYS-0265' &&
            v.signatureValid === undefined,
            'A' + (i + 1) + '. with the certificate ' + row[0] + ' it is ' +
            'refused STS-KEYS-0265, although its KeyInfo carries the ' +
            'certificate that signed it', said(v));
  });
  const xmldom = require('@xmldom/xmldom');
  const root = new xmldom.DOMParser().parseFromString(signed, 'text/xml')
    .documentElement;
  const element = stsCrypto.verifyXmlElementSignature(root, {});
  t.check(!element.ok && errorCodes.codeOf(element) === 'STS-KEYS-0265',
          'A5. verifyXmlElementSignature() with no certificate is refused ' +
          'STS-KEYS-0265', said(element));
  t.check(stsCrypto.verifyXmlElementSignature(root,
    { certPem: key.cert.pem }).ok,
          'A6. and verifies with the certificate named');
  log.debug("Leaving keyCases().");
}

function transformCases(t, key, signed) {
  log.debug("Entering transformCases().");
  t.log.info('=== B. transforms outside the XML Signature namespace ===');
  const foreignTransform = signed.replace('</ds:Transforms>',
    '<x:Transform xmlns:x="urn:example:x" Algorithm="' + XPATH + '">' +
    '<x:XPath>not(ancestor-or-self::saml:Issuer)</x:XPath></x:Transform>' +
    '</ds:Transforms>');
  const foreignTransforms = signed
    .replace('<ds:Transforms>', '<x:Transforms xmlns:x="urn:example:x">' +
             '<x:Transform Algorithm="' + XPATH + '"/></x:Transforms>' +
             '<ds:Transforms>');
  const foreignWrapper = signed
    .replace('<ds:Transforms>', '<x:Transforms xmlns:x="urn:example:x" ' +
             'xmlns:ds="' + DS + '">')
    .replace('</ds:Transforms>', '</x:Transforms>');
  const cases = [
    ['a non-ds Transform inside ds:Transforms', foreignTransform],
    ['a non-ds Transforms beside the ds one', foreignTransforms],
    ['ds:Transform children of a non-ds Transforms', foreignWrapper]
  ];
  cases.forEach(function (row, i) {
    const v = stsCrypto.verifyXmlSignature(row[1],
      { element: 'AuthnRequest', certPem: key.cert.pem });
    t.check(!v.ok && errorCodes.codeOf(v) === 'STS-KEYS-0266' &&
            !v.signatureValid,
            'B' + (i + 1) + '. ' + row[0] + ' is refused STS-KEYS-0266',
            said(v));
    const listed = engine(row[1], true);
    const unlisted = engine(row[1], false);
    t.check(listed.valid === false && listed.foreignTransform === true &&
            unlisted.valid === false && unlisted.foreignTransform === true,
            'B' + (i + 1) + 'e. and the engine refuses it with and without ' +
            'an allow list, before a verifier that says yes is asked',
            JSON.stringify([listed.error, unlisted.error]));
  });
  // A ds:Transform the list does not hold: refused by the list, its own
  // code since this change.
  const xpath = signed.replace('</ds:Transforms>',
    '<ds:Transform Algorithm="' + XPATH + '"><ds:XPath>1</ds:XPath>' +
    '</ds:Transform></ds:Transforms>');
  const listedOut = stsCrypto.verifyXmlSignature(xpath,
    { element: 'AuthnRequest', certPem: key.cert.pem });
  t.check(!listedOut.ok && errorCodes.codeOf(listedOut) === 'STS-KEYS-0266',
          'B4. a ds:Transform outside the allow list is refused ' +
          'STS-KEYS-0266', said(listedOut));
  t.check(engine(signed, true).valid === true &&
          engine(signed, false).valid === true,
          'B5. the unaltered signature passes the engine both ways (the ' +
          'refusals above are the transforms, not the harness)');
  log.debug("Leaving transformCases().");
}

function structureCases(t, key, signed) {
  log.debug("Entering structureCases().");
  t.log.info('=== C. one ds:SignedInfo, one ds:SignatureValue ===');
  const signedInfo = signed.slice(signed.indexOf('<ds:SignedInfo>'),
    signed.indexOf('</ds:SignedInfo>') + '</ds:SignedInfo>'.length);
  // A SignedInfo in another namespace, ahead of the real one, whose
  // reference names nothing and whose digest is of nothing.
  const decoy = signedInfo
    .replace('<ds:SignedInfo>', '<x:SignedInfo xmlns:x="urn:example:x">')
    .replace('</ds:SignedInfo>', '</x:SignedInfo>')
    .replace('URI="#_c1"', 'URI=""');
  const foreignFirst = signed.replace('<ds:SignedInfo>',
                                      decoy + '<ds:SignedInfo>');
  const twoSignedInfo = signed.replace('<ds:SignedInfo>',
                                       signedInfo + '<ds:SignedInfo>');
  const value = signed.slice(signed.indexOf('<ds:SignatureValue>'),
    signed.indexOf('</ds:SignatureValue>') + '</ds:SignatureValue>'.length);
  const twoValues = signed.replace('<ds:SignatureValue>',
    '<ds:SignatureValue>AAAA</ds:SignatureValue><ds:SignatureValue>');
  const foreignValue = signed.replace('<ds:SignatureValue>',
    value.replace('<ds:SignatureValue>',
                  '<x:SignatureValue xmlns:x="urn:example:x">')
      .replace('</ds:SignatureValue>', '</x:SignatureValue>') +
    '<ds:SignatureValue>');
  const cases = [
    ['a SignedInfo in another namespace ahead of the ds one', foreignFirst],
    ['two ds:SignedInfo', twoSignedInfo],
    ['two ds:SignatureValue', twoValues],
    ['a SignatureValue in another namespace beside the ds one', foreignValue]
  ];
  cases.forEach(function (row, i) {
    const v = stsCrypto.verifyXmlSignature(row[1],
      { element: 'AuthnRequest', certPem: key.cert.pem });
    t.check(!v.ok && errorCodes.codeOf(v) === 'STS-KEYS-0267',
            'C' + (i + 1) + '. ' + row[0] + ' is refused STS-KEYS-0267',
            said(v));
    const out = engine(row[1], true);
    t.check(out.valid === false && out.structureRefused === true,
            'C' + (i + 1) + 'e. and the engine refuses it on structure, ' +
            'with a verifier that answers yes to anything',
            JSON.stringify(out.error));
  });
  const parts = stsCrypto.xmldsig.signatureParts(null);
  t.check(!!parts.problem && !parts.signedInfo,
          'C5. signatureParts() of nothing is a problem, not an element');
  log.debug("Leaving structureCases().");
}

// A signature by `key` over `body` (canonical already, ID `_d1`), whose one
// Reference carries no enveloped-signature transform, inside `root`.
function signedElsewhere(key, body, root, inside) {
  log.debug("Entering signedElsewhere().");
  const exc = 'http://www.w3.org/2001/10/xml-exc-c14n#';
  const digest = nodeCrypto.createHash('sha256').update(body)
    .digest('base64');
  const info = '<ds:SignedInfo xmlns:ds="' + DS + '">' +
    '<ds:CanonicalizationMethod Algorithm="' + exc + '">' +
    '</ds:CanonicalizationMethod>' +
    '<ds:SignatureMethod Algorithm="' + RSA_SHA256 + '">' +
    '</ds:SignatureMethod><ds:Reference URI="#_d1"><ds:Transforms>' +
    '<ds:Transform Algorithm="' + exc + '"></ds:Transform>' +
    '</ds:Transforms><ds:DigestMethod ' +
    'Algorithm="http://www.w3.org/2001/04/xmlenc#sha256">' +
    '</ds:DigestMethod><ds:DigestValue>' + digest + '</ds:DigestValue>' +
    '</ds:Reference></ds:SignedInfo>';
  const value = nodeCrypto.sign('sha256', Buffer.from(info), key.privateKey)
    .toString('base64');
  const signature = '<ds:Signature xmlns:ds="' + DS + '">' + info +
    '<ds:SignatureValue>' + value + '</ds:SignatureValue>' +
    (inside ? '<ds:Object>' + body + '</ds:Object>' : '') +
    '</ds:Signature>';
  log.debug("Leaving signedElsewhere().");
  return root.replace('</samlp:AuthnRequest>', signature +
                      (inside ? '' : body) + '</samlp:AuthnRequest>');
}

function elementCases(t) {
  log.debug("Entering elementCases().");
  t.log.info('=== D. the element digested is the element read ===');
  const pair = nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
  const publicKeyPem = pair.publicKey.export({ type: 'spki', format: 'pem' });
  const body = '<app:Body xmlns:app="urn:example:app" ID="_d1">b</app:Body>';
  // In its canonical form already, so that its text is what is digested.
  const root = '<samlp:AuthnRequest ' +
    'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_d1">r' +
    '</samlp:AuthnRequest>';
  [['in the Signature\'s ds:Object', true, 'STS-KEYS-0267'],
   ['beside the Signature', false, 'STS-KEYS-0013']].forEach(function (row, i) {
    const xml = signedElsewhere(pair, body, root, row[1]);
    const v = stsCrypto.verifyXmlSignature(xml,
      { element: 'AuthnRequest', publicKeyPem: publicKeyPem });
    t.check(!v.ok && errorCodes.codeOf(v) === row[2],
            'D' + (i + 1) + '. a genuine signature over another element of ' +
            'the root\'s ID, ' + row[0] + ', is refused ' + row[2],
            said(v));
  });
  // The control: the same construction over the root itself verifies, so the
  // refusals above are about WHICH element was signed.
  const own = signedElsewhere(pair, root, root, false)
    .replace(root + '</samlp:AuthnRequest>', '</samlp:AuthnRequest>');
  const control = stsCrypto.verifyXmlSignature(own,
    { element: 'AuthnRequest', publicKeyPem: publicKeyPem });
  t.check(control.ok, 'D3. the same construction over the root itself ' +
          'verifies', said(control));
  // THE SIGNATURE HOLDS A SIGNATURE. The enveloped transform takes it out
  // of what is digested, so what is put in it later is not covered.
  const saml = 'xmlns="urn:oasis:names:tc:SAML:2.0:assertion"';
  const added = '<NameID ' + saml + '>mallory</NameID>';
  [['a ds:Object', '<ds:Object>' + added + '</ds:Object>', 'Object'],
   ['a NameID', added, 'NameID'],
   ['a NameID in the ds namespace', '<ds:NameID>mallory</ds:NameID>',
    'NameID'],
   ['a NameID in its KeyInfo', '<ds:KeyInfo><ds:KeyValue>' + added +
     '</ds:KeyValue></ds:KeyInfo>', 'NameID'],
   ['Conditions in a foreign SignedInfo', '<SignedInfo ' + saml +
     '><Conditions/></SignedInfo>', 'SignedInfo']
  ].forEach(function (row, i) {
    const v = stsCrypto.verifyXmlSignature(
      own.replace('</ds:Signature>', row[1] + '</ds:Signature>'),
      { element: 'AuthnRequest', publicKeyPem: publicKeyPem });
    t.check(!v.ok && errorCodes.codeOf(v) === 'STS-KEYS-0267' &&
            v.why.indexOf(row[2]) >= 0,
            'D' + (i + 4) + '. a verified signature with ' + row[0] +
            ' added to it is refused STS-KEYS-0267', said(v));
  });
  const named = stsCrypto.verifyXmlSignature(
    own.replace('</ds:Signature>', '<ds:KeyInfo><ds:KeyName>k</ds:KeyName>' +
      '<ds:X509Data><ds:X509SubjectName>CN=k</ds:X509SubjectName>' +
      '</ds:X509Data></ds:KeyInfo></ds:Signature>'),
    { element: 'AuthnRequest', publicKeyPem: publicKeyPem });
  t.check(named.ok, 'D9. one with an ordinary KeyInfo verifies (the control)',
          said(named));
  log.debug("Leaving elementCases().");
}

function run(t) {
  log.debug("Entering run().");
  const key = kit.keyFor(['xml-key-structure', RSA_SHA256, 'rsa',
                          { modulusLength: 2048 }, { hash: 'sha256' }]);
  keyCases(t, key, kit.signEnveloped(stsCrypto, request('_a1'), key));
  transformCases(t, key, kit.signEnveloped(stsCrypto, request('_b1'), key));
  structureCases(t, key, kit.signEnveloped(stsCrypto, request('_c1'), key));
  elementCases(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'xml_signature_key_and_structure',
  describe: 'an enveloped XML signature is verified only with a key the ' +
            'caller names (STS-KEYS-0265), refuses a Transforms or Transform ' +
            'outside the XML Signature namespace (STS-KEYS-0266) and a ' +
            'Signature with a second or foreign SignedInfo or ' +
            'SignatureValue (STS-KEYS-0267), and digests the element the ' +
            'caller reads and no other',
  run: run
};
