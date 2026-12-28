// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: xml_signed_element_reads.js
//
// ===========================================================================
// THE ELEMENT WHOSE SIGNATURE VERIFIED IS THE ELEMENT THAT IS READ
// (2026-11-30, ASVS 5.0.0 1.5.3).
//
// `common/crypto.js`'s `verifyXmlSignature()` used to verify "the first
// element of that name carrying a signature, anywhere in the document", and
// its callers then read the ROOT, the first child, or a regular expression
// over the raw text. So a document holding one genuine assertion signed by
// this realm could carry, beside or around it, an unsigned one naming
// somebody else, and the unsigned one was read. Each case below was accepted
// before the change:
//
//   A. GNAP's SAML subject assertion — the wrapper element, an unsigned root
//      Assertion around a signed one in <Advice>, and a comment inside the
//      NameID that exclusive canonicalization drops from what was signed;
//   B. WS-Trust's `checkedAssertion()` — the unsigned root around a signed
//      one;
//   C. the shared verifier's own answer, and the element verifier federation
//      now uses for the assertion it reads;
//   D. a genuine signature over another element of the root's ID, in the
//      Signature or beside it, is refused STS-KEYS-0013;
//   E. (2026-12-22) what a ds:Signature carries BESIDE its SignedInfo. The
//      enveloped-signature transform leaves the Signature out of the digest,
//      so nobody signed what is in it, and it stands ahead of the Subject:
//      a NameID put there verified and was the first one a reader found. A
//      Signature carrying anything but what XML Signature defines for it is
//      refused, whoever the caller is;
//   F. (2026-12-22) what WS-Trust reads of a DELEGATED assertion: its
//      audiences and its delegates come from the assertion that verified,
//      never from elements beside it in the OnBehalfOf; and the trust
//      namespace an answer is written in is one this service speaks.
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({
  name: 'xml_signed_element_reads',
  level: process.env.LOG_LEVEL || 'info' });

const nodeCrypto = require('crypto');
const stsCrypto = require('../common/crypto');
const errorCodes = require('../common/error_codes');

const NS_SAML = 'urn:oasis:names:tc:SAML:2.0:assertion';
const NS_DS = 'http://www.w3.org/2000/09/xmldsig#';
const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';

/**
 * Builds an unsigned SAML 2.0 assertion.
 *
 * @param {string} id - the ID attribute
 * @param {string} name - the NameID's text, written as given
 * @param {string} audience - the one Audience
 * @param {string} [issuer] - the Issuer, `https://idp.test` when omitted
 * @returns {string} the assertion
 */
function assertionXml(id, name, audience, issuer) {
  log.debug("Entering assertionXml().");
  const now = Date.now();
  const iso = function (ms) {
    log.debug("Entering iso().");
    log.debug("Leaving iso().");
    return new Date(now + ms).toISOString().replace(/\.\d+Z$/, 'Z');
  };
  log.debug("Leaving assertionXml().");
  return '<saml:Assertion xmlns:saml="' + NS_SAML + '" ID="' + id + '" ' +
    'Version="2.0" IssueInstant="' + iso(0) + '"><saml:Issuer>' +
    (issuer || 'https://idp.test') + '</saml:Issuer><saml:Subject>' +
    '<saml:NameID>' + name +
    '</saml:NameID></saml:Subject><saml:Conditions NotBefore="' +
    iso(-60000) + '" NotOnOrAfter="' + iso(120000) + '">' +
    '<saml:AudienceRestriction><saml:Audience>' + audience +
    '</saml:Audience></saml:AudienceRestriction></saml:Conditions>' +
    '</saml:Assertion>';
}

async function run(t) {
  log.debug("Entering run().");
  const helpers = require('../common/helpers');
  const xmldom = require('@xmldom/xmldom');
  const gnapSubject = require('../gnap/gnap_subject');
  const wstrust = require('../ws-trust/wstrust');
  const gnap = new gnapSubject.GnapSubject(
    gnapSubject.GnapSubject.defaultDeps());
  const STS = helpers.STS;
  const sign = function (xml) {
    log.debug("Entering sign().");
    log.debug("Leaving sign().");
    return stsCrypto.signXml(xml, {
      privateKeyPem: STS.xml.privateKeyPem, certPem: STS.xml.certPem,
      what: 'a test assertion' }).replace(/^<\?xml[^>]*\?>/, '');
  };
  const b64 = function (xml) {
    log.debug("Entering b64().");
    log.debug("Leaving b64().");
    return Buffer.from(xml, 'utf8').toString('base64url');
  };
  const gnapSays = function (xml) {
    log.debug("Entering gnapSays().");
    log.debug("Leaving gnapSays().");
    return gnap.usernameFromAssertion({ format: 'saml2', value: b64(xml) },
                                      {});
  };
  const AUD = 'https://rp.test';
  const alice = sign(assertionXml('_a', 'alice', AUD));

  // -------------------------------------------------------------------------
  t.log.info('A. GNAP reads only the assertion that verified');
  // -------------------------------------------------------------------------
  const plain = gnapSays(alice);
  t.check(plain.ok && plain.username === 'alice',
          'A1. the genuine assertion names alice', JSON.stringify(plain));

  const wrapper = '<x:Envelope xmlns:x="urn:test"><saml:NameID xmlns:saml="' +
    NS_SAML + '">mallory</saml:NameID>' + alice + '</x:Envelope>';
  t.check(!gnapSays(wrapper).ok,
          'A2. a wrapper carrying another NameID ahead of the signed ' +
          'assertion is refused (the root is not the signed Assertion)');

  const advice = '<saml:Assertion xmlns:saml="' + NS_SAML + '" ID="_m" ' +
    'Version="2.0"><saml:Subject><saml:NameID>mallory</saml:NameID>' +
    '</saml:Subject><saml:Conditions><saml:AudienceRestriction>' +
    '<saml:Audience>' + AUD + '</saml:Audience></saml:AudienceRestriction>' +
    '</saml:Conditions><saml:Advice>' + alice + '</saml:Advice>' +
    '</saml:Assertion>';
  t.check(!gnapSays(advice).ok,
          'A3. an unsigned root Assertion naming mallory around the signed ' +
          'one is refused');

  // The signed NameID is "mallory.example"; a comment after "mallory" is
  // dropped by exclusive c14n, so the signature still verifies. The old
  // regular expression stopped at the comment and read "mallory".
  const dotted = sign(assertionXml('_d', 'mallory.example', AUD))
    .replace('mallory.example</saml:NameID>',
             'mallory<!-- cut -->.example</saml:NameID>');
  const read = gnapSays(dotted);
  t.check(read.ok, 'A4. a comment inside the NameID still verifies',
          JSON.stringify(read));
  t.check(read.username !== 'mallory',
          'A4. and the name read is the SIGNED text, not the text before ' +
          'the comment', read.username);

  // -------------------------------------------------------------------------
  t.log.info('B. WS-Trust reads only the assertion that verified');
  // -------------------------------------------------------------------------
  const parse = function (xml) {
    log.debug("Entering parse().");
    log.debug("Leaving parse().");
    return new xmldom.DOMParser().parseFromString(xml, 'text/xml')
      .documentElement;
  };
  const own = wstrust.checkedAssertion(parse(alice), 'test token');
  t.check(own.ok && own.subject === 'alice',
          'B1. the genuine assertion is accepted for alice',
          JSON.stringify(own));
  const wrapped = wstrust.checkedAssertion(parse(advice), 'test token');
  t.check(!wrapped.ok,
          'B2. an unsigned root Assertion naming mallory around the signed ' +
          'one is refused', JSON.stringify(wrapped));

  // -------------------------------------------------------------------------
  t.log.info('C. the verifier: the root, or the element handed in');
  // -------------------------------------------------------------------------
  t.check(!helpers.verifyOwnXml(advice, { element: 'Assertion' }).ok,
          'C1. the shared verifier refuses an unsigned root by default');
  t.check(helpers.verifyOwnXml(advice, { element: 'Assertion',
                                         nested: true }).ok,
          'C2. (nested: true still finds the inner one — which is why no ' +
          'caller that reads may use it)');
  const response = parse('<samlp:Response xmlns:samlp="urn:oasis:names:tc:' +
    'SAML:2.0:protocol" ID="_r">' +
    assertionXml('_u', 'mallory', AUD) + alice + '</samlp:Response>');
  const kids = [];
  for (let i = 0; i < response.childNodes.length; i++) {
    if (response.childNodes[i].nodeType === 1) {
      kids.push(response.childNodes[i]);
    }
  }
  const first = stsCrypto.verifyXmlElementSignature(kids[0],
    { certPem: STS.xml.certPem });
  const second = stsCrypto.verifyXmlElementSignature(kids[1],
    { certPem: STS.xml.certPem });
  t.check(!first.ok, 'C3. the unsigned FIRST assertion of a Response, ' +
          'verified as itself, is refused', first.why);
  t.check(second.ok, 'C4. the signed second one, verified as itself, ' +
          'verifies', second.why);
  elementCases(t);

  // -------------------------------------------------------------------------
  t.log.info('D. nothing is read out of the signature itself');
  // -------------------------------------------------------------------------
  const FederationSp = require('../federation/federation_sp').FederationSp;
  const fedSp = /** @type {any} */ (new FederationSp(
    FederationSp.defaultDeps()));
  // The relationship holds the certificate as bare base64.
  const record = { fedSigningCertificate: STS.xml.certPem
    .split('-----')[2].replace(/\s+/g, '') };
  const named = '<saml:Subject xmlns:saml="' + NS_SAML + '"><saml:NameID>' +
    'mallory</saml:NameID></saml:Subject><saml:Audience xmlns:saml="' +
    NS_SAML + '">https://other.test</saml:Audience>';
  const close = /<\/((?:\w+:)?)Signature>/.exec(alice);
  const closeInfo = /<\/((?:\w+:)?)KeyInfo>/.exec(alice);
  t.check(!!close && !!closeInfo &&
          alice.indexOf(close[0]) < alice.indexOf('<saml:Subject>'),
          'D0. (the signature stands ahead of the Subject, with a KeyInfo)');
  const ds = close[1];
  const dsNs = 'http://www.w3.org/2000/09/xmldsig#';
  const planted = [
    ['a ds:Object', alice.replace(close[0], '<' + ds + 'Object>' + named +
      '</' + ds + 'Object>' + close[0])],
    ['an element of its own', alice.replace(close[0], named + close[0])],
    ['its KeyInfo', alice.replace(closeInfo[0], named + closeInfo[0])],
    ['its KeyInfo, in the XML Signature namespace',
      alice.replace(closeInfo[0], '<x:NameID xmlns:x="' + dsNs +
        '">mallory</x:NameID>' + closeInfo[0])],
    ['a second KeyInfo', alice.replace(close[0], '<x:KeyInfo xmlns:x="' +
      dsNs + '">' + named + '</x:KeyInfo>' + close[0])]
  ];
  planted.forEach(function (row, i) {
    const n = 'D' + (i + 1);
    const el = parse(row[1]);
    const trust = wstrust.checkedAssertion(el, 'test token');
    t.check(!trust.ok, n + '. WS-Trust refuses a signed assertion with ' +
            'a name in ' + row[0], JSON.stringify(trust));
    const said = gnapSays(row[1]);
    t.check(!said.ok, n + '. and so does GNAP', JSON.stringify(said));
    const verdict = fedSp.verifyXmlSignature(el, record, 'Assertion');
    t.check(!verdict.ok, n + '. and so does a federation partner\'s door',
            'read as ' + fedSp.assertionContents(el).subject);
    t.check(!stsCrypto.verifyXmlSignature(row[1], { element: 'Assertion',
      certPem: STS.xml.certPem }).ok, n + '. and the shared verifier');
  });
  const genuine = fedSp.verifyXmlSignature(parse(alice), record, 'Assertion');
  t.check(genuine.ok, 'D6. the genuine assertion, with its X509Data, still ' +
          'verifies', genuine.why);

  // -------------------------------------------------------------------------
  t.log.info('E. WS-Trust reads a delegation out of the verified assertion');
  // -------------------------------------------------------------------------
  const WsTrust = wstrust.WsTrust;
  const deps = /** @type {any} */ (WsTrust.defaultDeps());
  const product = /** @type {any} */ (new WsTrust(Object.assign({}, deps, {
    mode: Object.assign({}, deps.mode, {
      verifiesCredentials: function () {
        log.debug("Entering verifiesCredentials().");
        log.debug("Leaving verifiesCredentials().");
        return true;
      } }) })));
  const WST = 'http://docs.oasis-open.org/ws-sx/ws-trust/200512';
  const beside = '<saml:Audience xmlns:saml="' + NS_SAML + '">' +
    'https://other.test</saml:Audience><del:Delegate xmlns:del="urn:oasis:' +
    'names:tc:SAML:2.0:conditions:delegation"><saml:NameID xmlns:saml="' +
    NS_SAML + '">mallory</saml:NameID></del:Delegate>';
  ['OnBehalfOf', 'ActAs'].forEach(function (name, i) {
    // Named by this service, as WS-Trust holds a delegated assertion's
    // Issuer to its own name before it reads the assertion.
    const ours = sign(assertionXml('_a', 'alice', AUD,
      require('../common/issuer_names').issuer('')));
    [beside + ours, ours + beside].forEach(function (inner, j) {
      const doc = new xmldom.DOMParser().parseFromString(
        '<wst:RequestSecurityToken xmlns:wst="' + WST + '"><wst:' + name +
        '>' + inner + '</wst:' + name + '></wst:RequestSecurityToken>',
        'text/xml');
      const read = product.delegatedSubject(doc);
      t.check(read.subject === 'alice' && read.tokenId === '_a' &&
              JSON.stringify(read.audiences) === JSON.stringify([AUD]) &&
              read.delegates.length === 0,
              'E' + (i * 2 + j + 1) + '. an Audience and a Delegate beside ' +
              'the assertion in ' + name + ' are not read',
              JSON.stringify(read));
    });
  });
  const nsOf = function (ns) {
    log.debug("Entering nsOf().");
    log.debug("Leaving nsOf().");
    return product.trustNsOf(new xmldom.DOMParser().parseFromString(
      '<w:RequestSecurityToken xmlns:w="' + ns + '"/>', 'text/xml'));
  };
  t.check(nsOf('urn:x&quot;&gt;&lt;evil/&gt;') === WST,
          'E5. a trust namespace this service does not speak is answered in ' +
          "1.3's", nsOf('urn:x&quot;&gt;&lt;evil/&gt;'));
  t.check(nsOf('http://schemas.xmlsoap.org/ws/2005/02/trust') ===
          'http://schemas.xmlsoap.org/ws/2005/02/trust',
          'E6. and one it does speak is echoed');
  log.debug("Leaving run().");
}

// The verdict's code and outcome, for a check's detail.
function said(v) {
  log.debug("Entering said().");
  log.debug("Leaving said().");
  return JSON.stringify([!!(v && v.ok), errorCodes.codeOf(v) || '',
                         (v && v.why) || '']);
}

// A signature by `key` over `body` (canonical already, ID `_d1`), whose one
// Reference carries no enveloped-signature transform, inside `root`.
function signedElsewhere(key, body, root, inside) {
  log.debug("Entering signedElsewhere().");
  const exc = 'http://www.w3.org/2001/10/xml-exc-c14n#';
  const digest = nodeCrypto.createHash('sha256').update(body)
    .digest('base64');
  const info = '<ds:SignedInfo xmlns:ds="' + NS_DS + '">' +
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
  const signature = '<ds:Signature xmlns:ds="' + NS_DS + '">' + info +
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

module.exports = {
  name: 'xml_signed_element_reads',
  describe: 'the element whose XML signature verified is the element read: ' +
            'GNAP, WS-Trust and the shared verifier refuse a signed ' +
            'assertion wrapped by, or beside, an unsigned one (ASVS 5.0.0 ' +
            '1.5.3)',
  run: run
};
