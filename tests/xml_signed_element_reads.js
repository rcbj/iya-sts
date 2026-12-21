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
//      now uses for the assertion it reads.
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({
  name: 'xml_signed_element_reads',
  level: process.env.LOG_LEVEL || 'info' });

const NS_SAML = 'urn:oasis:names:tc:SAML:2.0:assertion';

/**
 * Builds an unsigned SAML 2.0 assertion.
 *
 * @param {string} id - the ID attribute
 * @param {string} name - the NameID's text, written as given
 * @param {string} audience - the one Audience
 * @returns {string} the assertion
 */
function assertionXml(id, name, audience) {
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
    'https://idp.test</saml:Issuer><saml:Subject><saml:NameID>' + name +
    '</saml:NameID></saml:Subject><saml:Conditions NotBefore="' +
    iso(-60000) + '" NotOnOrAfter="' + iso(120000) + '">' +
    '<saml:AudienceRestriction><saml:Audience>' + audience +
    '</saml:Audience></saml:AudienceRestriction></saml:Conditions>' +
    '</saml:Assertion>';
}

async function run(t) {
  log.debug("Entering run().");
  const stsCrypto = require('../common/crypto');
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
  log.debug("Leaving run().");
}

module.exports = {
  name: 'xml_signed_element_reads',
  describe: 'the element whose XML signature verified is the element read: ' +
            'GNAP, WS-Trust and the shared verifier refuse a signed ' +
            'assertion wrapped by, or beside, an unsigned one (ASVS 5.0.0 ' +
            '1.5.3)',
  run: run
};
