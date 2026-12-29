// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: wsfed_rp_metadata.js
//
// ===========================================================================
// A WS-FEDERATION RELYING PARTY'S METADATA, CONSUMED ONTO ITS APPLICATION
// (#2993).
//
// `ws-federation/rp_metadata.ts` argues the rules; this holds them through
// the admin action the console form and `POST /admin-api/wsfed/upload-
// metadata` both reach (`admin_actions.wsfedAction()`), in process:
//
//   A. what is WRITTEN: the use="encryption" key and never a use="signing"
//      one, an unqualified key when there is no encryption one, the passive
//      endpoint only where the entry has no reply address (and the second
//      of two consumptions finds the first's), and an aggregate;
//   B. what is REFUSED, each with its code and the entry unchanged: no
//      such application, one not declared for WS-Federation, another
//      entityID, an expired document, no relying party role, a role of
//      the fed:RelyingPartyServiceType no specification defines, a role whose
//      xsi:type prefix is not WS-Federation's, one that does not name
//      WS-Federation in protocolSupportEnumeration, an explicit encryption
//      key the token cannot be encrypted to (an unqualified one is passed
//      over instead), a document over the size cap;
//   C. THE SIGNATURE, against the entry's samlSpMetadataSigningCertificate:
//      unsigned and wrongly signed refused, rightly signed `verified`, and
//      with no anchor a signature is `signed-not-verified`;
//   D. the action's own refusals: an unknown action, no `rp`, no document.
//
// The interoperation — this service's own `/federation/metadata/{id}`
// document consumed and a sign-in encrypted to what it wrote — is
// `tests/wsfed_token_encryption.js`'s a1 and b.
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({ name: 'wsfed_rp_metadata',
  level: process.env.LOG_LEVEL || 'info' });

const FED = 'http://docs.oasis-open.org/wsfed/federation/200706';
const XSI = 'http://www.w3.org/2001/XMLSchema-instance';
const MD = 'urn:oasis:names:tc:SAML:2.0:metadata';
const DS = 'http://www.w3.org/2000/09/xmldsig#';

// The base64 DER inside a PEM.
function derOf(pem) {
  log.debug("Entering derOf().");
  log.debug("Leaving derOf().");
  return String(pem).replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
}

// A relying party's metadata document. `keys` is a list of
// `[use, base64]` (use '' for none), `reply` the passive endpoints.
function rpDocument(entityId, o) {
  log.debug("Entering rpDocument().");
  const opts = o || {};
  const epr = function (address) {
    log.debug("Entering epr().");
    log.debug("Leaving epr().");
    return '<wsa:EndpointReference ' +
      'xmlns:wsa="http://www.w3.org/2005/08/addressing"><wsa:Address>' +
      address + '</wsa:Address></wsa:EndpointReference>';
  };
  const keys = (opts.keys || []).map(function (one) {
    return '<md:KeyDescriptor' + (one[0] ? ' use="' + one[0] + '"' : '') +
      '><ds:KeyInfo xmlns:ds="' + DS + '"><ds:X509Data><ds:X509Certificate>' +
      one[1] + '</ds:X509Certificate></ds:X509Data></ds:KeyInfo>' +
      '</md:KeyDescriptor>';
  }).join('');
  const replies = (opts.reply || []).map(function (one) {
    return '<fed:PassiveRequestorEndpoint>' + epr(one) +
      '</fed:PassiveRequestorEndpoint>';
  }).join('');
  const role = opts.noRole ? '' :
    '<md:RoleDescriptor xmlns:xsi="' + XSI + '" xmlns:fed="' +
    (opts.fedNs || FED) + '" xsi:type="fed:' +
    (opts.type || 'ApplicationServiceType') + '"' +
    (opts.noProtocol ? '' : ' protocolSupportEnumeration="' + FED + '"') +
    '>' + keys + '<fed:ApplicationServiceEndpoint>' +
    epr('https://rp.wsfed-rp-metadata.example/app') +
    '</fed:ApplicationServiceEndpoint>' + replies + '</md:RoleDescriptor>';
  const entity = '<md:EntityDescriptor xmlns:md="' + MD + '" ID="_rp1" ' +
    'entityID="' + entityId + '"' +
    (opts.validUntil ? ' validUntil="' + opts.validUntil + '"' : '') + '>' +
    role + '</md:EntityDescriptor>';
  log.debug("Leaving rpDocument().");
  return opts.aggregate
    ? '<md:EntitiesDescriptor xmlns:md="' + MD + '">' +
      entity.replace(' xmlns:md="' + MD + '"', '') +
      '<md:EntityDescriptor entityID="urn:somebody:else"/>' +
      '</md:EntitiesDescriptor>'
    : entity;
}

async function run(t) {
  log.debug("Entering run().");
  const crypto = require('crypto');
  const config = require('../common/config');
  const errorCodes = require('../common/error_codes');
  const stsCrypto = require('../common/crypto');
  // The registry's store is the directory; requiring it fills the slot. It
  // binds no port.
  require('../ldap/ldap_server');
  const applications = require('../common/applications');
  const actions = require('../admin-core/admin_actions');
  const kit = require('./tools/trust_kit');
  const keys = require('../common/crypto_impl/key_material');

  const stamp = crypto.randomBytes(4).toString('hex');
  const name = function (what) {
    log.debug("Entering name().");
    log.debug("Leaving name().");
    return 'urn:wsfed-rp-metadata:' + stamp + ':' + what;
  };
  const REPLY = 'https://rp.wsfed-rp-metadata.example/wsfed';
  const encKey = stsCrypto.selfSignedRsaCertificate({ commonName: 'rp-enc',
                                                      bits: 3072 });
  const signKey = stsCrypto.selfSignedRsaCertificate({ commonName: 'rp-sign',
                                                       bits: 3072 });
  const otherKey = stsCrypto.selfSignedRsaCertificate({ commonName: 'rp-x',
                                                        bits: 3072 });
  const ENC = derOf(encKey.certPem);
  const SIGN = derOf(signKey.certPem);
  const ca = await kit.mint({ cn: 'wrm ca', ca: true });
  const ED = derOf((await kit.mint({ cn: 'wrm ed25519', issuer: ca,
    pair: await keys.generateKeyPair('ed25519'),
    usages: ['keyEncipherment'] })).pem);

  const make = function (what, protocols, fields) {
    log.debug("Entering make().");
    const id = name(what);
    const made = applications.createApplication({ identifier: id,
      protocols: protocols || ['wsfed'], fields: fields || {} });
    t.check(made && made.ok, '(' + what + ' is registered)',
            JSON.stringify(made && made.errors));
    log.debug("Leaving make().");
    return id;
  };
  const upload = function (rp, document) {
    log.debug("Entering upload().");
    log.debug("Leaving upload().");
    return actions.wsfedAction({ action: 'upload-metadata', rp: rp,
                                 document: document }, { actor: 'wrm' });
  };
  const fieldsOf = function (rp) {
    log.debug("Entering fieldsOf().");
    const entry = applications.get(rp);
    log.debug("Leaving fieldsOf().");
    return (entry && entry.fields) || {};
  };
  const certOf = function (rp) {
    log.debug("Entering certOf().");
    log.debug("Leaving certOf().");
    return derOf([].concat(fieldsOf(rp).samlEncryptionCertificate || [])[0] ||
                 '');
  };
  const repliesOf = function (rp) {
    log.debug("Entering repliesOf().");
    log.debug("Leaving repliesOf().");
    return [].concat(fieldsOf(rp).wsfedReplyUrl || []).join(' ');
  };
  const refusedWith = function (answer, code, what, rp) {
    log.debug("Entering refusedWith().");
    t.check(answer && answer.ok === false &&
            errorCodes.codeOf(answer) === code &&
            (!rp || (certOf(rp) === '' && repliesOf(rp) === '')),
            what + ' (' + code + '), and nothing is written',
            JSON.stringify({ code: errorCodes.codeOf(answer),
                             errors: answer && answer.errors }).slice(0, 400));
    log.debug("Leaving refusedWith().");
  };

  // -------------------------------------------------------------------------
  t.log.info('A. what is written');
  // -------------------------------------------------------------------------
  const a1 = make('a1');
  const r1 = upload(a1, rpDocument(a1, { keys: [['signing', SIGN],
    ['encryption', ENC]], reply: [REPLY] }));
  t.check(r1.ok && r1.certificateUse === 'encryption' &&
          certOf(a1) === ENC && repliesOf(a1) === REPLY &&
          r1.replyUrlState === 'added' && r1.signature === 'unsigned',
          'A1. the use="encryption" key becomes samlEncryptionCertificate, ' +
          'never the use="signing" one, and the passive endpoint the reply ' +
          'address', JSON.stringify(r1).slice(0, 500));
  const a2 = make('a2');
  const r2 = upload(a2, rpDocument(a2, { keys: [['signing', SIGN]],
                                         reply: [REPLY] }));
  t.check(r2.ok && r2.certificateUse === '' && certOf(a2) === '',
          'A2. a document with only a signing key writes no encryption ' +
          'certificate', JSON.stringify(r2).slice(0, 400));
  const a3 = make('a3');
  const r3 = upload(a3, rpDocument(a3, { keys: [['', ENC]] }));
  t.check(r3.ok && r3.certificateUse === 'unspecified' && certOf(a3) === ENC,
          'A3. a key with no use serves both (SAML metadata 2.4.1.1) and is ' +
          'written', JSON.stringify(r3).slice(0, 400));
  const KEPT = 'https://registered.wsfed-rp-metadata.example/wsfed';
  const a4 = make('a4', ['wsfed'], { wsfedReplyUrl: [KEPT] });
  const r4 = upload(a4, rpDocument(a4, { keys: [['encryption', ENC]],
                                         reply: [REPLY] }));
  t.check(r4.ok && r4.replyUrlState === 'kept' && repliesOf(a4) === KEPT &&
          certOf(a4) === ENC && /already has a reply address/.test(
            (r4.skipped || []).join(' ')),
          'A4. an entry with a reply address keeps it, and says so',
          JSON.stringify(r4).slice(0, 400));
  const a5 = make('a5');
  const first = upload(a5, rpDocument(a5, { reply: [REPLY] }));
  const second = upload(a5, rpDocument(a5, { reply: [KEPT] }));
  t.check(first.ok && second.ok && first.replyUrlState === 'added' &&
          second.replyUrlState === 'kept' && repliesOf(a5) === REPLY,
          'A5. of two consumptions the second finds the first\'s address ' +
          'and adds none: the question is asked of the record it saves',
          JSON.stringify([first.replyUrlState, second.replyUrlState,
                          repliesOf(a5)]));
  const a7 = make('a7');
  const r7 = upload(a7, rpDocument(a7, { aggregate: true,
                                         keys: [['encryption', ENC]] }));
  t.check(r7.ok && certOf(a7) === ENC,
          'A7. an EntitiesDescriptor is read for this application\'s entity',
          JSON.stringify(r7).slice(0, 300));

  // -------------------------------------------------------------------------
  t.log.info('B. what is refused');
  // -------------------------------------------------------------------------
  refusedWith(upload(name('nobody'), rpDocument(name('nobody'), {})),
              'STS-WSFED-0035', 'B1. an application that does not exist');
  const bOauth = make('b-oauth', ['oauth2'],
                      { oauthClientId: name('b-oauth') });
  refusedWith(upload(bOauth, rpDocument(bOauth, { keys: [['encryption',
    ENC]] })), 'STS-WSFED-0035', 'B2. one not declared for WS-Federation',
              bOauth);
  const b = make('b');
  const opts = { keys: [['encryption', ENC]], reply: [REPLY] };
  refusedWith(upload(b, rpDocument('urn:somebody:else', opts)),
              'STS-WSFED-0038', 'B3. a document for another entityID', b);
  refusedWith(upload(b, rpDocument(b, Object.assign({
    validUntil: '2001-01-01T00:00:00Z' }, opts))), 'STS-WSFED-0039',
              'B4. an expired document', b);
  refusedWith(upload(b, rpDocument(b, Object.assign({
    validUntil: 'next week' }, opts))), 'STS-WSFED-0039',
              'B4b. one whose validUntil is not a date', b);
  refusedWith(upload(b, rpDocument(b, Object.assign({
    validUntil: '2001-01-01T00:00:00Z', aggregate: true }, opts)).replace(
      '<md:EntitiesDescriptor ', '<md:EntitiesDescriptor ' +
      'validUntil="next week" ')), 'STS-WSFED-0039',
              'B4c. an expired one inside an aggregate whose own ' +
              'validUntil is not a date', b);
  refusedWith(upload(b, rpDocument(b, { noRole: true })), 'STS-WSFED-0037',
              'B5. no relying party role', b);
  // WS-Federation 1.2 defines no fed:RelyingPartyServiceType (#2993): a
  // role of that xsi:type is not counted, so the document has none.
  refusedWith(upload(b, rpDocument(b, Object.assign({
    type: 'RelyingPartyServiceType' }, opts))), 'STS-WSFED-0037',
              'B5b. a role of the undefined fed:RelyingPartyServiceType', b);
  refusedWith(upload(b, rpDocument(b, Object.assign({
    fedNs: 'urn:not:wsfed' }, opts))), 'STS-WSFED-0037',
              'B6. an xsi:type whose fed: prefix is bound elsewhere', b);
  refusedWith(upload(b, rpDocument(b, Object.assign({ noProtocol: true },
    opts))), 'STS-WSFED-0037', 'B7. a role that does not name WS-Federation ' +
              'in protocolSupportEnumeration', b);
  refusedWith(upload(b, '<md:EntityDescriptor'), 'STS-WSFED-0037',
              'B8. a document that is not XML', b);
  refusedWith(upload(b, rpDocument(b, { keys: [['encryption', ED]] })),
              'STS-WSFED-0041', 'B9. an explicit encryption key no token ' +
              'can be encrypted to (Ed25519)', b);
  const bEd = upload(b, rpDocument(b, { keys: [['', ED]] }));
  t.check(bEd.ok && certOf(b) === '' && /not an encryption key/.test(
            (bEd.skipped || []).join(' ')),
          'B10. an UNQUALIFIED Ed25519 key is passed over, not refused',
          JSON.stringify(bEd).slice(0, 300));
  config.setOverride('saml2.spMetadataMaxBytes', 1024);
  try {
    const bBig = make('b-big');
    refusedWith(upload(bBig, rpDocument(bBig, opts)), 'STS-WSFED-0036',
                'B11. a document over saml2.spMetadataMaxBytes', bBig);
  } finally {
    config.clearOverride('saml2.spMetadataMaxBytes');
  }

  // -------------------------------------------------------------------------
  t.log.info('C. the signature');
  // -------------------------------------------------------------------------
  const sign = function (xml, key) {
    log.debug("Entering sign().");
    log.debug("Leaving sign().");
    return stsCrypto.signXml(xml, { privateKeyPem: key.privateKeyPem,
      certPem: key.certPem, placement: stsCrypto.PLACEMENT.FIRST,
      what: 'test metadata' });
  };
  const c = make('c');
  const anchor = applications.updateApplication(c, {
    attribute: 'samlSpMetadataSigningCertificate', mode: 'set',
    value: signKey.certPem });
  t.check(anchor && anchor.ok, '(the anchor is set on the entry)',
          JSON.stringify(anchor && anchor.errors));
  const plain = rpDocument(c, opts);
  refusedWith(upload(c, plain), 'STS-WSFED-0040',
              'C1. with an anchor configured, an UNSIGNED document', c);
  refusedWith(upload(c, sign(plain, otherKey)), 'STS-WSFED-0040',
              'C2. one signed by another key', c);
  const good = upload(c, sign(plain, signKey));
  t.check(good.ok && good.signature === 'verified' && certOf(c) === ENC,
          'C3. one signed by the anchor is consumed, its signature verified',
          JSON.stringify(good).slice(0, 300));
  const c2 = make('c2');
  const noAnchor = upload(c2, sign(rpDocument(c2, opts), otherKey));
  t.check(noAnchor.ok && noAnchor.signature === 'signed-not-verified',
          'C4. with no anchor a signature is recorded signed-not-verified, ' +
          'never verified against its own key',
          JSON.stringify(noAnchor).slice(0, 300));

  // -------------------------------------------------------------------------
  t.log.info('D. the action');
  // -------------------------------------------------------------------------
  const unknown = actions.wsfedAction({ action: 'fetch-metadata', rp: c });
  t.check(!unknown.ok && errorCodes.codeOf(unknown) === 'STS-ADMIN-1134' &&
          /The one is: upload-metadata\./.test(unknown.errors.join(' ')),
          'D1. an unknown action is refused, naming the one there is');
  const noRp = actions.wsfedAction({ action: 'upload-metadata',
                                     document: plain });
  t.check(!noRp.ok && errorCodes.codeOf(noRp) === 'STS-ADMIN-1134',
          'D2. no relying party named is refused');
  const noDoc = actions.wsfedAction({ action: 'upload-metadata', rp: c,
                                      file: { text: '  ' } });
  t.check(!noDoc.ok && errorCodes.codeOf(noDoc) === 'STS-ADMIN-1134',
          'D3. no document is refused');
  const viaFile = actions.wsfedAction({ action: 'upload-metadata', rp: a3,
    file: { name: 'rp.xml', text: rpDocument(a3, { reply: [REPLY] }) } });
  t.check(viaFile.ok && repliesOf(a3) === REPLY,
          'D4. the console\'s file shape is read',
          JSON.stringify(viaFile).slice(0, 300));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'wsfed_rp_metadata',
  describe: 'WS-Federation (#2993): a relying party\'s WS-Federation 1.2 ' +
            'metadata consumed onto its application — the encryption key ' +
            'and never a signing one, the passive endpoint only where there ' +
            'is no reply address, the refusals with their codes, the ' +
            'signature against a trust anchor, and the action\'s own ' +
            'refusals',
  run: run
};
