// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: wstrust_message_signature.js
//
// ===========================================================================
// THE REQUESTER AUTHENTICATED BY A WS-SECURITY SIGNATURE ON THE MESSAGE
// (#521).
//
// A WS-Trust RST whose wsse:Security carries an XML Signature over THE SOAP
// Body and THE wsu:Timestamp, made with the key of a certificate the header
// names, authenticates the person or application that certificate maps to:
// one issued by the realm's `message-signing` Issuing CA naming them, or an
// outside certificate stored in their `userCertificate`. Requests are signed
// here with keys made at run time. Asserted, each refusal by its code:
//
//   A. product: a person's signing certificate in a BinarySecurityToken is
//      the requester — SAML 2.0 says X509, SAML 1.1 says X509-PKI, a JWT
//      carries amr ["swk"] and the urn:uuid: subject, a session is started;
//      the certificate by thumbprint, by issuer and serial and by Subject
//      Key Identifier; an application's is the application, no session;
//   B. replay: the same signed request twice is 0050; one the endpoint did
//      not check against the history is 0051;
//   C. the signature: a Body altered after signing and a signature by
//      another key are 0045; signature wrapping — an unsigned RST in a header
//      (0046), the Body's id on a second element (0040), a signature over
//      the Body alone (0040, wst:AuthenticationBadElements); SHA-1 (0040);
//   D. freshness: an expired Timestamp (0048, wst:ExpiredData), one Created
//      in the future (0047);
//   E. the certificate: a TLS client certificate of this service (0042),
//      another realm's signing certificate (0042), a revoked one (0049), a
//      reference to nothing issued (0041), an outside certificate stored on
//      nobody (0043), stored on one entry (accepted; refused on revocation
//      when its issuer names no list and the policy wants one, 0049), stored
//      on two (0044), a disabled person (0052);
//   F. precedence: a UsernameToken beside the signature naming the same
//      person is accepted and named; naming somebody else is 0053;
//   G. development: an altered Body is believed, and the note says so; a
//      signed ActAs is a token about its subject with the signer acting;
//   H. the endpoint: over HTTP a signed request is issued and the same
//      request again is refused;
//   I. response encryption (#1668): the recipient is the certificate
//      element the signature names, the BinarySecurityToken it
//      references. A thumbprint, an issuer and serial or a Subject Key
//      Identifier is not a certificate element, in either mode
//      (STS-WSTRUST-0076). Product refuses the message-signing leaf:
//      digitalSignature only, and an encryption recipient needs
//      keyEncipherment or keyAgreement (STS-WSTRUST-0077). A JWT the
//      signature does not reference is not a recipient (0076);
//   J. request encryption as a WS-SecurityPolicy sender writes it (#1668):
//      the key in the security header, the Body's content, an
//      EncryptedHeader, an encrypted UsernameToken, a signature made
//      before or after the encryption, a signed header beyond the
//      Timestamp, a ciphertext in an unsigned header held to the signed
//      Body (STS-WSTRUST-0046), and one that will not open (0075); with
//      arbitrary ciphertext off (the default), only what a map names
//      (0080), and a map's prefix the service's own, never the request's
//      (J9). I1 and I6: the answer announces its ciphertext in its
//      security header, and a recipient expression selects only what the
//      accepted signature covers (0081).
//   K. one log line per outcome (#2594): no refusal logged for a reading a
//      later one supersedes, one line for a refusal however many readings
//      it took, and a refusal past the digests answered over a 0045 from
//      the reading over the ciphertext.
//
// IN A CHILD PROCESS, for `wstrust_client_certificate.js`'s reason: it loads
// the stack and builds a certificate authority, both process state `run.js`
// shares with every other file.
// ===========================================================================

delete process.env.CONFIG_FILE;

const childProcess = require('child_process');
const nodeCrypto = require('crypto');
const http = require('http');
const path = require('path');
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');
const CHILD_FLAG = 'STS_WSTRUST_MESSAGE_SIGNATURE_CHILD';
const MARK = 'WSTRUST-SIG-CHILD ';

const WST = 'http://docs.oasis-open.org/ws-sx/ws-trust/200512';
const WST14 = 'http://docs.oasis-open.org/ws-sx/ws-trust/200802';
const WSSE = 'http://docs.oasis-open.org/wss/2004/01/' +
  'oasis-200401-wss-wssecurity-secext-1.0.xsd';
const WSU = 'http://docs.oasis-open.org/wss/2004/01/' +
  'oasis-200401-wss-wssecurity-utility-1.0.xsd';
const X509V3 = 'http://docs.oasis-open.org/wss/2004/01/' +
  'oasis-200401-wss-x509-token-profile-1.0#X509v3';
const THUMBPRINT = 'http://docs.oasis-open.org/wss/' +
  'oasis-wss-soap-message-security-1.1#ThumbprintSHA1';
const SKI = 'http://docs.oasis-open.org/wss/2004/01/' +
  'oasis-200401-wss-x509-token-profile-1.0#X509SubjectKeyIdentifier';
const BASE64 = 'http://docs.oasis-open.org/wss/2004/01/' +
  'oasis-200401-wss-soap-message-security-1.0#Base64Binary';
const RSA_SHA1 = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1';
const BACK = 'https://wms-back.example';
const JWT_TYPE = 'urn:ietf:params:oauth:token-type:jwt';
const SAML11_TYPE = 'http://docs.oasis-open.org/wss/' +
  'oasis-wss-saml-token-profile-1.1#SAMLV1.1';
const BASE = 'https://sts.example';

const log = require('bunyan').createLogger({
  name: 'wstrust_message_signature',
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

// An RST, unsigned, with the ids a signer references.
function envelope(opts) {
  log.debug("Entering envelope().");
  const now = Date.now();
  const created = new Date(now + (opts.createdOffsetMs || 0)).toISOString();
  const expires = new Date(now + (opts.expiresOffsetMs === undefined
    ? 300000 : opts.expiresOffsetMs)).toISOString();
  const certB64 = opts.certPem ? String(opts.certPem)
    .replace(/-----[^-]+-----/g, '').replace(/\s+/g, '') : '';
  log.debug("Leaving envelope().");
  return '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" ' +
    'xmlns:wsse="' + WSSE + '" xmlns:wsu="' + WSU + '"><s:Header>' +
    (opts.header || '') + '<wsse:Security>' +
    '<wsu:Timestamp wsu:Id="ts"><wsu:Created>' + created +
    '</wsu:Created><wsu:Expires>' + expires + '</wsu:Expires>' +
    '</wsu:Timestamp>' +
    (certB64 ? '<wsse:BinarySecurityToken wsu:Id="x509" ValueType="' +
      X509V3 + '" EncodingType="' + BASE64 + '">' + certB64 +
      '</wsse:BinarySecurityToken>' : '') +
    (opts.security || '') + '</wsse:Security></s:Header>' +
    '<s:Body wsu:Id="body">' +
    '<wst:RequestSecurityToken xmlns:wst="' + WST + '" Context="urn:uuid:' +
    nodeCrypto.randomUUID() + '">' +
    '<wst:RequestType>' + WST + '/Issue</wst:RequestType>' +
    (opts.tokenType ? '<wst:TokenType>' + opts.tokenType +
      '</wst:TokenType>' : '') +
    '<wsp:AppliesTo xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/' +
    'policy"><wsa:EndpointReference xmlns:wsa="http://www.w3.org/2005/' +
    '08/addressing"><wsa:Address>' + BACK + '</wsa:Address>' +
    '</wsa:EndpointReference></wsp:AppliesTo>' + (opts.inner || '') +
    '</wst:RequestSecurityToken></s:Body></s:Envelope>';
}

// The KeyInfo a reference form puts in place of the signer's X509Data.
function keyInfoFor(form, certPem, pkiModule) {
  log.debug("Entering keyInfoFor(). " + form);
  const x509 = new nodeCrypto.X509Certificate(certPem);
  let inner = '<wsse:Reference URI="#x509" ValueType="' + X509V3 + '"/>';
  switch (form) {
    case 'thumbprint':
      inner = '<wsse:KeyIdentifier ValueType="' + THUMBPRINT +
        '" EncodingType="' + BASE64 + '">' +
        nodeCrypto.createHash('sha1').update(x509.raw).digest('base64') +
        '</wsse:KeyIdentifier>';
      break;
    case 'ski': {
      const hex = pkiModule.pathFactsOf(pkiModule.certificateFromDer(x509.raw))
        .keyIdentifier;
      inner = '<wsse:KeyIdentifier ValueType="' + SKI + '" EncodingType="' +
        BASE64 + '">' + Buffer.from(hex, 'hex').toString('base64') +
        '</wsse:KeyIdentifier>';
      break;
    }
    case 'issuer-serial':
      inner = '<ds:X509Data xmlns:ds="http://www.w3.org/2000/09/xmldsig#">' +
        '<ds:X509IssuerSerial><ds:X509IssuerName>' +
        x509.issuer.split('\n').join(',') + '</ds:X509IssuerName>' +
        '<ds:X509SerialNumber>' + BigInt('0x' + x509.serialNumber).toString() +
        '</ds:X509SerialNumber></ds:X509IssuerSerial></ds:X509Data>';
      break;
  }
  log.debug("Leaving keyInfoFor().");
  return '<ds:KeyInfo><wsse:SecurityTokenReference>' + inner +
    '</wsse:SecurityTokenReference></ds:KeyInfo>';
}

// A signed RST: the engine's WS-Security signer over the Body and the
// Timestamp, its KeyInfo then replaced with a SecurityTokenReference (the
// KeyInfo is not signed, so the replacement changes nothing it covers).
function signedRst(xmldsig, pkiModule, opts) {
  log.debug("Entering signedRst().");
  const clear = envelope(Object.assign({}, opts,
    { certPem: opts.form === 'token' || !opts.form ? opts.certPem : '' }));
  // `before` (#1668): what the sender does before it signs — an encryption,
  // for EncryptBeforeSigning.
  const xml = opts.before ? opts.before(clear) : clear;
  let signed = xmldsig.signWsSecurity(xml, {
    privateKeyPem: opts.signKeyPem || opts.keyPem, certPem: opts.certPem,
    signTimestamp: opts.signTimestamp !== false,
    signIds: opts.signIds || undefined,
    sigAlg: opts.sigAlg || undefined });
  signed = signed.replace(/<ds:KeyInfo>[\s\S]*?<\/ds:KeyInfo>/,
                          keyInfoFor(opts.form || 'token', opts.certPem,
                                     pkiModule));
  log.debug("Leaving signedRst().");
  return opts.after ? opts.after(signed) : signed;
}

function claimsOf(body) {
  log.debug("Entering claimsOf().");
  const found = /<wsse:BinarySecurityToken[^>]*>([^<]+)</.exec(String(body));
  try {
    log.debug("Leaving claimsOf().");
    return found ? JSON.parse(Buffer.from(found[1].split('.')[1],
                                          'base64url').toString('utf8'))
                 : null;
  } catch (e) {
    log.debug("Caught in claimsOf(): " + ((e && e.message) || e));
    return null;
  }
}

async function childBody() {
  log.debug("Entering childBody().");
  const t = recorder();
  require(ROOT + '/common/protocol_stack');
  const app = require(ROOT + '/common/app');
  const keystore = require(ROOT + '/common/keystore');
  const pki = require(ROOT + '/common/pki');
  const helpers = require(ROOT + '/common/helpers');
  const config = require(ROOT + '/common/config');
  const realms = require(ROOT + '/common/realms');
  const ldap = require(ROOT + '/ldap/ldap_server');
  const applications = require(ROOT + '/common/applications');
  const accountState = require(ROOT + '/common/account_state');
  const tlsClient = require(ROOT + '/common/tls_client_certificates');
  const xmldsig = require(ROOT + '/common/crypto_impl/xmldsig.js');
  const stsCrypto = require(ROOT + '/common/crypto');
  const xmldom = require('@xmldom/xmldom');
  const wstrustModule = require(ROOT + '/ws-trust/wstrust');
  const wstrust = new wstrustModule.WsTrust(
    wstrustModule.WsTrust.defaultDeps());

  await keystore.start();
  const otherId = 'wmsother';
  const made = realms.create({ id: otherId, name: otherId,
                               description: 'Created by ' + __filename });
  t.check(made.ok, 'precondition: a second realm exists',
          JSON.stringify(made.errors || ''));
  await pki.start({ realmIds: ['', otherId],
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
  await pki.ensureScope(otherId);

  ['wmsalice', 'wmsbob', 'wmscarol', 'wmsdave'].forEach(function (name) {
    ldap.createUser(name, { invent: false });
  });
  const back = applications.createApplication({ identifier: 'wmsback',
    protocols: ['wstrust'],
    fields: { oauthClientId: 'wmsback', wstrustAppliesTo: [BACK] } });
  const svc = applications.createApplication({ identifier: 'wmssvc',
    protocols: ['wstrust'], fields: { oauthClientId: 'wmssvc' } });
  t.check(back && back.ok && svc && svc.ok,
          'precondition: the applications were created',
          JSON.stringify([back, svc]));

  const issued = {};
  const issueFor = async function (key, spec, realmId) {
    log.debug("Entering issueFor(). " + key);
    const r = await tlsClient.issue(realmId, Object.assign(
      { label: key, keyAlg: 'rsa-3072', purpose: 'message-signing' }, spec));
    t.check(r.ok, 'precondition: a certificate for ' + key,
            JSON.stringify(r.errors || ''));
    issued[key] = r.ok ? { certPem: r.issued.certificatePem,
                           keyPem: r.issued.privateKeyPem,
                           serialHex: r.issued.serialHex } : null;
    log.debug("Leaving issueFor().");
  };
  await issueFor('alice', { username: 'wmsalice' });
  await issueFor('alice2', { username: 'wmsalice' });
  await issueFor('carol', { username: 'wmscarol' });
  await issueFor('bob', { username: 'wmsbob' });
  await issueFor('svc', { kind: 'application', application: 'wmssvc' });
  await issueFor('tls', { username: 'wmsalice', purpose: 'tls-client' });
  await realms.run(realms.get(otherId), async function () {
    ldap.createUser('wmsalice', { invent: false });
    await issueFor('other', { username: 'wmsalice' }, otherId);
  });
  t.check(issued.alice && !/1\.3\.6\.1\.5\.5\.7\.3\.2/.test(String(
            new nodeCrypto.X509Certificate(issued.alice.certPem).keyUsage ||
            '')),
          'precondition: a message-signing certificate carries no clientAuth',
          issued.alice ? String(new nodeCrypto.X509Certificate(
            issued.alice.certPem).keyUsage) : '');

  // One request, through the endpoint's two halves: the asynchronous
  // revocation and replay answers (unless `unprepared`), then handleRst().
  const ask = async function (m, xml, opts) {
    log.debug("Entering ask(). " + m);
    const o = opts || {};
    config.setOverride('global.mode', m);
    try {
      const req = {};
      if (!o.unprepared) {
        const doc = new xmldom.DOMParser().parseFromString(xml, 'text/xml');
        await wstrust.prepareMessageSignature(req, doc);
      }
      log.debug("Leaving ask().");
      return wstrust.handleRst(xml, 'application/soap+xml', {
        base: BASE,
        connection: { socket: null, revocation: null,
                      signature: req.stsMessageSignature || null } });
    } finally {
      config.clearOverride('global.mode');
    }
  };
  const sign = function (key, opts) {
    log.debug("Entering sign(). " + key);
    log.debug("Leaving sign().");
    return signedRst(xmldsig, pki, Object.assign({}, issued[key], opts || {}));
  };
  const brief = function (r) {
    log.debug("Entering brief().");
    log.debug("Leaving brief().");
    return JSON.stringify({ status: r.status, errorCode: r.errorCode,
                            signIn: r.signIn,
                            body: String(r.body || '').slice(0, 700) });
  };
  const failed = function (r, code, fault) {
    log.debug("Entering failed().");
    log.debug("Leaving failed().");
    return r.status === HttpStatus.INTERNAL_SERVER_ERROR && r
      .errorCode === code && !r.signIn &&
      new RegExp('wst:' + (fault || 'FailedAuthentication'))
        .test(String(r.body));
  };

  // -------------------------------------------------------------------------
  // A. ISSUED SIGNING CERTIFICATES, IN PRODUCT
  // -------------------------------------------------------------------------
  let r = await ask('product', sign('alice'));
  t.check(r.status === HttpStatus.OK && />wmsalice</.test(r.body) &&
          /ac:classes:X509</.test(r.body),
          'A1. product: a signature by a person\'s message-signing ' +
          'certificate authenticates them; the SAML 2.0 assertion says X509',
          brief(r));
  t.check(r.signIn && r.signIn.username === 'wmsalice' &&
          JSON.stringify(r.signIn.amr) === '["swk"]',
          'A2. the session it starts is the person\'s, with amr swk',
          brief(r));
  r = await ask('product', sign('alice', { tokenType: SAML11_TYPE }));
  t.check(r.status === HttpStatus.OK &&
          /AuthenticationMethod="urn:oasis:names:tc:SAML:1.0:am:X509-PKI"/.test(r.body),
          'A3. a SAML 1.1 assertion says X509-PKI', brief(r));
  r = await ask('product', sign('alice', { tokenType: JWT_TYPE }));
  let claims = claimsOf(r.body);
  t.check(r.status === HttpStatus.OK && claims &&
          JSON.stringify(claims.amr) === '["swk"]' &&
          String(claims.sub) === String(helpers.subjectForName('wmsalice')),
          'A4. a JWT carries amr ["swk"] and the person\'s urn:uuid: subject',
          JSON.stringify(claims));
  for (const form of ['thumbprint', 'issuer-serial', 'ski']) {
    r = await ask('product', sign('alice2', { form: form }));
    t.check(r.status === HttpStatus.OK && />wmsalice</.test(r.body),
            'A5. the certificate named by ' + form + ', not carried, is ' +
            'found among the realm\'s issued ones', brief(r));
  }
  r = await ask('product', sign('svc', { tokenType: JWT_TYPE }));
  claims = claimsOf(r.body);
  t.check(r.status === HttpStatus.OK && claims && claims
    .client_id === 'wmssvc' &&
          /wmssvc$/.test(String(claims.sub)) && !r.signIn,
          'A6. an application\'s signing certificate is the application: ' +
          'its own token and no session', brief(r));

  // -------------------------------------------------------------------------
  // B. REPLAY
  // -------------------------------------------------------------------------
  const once = sign('alice');
  r = await ask('product', once);
  t.check(r.status === HttpStatus.OK,
          'B1. precondition: a signed request accepted',
          brief(r));
  r = await ask('product', once);
  t.check(failed(r, 'STS-WSTRUST-0050'),
          'B2. the same signed request again is a replay, STS-WSTRUST-0050',
          brief(r));
  r = await ask('product', sign('alice'), { unprepared: true });
  t.check(failed(r, 'STS-WSTRUST-0051', 'RequestFailed'),
          'B3. a signed request never checked against the history is ' +
          'refused, STS-WSTRUST-0051', brief(r));

  // -------------------------------------------------------------------------
  // C. THE SIGNATURE, AND WRAPPING
  // -------------------------------------------------------------------------
  r = await ask('product', sign('alice', { after: function (xml) {
    // A signed part the routing does not read first: the RST's Context.
    return xml.replace('Context="urn:uuid:', 'Context="urn:uuid:0');
  } }));
  t.check(failed(r, 'STS-WSTRUST-0045'),
          'C1. a Body altered after signing is STS-WSTRUST-0045', brief(r));
  r = await ask('product', sign('alice', { signKeyPem: issued.bob.keyPem }));
  t.check(failed(r, 'STS-WSTRUST-0045'),
          'C2. a signature by a key that is not the named certificate\'s is ' +
          'STS-WSTRUST-0045', brief(r));
  r = await ask('product', sign('alice', {
    header: '<x:Smuggled xmlns:x="urn:x"><wst:RequestSecurityToken ' +
      'xmlns:wst="' + WST + '"><wst:RequestType>' + WST +
      '/Issue</wst:RequestType></wst:RequestSecurityToken></x:Smuggled>' }));
  t.check(failed(r, 'STS-WSTRUST-0046'),
          'C3. an unsigned RequestSecurityToken in a header, read first in ' +
          'document order, is STS-WSTRUST-0046', brief(r));
  // A Kerberos token's options are parts like the rest (#1579): a
  // wst:Forwardable or wst:Delegatable in a header was read and asked for a
  // ticket nobody signed for.
  for (const part of ['Forwardable', 'Delegatable']) {
    r = await ask('product', sign('alice', {
      header: '<wst:' + part + ' xmlns:wst="' + WST + '">true</wst:' +
        part + '>' }));
    t.check(failed(r, 'STS-WSTRUST-0046'),
            'C3. an unsigned wst:' + part + ' in a header is ' +
            'STS-WSTRUST-0046', brief(r));
  }
  r = await ask('product', sign('alice', { after: function (xml) {
    return xml.replace('<s:Header>', '<s:Header><x:Copy xmlns:x="urn:x" ' +
                       'wsu:Id="body"/>');
  } }));
  t.check(failed(r, 'STS-WSTRUST-0040'),
          'C4. the Body\'s id on a second element is STS-WSTRUST-0040',
          brief(r));
  r = await ask('product', sign('alice', { signTimestamp: false }));
  t.check(failed(r, 'STS-WSTRUST-0040', 'AuthenticationBadElements'),
          'C5. a signature over the Body and not the Timestamp is ' +
          'STS-WSTRUST-0040, wst:AuthenticationBadElements', brief(r));
  r = await ask('product', sign('alice', { sigAlg: RSA_SHA1 }));
  t.check(failed(r, 'STS-WSTRUST-0040'),
          'C6. SHA-1, with saml.allowSha1Signatures off, is STS-WSTRUST-0040',
          brief(r));

  // -------------------------------------------------------------------------
  // D. FRESHNESS
  // -------------------------------------------------------------------------
  r = await ask('product', sign('alice', { createdOffsetMs: -3600000,
                                           expiresOffsetMs: -1800000 }));
  t.check(failed(r, 'STS-WSTRUST-0048', 'ExpiredData'),
          'D1. an expired Timestamp is STS-WSTRUST-0048, wst:ExpiredData',
          brief(r));
  r = await ask('product', sign('alice', { createdOffsetMs: 3600000,
                                           expiresOffsetMs: 7200000 }));
  t.check(failed(r, 'STS-WSTRUST-0047'),
          'D2. a Timestamp Created an hour ahead is STS-WSTRUST-0047',
          brief(r));

  // -------------------------------------------------------------------------
  // E. THE CERTIFICATE
  // -------------------------------------------------------------------------
  r = await ask('product', sign('tls'));
  t.check(failed(r, 'STS-WSTRUST-0042'),
          'E1. a TLS client certificate of this realm signs nobody in: ' +
          'STS-WSTRUST-0042', brief(r));
  r = await ask('product', sign('other'));
  t.check(failed(r, 'STS-WSTRUST-0042'),
          'E2. another realm\'s message-signing certificate is ' +
          'STS-WSTRUST-0042', brief(r));
  r = await ask('product', sign('tls', { form: 'thumbprint' }));
  t.check(failed(r, 'STS-WSTRUST-0041'),
          'E3. a thumbprint naming no issued message-signing certificate is ' +
          'STS-WSTRUST-0041', brief(r));
  const revoked = tlsClient.revoke(undefined, 'wmsbob', issued.bob.serialHex,
                                   'keyCompromise', 'person',
                                   'message-signing');
  t.check(revoked.ok, 'precondition: bob\'s certificate is revoked',
          JSON.stringify(revoked.errors || ''));
  r = await ask('product', sign('bob'));
  t.check(failed(r, 'STS-WSTRUST-0049'),
          'E4. a revoked message-signing certificate is STS-WSTRUST-0049',
          brief(r));
  const off = accountState.setDisabled('wmscarol', true);
  t.check(off && off.ok !== false, 'precondition: wmscarol is disabled',
          JSON.stringify(off));
  r = await ask('product', sign('carol'));
  t.check(failed(r, 'STS-WSTRUST-0052'),
          'E5. a disabled person\'s signature is STS-WSTRUST-0052', brief(r));

  const outsideCa = require(ROOT + '/tests/tools/pep-credential.js');
  // Product holds a new certificate to 3072. This leaf is a partner's,
  // stored on the person, and the signature is checked against it.
  const outside = await outsideCa.mint({ subject: 'CN=wmsdave,O=Outside',
                                         crlBase: '', keyAlg: 'rsa-3072' });
  const dave = { certPem: outside.leaf.pem, keyPem: outside.leaf.privateKeyPem };
  r = await ask('product', signedRst(xmldsig, pki, dave));
  t.check(failed(r, 'STS-WSTRUST-0043') && !/>wmsdave</.test(r.body),
          'E6. an outside certificate stored on no entry is ' +
          'STS-WSTRUST-0043, though its CN names a person', brief(r));
  const der = new nodeCrypto.X509Certificate(outside.leaf.pem).raw;
  const stored = ldap.changeStoredCertificate('person', 'wmsdave',
                                              { add: der });
  t.check(stored.ok, 'precondition: the certificate is stored on wmsdave',
          JSON.stringify(stored));
  config.setOverride('pki.revocationRequireDistributionPoint', 'off');
  try {
    r = await ask('product', signedRst(xmldsig, pki, dave));
  } finally {
    config.clearOverride('pki.revocationRequireDistributionPoint');
  }
  t.check(r.status === HttpStatus.OK && />wmsdave</.test(r.body),
          'E7. stored in wmsdave\'s userCertificate, it authenticates wmsdave',
          brief(r));
  config.setOverride('pki.revocationRequireDistributionPoint', 'on');
  config.setOverride('pki.revocationCheck', 'hard-fail');
  try {
    r = await ask('product', signedRst(xmldsig, pki, dave));
  } finally {
    config.clearOverride('pki.revocationRequireDistributionPoint');
    config.clearOverride('pki.revocationCheck');
  }
  t.check(failed(r, 'STS-WSTRUST-0049'),
          'E8. revocation is consulted for a stored certificate: one whose ' +
          'issuer names no list, under a policy that wants one, is ' +
          'STS-WSTRUST-0049', brief(r));
  ldap.changeStoredCertificate('person', 'wmsbob', { add: der });
  r = await ask('product', signedRst(xmldsig, pki, dave));
  t.check(failed(r, 'STS-WSTRUST-0044'),
          'E9. stored on two entries it names nobody: STS-WSTRUST-0044',
          brief(r));

  // -------------------------------------------------------------------------
  // F. PRECEDENCE
  // -------------------------------------------------------------------------
  const token = function (name) {
    log.debug("Entering token().");
    log.debug("Leaving token().");
    return '<wsse:UsernameToken><wsse:Username>' + name +
      '</wsse:Username><wsse:Password>anything</wsse:Password>' +
      '</wsse:UsernameToken>';
  };
  r = await ask('development', sign('alice', { security: token('wmsalice') }));
  t.check(r.status === HttpStatus.OK && />wmsalice</.test(r.body) &&
          /ac:classes:X509</.test(r.body),
          'F1. a UsernameToken naming the signer beside the signature: the ' +
          'signature authenticates', brief(r));
  r = await ask('development', sign('alice', { security: token('wmsbob') }));
  t.check(failed(r, 'STS-WSTRUST-0053'),
          'F2. a UsernameToken naming somebody else is STS-WSTRUST-0053, in ' +
          'development too', brief(r));

  // -------------------------------------------------------------------------
  // G. DEVELOPMENT
  // -------------------------------------------------------------------------
  r = await ask('development', sign('alice', { after: function (xml) {
    return xml.replace(BACK, BACK + '/');
  } }));
  t.check(r.status === HttpStatus.OK && />wmsalice</.test(r.body),
          'G1. development believes the certificate: an altered Body is ' +
          'issued for its holder', brief(r));
  r = await ask('development', sign('alice', { inner:
    '<wst14:ActAs xmlns:wst14="' + WST14 + '"><saml:Assertion xmlns:saml=' +
    '"urn:oasis:names:tc:SAML:2.0:assertion" ID="_wms" Version="2.0">' +
    '<saml:Subject><saml:NameID>wmsbob</saml:NameID></saml:Subject>' +
    '</saml:Assertion></wst14:ActAs>' }));
  t.check(r.status === HttpStatus.OK && />wmsbob</.test(r.body) && !r.signIn,
          'G2. a signed ActAs is a token about its subject, and signs nobody ' +
          'in', brief(r));

  // -------------------------------------------------------------------------
  // I. RESPONSE ENCRYPTION READS THE SIGNATURE'S CERTIFICATE ELEMENT
  // (#1668)
  //
  // The X.509 Token Profile 1.1 names the certificate by a Reference to a
  // BinarySecurityToken, or by a thumbprint, Subject Key Identifier or
  // issuer and serial that need not embed it. Only the element is a
  // recipient. Development encrypts the assertion to that key (paranoid
  // PKI is off). Product finds the same issued leaf and refuses:
  // digitalSignature does not encipher (STS-WSTRUST-0077). A reference
  // that is not an element is 0076 in both modes. A JWT
  // BinarySecurityToken the signature does not reference is not a
  // recipient. No recipient XPath is set: these cases are the default,
  // the signature's own element.
  // -------------------------------------------------------------------------
  const ASSERTION = "//*[local-name()='Assertion' and namespace-uri()=" +
    "'urn:oasis:names:tc:SAML:2.0:assertion']";
  const armEnc = function () {
    log.debug("Entering armEnc().");
    const on = applications.updateApplication('wmsback', { mode: 'set',
      attribute: 'wstrustEncryptResponse', value: 'true' });
    const map = applications.updateApplication('wmsback', { mode: 'add',
      attribute: 'wstrustEncryptResponseElements', value: ASSERTION });
    log.debug("Leaving armEnc().");
    return on.ok && map.ok;
  };
  const disarmEnc = function () {
    log.debug("Entering disarmEnc().");
    applications.updateApplication('wmsback', { mode: 'set',
      attribute: 'wstrustEncryptResponse', value: '' });
    applications.updateApplication('wmsback', { mode: 'remove',
      attribute: 'wstrustEncryptResponseElements', value: ASSERTION });
    log.debug("Leaving disarmEnc().");
  };
  t.check(armEnc(), 'precondition: wmsback encrypts the issued assertion');
  const openedFor = function (body, keyPem) {
    log.debug("Entering openedFor().");
    config.setOverride('global.mode', 'development');
    let xml = '';
    try {
      const opened = stsCrypto.decryptElement(String(body), keyPem);
      xml = opened && opened.ok ? String(opened.xml || '') : '';
    } catch (e) {
      log.debug("Caught in openedFor(): " + ((e && e.message) || e));
      xml = '';
    } finally {
      config.clearOverride('global.mode');
    }
    log.debug("Leaving openedFor().");
    return xml;
  };
  const encryptedTo = function (body, keyPem, name) {
    log.debug("Entering encryptedTo().");
    const plain = openedFor(body, keyPem);
    log.debug("Leaving encryptedTo().");
    return /EncryptedData/.test(String(body)) &&
      !/EncryptedAssertion/.test(String(body)) &&
      !/>wmsalice</.test(String(body)) && !/>wmsbob</.test(String(body)) &&
      plain.indexOf('>' + name + '<') >= 0;
  };
  r = await ask('development', sign('alice'));
  t.check(encryptedTo(r.body, issued.alice.keyPem, 'wmsalice'),
          'I1. development encrypts to the BinarySecurityToken the ' +
          'signature references, and that key opens it', brief(r));
  // rcbj on #1908: the answer announces its ciphertext the way WS-Security
  // 1.1 section 9 has a sender do — the EncryptedKey in the answer's
  // security header, its ReferenceList naming the EncryptedData, whose
  // KeyInfo is a SecurityTokenReference to the key.
  const answer = String(r.body);
  t.check(/<soap:Header><wsse:Security xmlns:wsse="[^"]+"><xenc:EncryptedKey[^>]*Id="iya-ek-1"/
            .test(answer) &&
          /<xenc:ReferenceList><xenc:DataReference URI="#iya-ed-1"\/><\/xenc:ReferenceList><\/xenc:EncryptedKey>/
            .test(answer) &&
          /<xenc:EncryptedData[^>]*Id="iya-ed-1"/.test(answer) &&
          /#ThumbprintSHA1">[^<]+<\/wsse:KeyIdentifier>/.test(answer) &&
          /<wsse:SecurityTokenReference[^>]*><wsse:Reference URI="#iya-ek-1"\/>/
            .test(answer),
          'I1. the answer\'s security header carries the EncryptedKey and ' +
          'its ReferenceList, and the EncryptedData points at it',
          answer.slice(0, 900));
  // rcbj on #1908: the recipient expression selects only a certificate
  // the accepted signature covers, or the signer's own token.
  const RECIPIENT = 'wstrustResponseRecipientXPath';
  applications.updateApplication('wmsback', { mode: 'set',
    attribute: RECIPIENT, value: '//wsse:Security/wsse:BinarySecurityToken' });
  r = await ask('development', sign('alice'));
  t.check(encryptedTo(r.body, issued.alice.keyPem, 'wmsalice'),
          'I6. a recipient expression selecting the signer\'s own token is ' +
          'the recipient', brief(r));
  applications.updateApplication('wmsback', { mode: 'set',
    attribute: RECIPIENT, value: "//*[local-name()='Other']/" +
      "*[local-name()='BinarySecurityToken']" });
  r = await ask('development', sign('alice', { header: '<x:Other ' +
    'xmlns:x="urn:x"><wsse:BinarySecurityToken wsu:Id="other" ValueType="' +
    X509V3 + '" EncodingType="' + BASE64 + '">' + String(issued.bob.certPem)
      .replace(/-----[^-]+-----/g, '').replace(/\s+/g, '') +
    '</wsse:BinarySecurityToken></x:Other>' }));
  t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR && r
    .errorCode === 'STS-WSTRUST-0081' &&
          /InvalidRequest/.test(String(r.body)) &&
          !/EncryptedData/.test(String(r.body)),
          'I6. a certificate in a header no signature covers is ' +
          'STS-WSTRUST-0081', brief(r));
  applications.updateApplication('wmsback', { mode: 'set',
    attribute: RECIPIENT, value: '' });
  const bobB64 = String(issued.bob.certPem)
    .replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  r = await ask('development', sign('alice', { after: function (xml) {
    return xml.replace('</wsse:Security>',
      '<ds:X509Data xmlns:ds="http://www.w3.org/2000/09/xmldsig#">' +
      '<ds:X509Certificate>' + bobB64 + '</ds:X509Certificate>' +
      '</ds:X509Data></wsse:Security>');
  } }));
  t.check(encryptedTo(r.body, issued.alice.keyPem, 'wmsalice') &&
          openedFor(r.body, issued.bob.keyPem) === '',
          'I2. a second X509Certificate in the header is not the ' +
          'recipient when the signature names the token', brief(r));
  for (const form of ['thumbprint', 'issuer-serial', 'ski']) {
    for (const m of ['development', 'product']) {
      r = await ask(m, sign('alice', { form: form }));
      t.check(r.status >= HttpStatus.BAD_REQUEST && r
        .errorCode === 'STS-WSTRUST-0076' &&
              /InvalidRequest/.test(String(r.body)) &&
              !/EncryptedData/.test(String(r.body)),
              'I3. ' + m + ': a signature that names the certificate by ' +
              form + ' is STS-WSTRUST-0076', brief(r));
    }
  }
  r = await ask('product', sign('alice'));
  t.check(r.status >= HttpStatus.BAD_REQUEST && r
    .errorCode === 'STS-WSTRUST-0077' &&
          /RequestFailed/.test(String(r.body)) &&
          !/EncryptedData/.test(String(r.body)),
          'I4. product: the issued message-signing certificate is found ' +
          'and refused for encryption (digitalSignature only), ' +
          'STS-WSTRUST-0077', brief(r));
  const jwtOnly = envelope({
    security: '<wsse:BinarySecurityToken wsu:Id="jwt" ValueType="' +
      JWT_TYPE + '" EncodingType="' + BASE64 + '">' +
      Buffer.from('not-a-certificate').toString('base64') +
      '</wsse:BinarySecurityToken>'
  });
  r = await ask('development', jwtOnly);
  t.check(r.status >= HttpStatus.BAD_REQUEST && r
    .errorCode === 'STS-WSTRUST-0076' &&
          /InvalidRequest/.test(String(r.body)) &&
          !/EncryptedData/.test(String(r.body)),
          'I5. development: a JWT BinarySecurityToken the signature does ' +
          'not reference is STS-WSTRUST-0076, not a clear assertion',
          brief(r));
  // Product never reaches the response map. The token is a JWT
  // credential, and a JWT this realm did not issue is refused
  // (STS-WSTRUST-0026) before the response is sealed.
  r = await ask('product', jwtOnly);
  t.check(r.status >= HttpStatus.BAD_REQUEST && r
    .errorCode === 'STS-WSTRUST-0026' &&
          /FailedAuthentication/.test(String(r.body)) &&
          !/EncryptedData/.test(String(r.body)),
          'I5. product: the same request is STS-WSTRUST-0026 before the ' +
          'response is sealed', brief(r));
  disarmEnc();

  // -------------------------------------------------------------------------
  // J. REQUEST ENCRYPTION, AS A WS-SECURITYPOLICY SENDER WRITES IT (#1668,
  // on #1908's review)
  //
  // The WSDL lets a client encrypt any header or the Body and sign any
  // header. WSS4J, WCF and Metro put one EncryptedKey in the security
  // header, its ReferenceList naming the EncryptedData, whose KeyInfo is a
  // SecurityTokenReference to it; the Body's CONTENT is encrypted (type
  // Content); a whole header is a WS-Security 1.1 EncryptedHeader; and the
  // default order is SignBeforeEncrypting, so the signature's digests are
  // of the plaintext. Each shape is opened, a signature in either order
  // verifies, and a ciphertext in an unsigned header is held to the signed
  // Body once it is open.
  // -------------------------------------------------------------------------
  const XENC = 'http://www.w3.org/2001/04/xmlenc#';
  const DSNS = 'http://www.w3.org/2000/09/xmldsig#';
  const WSSE11 = 'http://docs.oasis-open.org/wss/' +
    'oasis-wss-wssecurity-secext-1.1.xsd';
  const WSA = 'http://www.w3.org/2005/08/addressing';
  const SOAP12 = 'http://www.w3.org/2003/05/soap-envelope';
  const servicePem = helpers.STS.xml.certPem;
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
  // `plain` encrypted to this realm's certificate as an EncryptedData of
  // `type` with Id `id`; its EncryptedKey in its own KeyInfo (`own`), or
  // moved out for the security header, the way WSS4J writes it.
  const sealed = function (plain, type, id, own) {
    log.debug("Entering sealed().");
    const data = parseX(stsCrypto.encryptElement(plain, servicePem,
      { bare: true, algorithm: 'aes256-gcm', keyTransport: 'rsa-oaep' }))
      .documentElement;
    data.setAttribute('Type', XENC + type);
    data.setAttribute('Id', id);
    if (own) {
      log.debug("Leaving sealed(). Its own key.");
      return { data: serial(data), key: '' };
    }
    const owner = data.ownerDocument;
    const keyInfo = data.getElementsByTagNameNS(DSNS, 'KeyInfo')[0];
    const key = keyInfo.getElementsByTagNameNS(XENC, 'EncryptedKey')[0];
    keyInfo.removeChild(key);
    key.setAttribute('Id', 'EK-' + id);
    const list = owner.createElementNS(XENC, 'xenc:ReferenceList');
    const listed = owner.createElementNS(XENC, 'xenc:DataReference');
    listed.setAttribute('URI', '#' + id);
    list.appendChild(listed);
    key.appendChild(list);
    const str = owner.createElementNS(WSSE, 'wsse:SecurityTokenReference');
    const points = owner.createElementNS(WSSE, 'wsse:Reference');
    points.setAttribute('URI', '#EK-' + id);
    str.appendChild(points);
    keyInfo.appendChild(str);
    log.debug("Leaving sealed(). The header's key.");
    return { data: serial(data), key: serial(key) };
  };
  // The key, first in the security header: the step taken last is the
  // one a receiver takes first (WS-Security 1.1 section 5.2).
  const keyFirst = function (doc, key) {
    log.debug("Entering keyFirst().");
    if (key) {
      const security = doc.getElementsByTagNameNS(WSSE, 'Security')[0];
      security.insertBefore(doc.importNode(parseX(key).documentElement,
                                           true), security.firstChild);
    }
    log.debug("Leaving keyFirst().");
  };
  const encryptBody = function (own) {
    log.debug("Entering encryptBody().");
    log.debug("Leaving encryptBody().");
    return function (xml) {
      log.debug("Entering encryptBody's sealer.");
      const doc = parseX(xml);
      const body = doc.getElementsByTagNameNS(SOAP12, 'Body')[0];
      let plain = '';
      for (let i = 0; i < body.childNodes.length; i++) {
        plain += serial(body.childNodes[i]);
      }
      const s = sealed(plain, 'Content', 'ED-body', own);
      while (body.firstChild) {
        body.removeChild(body.firstChild);
      }
      body.appendChild(doc.importNode(parseX(s.data).documentElement, true));
      keyFirst(doc, s.key);
      log.debug("Leaving encryptBody's sealer.");
      return serial(doc);
    };
  };
  // The first element named `local` in `ns`, encrypted in place (type
  // Element), or as an EncryptedHeader.
  const encryptOne = function (xml, ns, local, asHeader) {
    log.debug("Entering encryptOne(). " + local);
    const doc = parseX(xml);
    const node = doc.getElementsByTagNameNS(ns, local)[0];
    const s = sealed(serial(node), 'Element', 'ED-' + local, false);
    let replacement = doc.importNode(parseX(s.data).documentElement, true);
    if (asHeader) {
      const holder = doc.createElementNS(WSSE11, 'wsse11:EncryptedHeader');
      holder.setAttributeNS(WSU, 'wsu:Id', 'EH-' + local);
      holder.appendChild(replacement);
      replacement = holder;
    }
    node.parentNode.replaceChild(replacement, node);
    keyFirst(doc, s.key);
    log.debug("Leaving encryptOne().");
    return serial(doc);
  };
  const issuedTo = function (res, name) {
    log.debug("Entering issuedTo().");
    log.debug("Leaving issuedTo().");
    return res.status === HttpStatus.OK && new RegExp('>' + name + '<')
      .test(String(res.body));
  };

  // Arbitrary ciphertext is accepted for J1-J4 and J7: the setting is off
  // by default, and J5 holds what it refuses.
  const accept = function (value) {
    log.debug("Entering accept(). " + value);
    const done = applications.updateApplication('wmsback', { mode: 'set',
      attribute: 'wstrustAcceptEncryptedElements', value: value });
    log.debug("Leaving accept().");
    return done && done.ok;
  };
  t.check(accept('true'), 'precondition: wmsback accepts any ciphertext');
  r = await ask('product', encryptBody(false)(sign('alice')));
  t.check(issuedTo(r, 'wmsalice'),
          'J1. product: signed, then the Body\'s content encrypted with ' +
          'the key in the security header (SignBeforeEncrypting) is opened ' +
          'and the signature verifies over the plaintext', brief(r));
  r = await ask('product', sign('alice', { before: encryptBody(false) }));
  t.check(issuedTo(r, 'wmsalice'),
          'J2. product: the Body encrypted, then signed ' +
          '(EncryptBeforeSigning), verifies over the ciphertext and is ' +
          'opened after', brief(r));
  r = await ask('product', sign('alice', { before: encryptBody(true) }));
  t.check(issuedTo(r, 'wmsalice'),
          'J2. product: the same with the EncryptedKey in the ' +
          'EncryptedData\'s own KeyInfo', brief(r));
  const smuggled = '<wst:RequestSecurityToken xmlns:wst="' + WST + '">' +
    '<wst:RequestType>' + WST + '/Issue</wst:RequestType>' +
    '<wsp:AppliesTo xmlns:wsp="http://schemas.xmlsoap.org/ws/2004/09/' +
    'policy"><wsa:EndpointReference xmlns:wsa="' + WSA + '"><wsa:Address>' +
    'https://wms-other.example</wsa:Address></wsa:EndpointReference>' +
    '</wsp:AppliesTo></wst:RequestSecurityToken>';
  const hidden = sealed(smuggled, 'Element', 'ED-smuggled', true);
  r = await ask('product', sign('alice', { after: function (xml) {
    return xml.replace('<s:Header>', '<s:Header><x:Smuggled xmlns:x=' +
                       '"urn:x">' + hidden.data + '</x:Smuggled>');
  } }));
  t.check(failed(r, 'STS-WSTRUST-0046'),
          'J3. product: an unsigned header that opens to a ' +
          'RequestSecurityToken, beside a signed Body, is ' +
          'STS-WSTRUST-0046', brief(r));
  const tokenOf = function (name) {
    log.debug("Entering tokenOf().");
    log.debug("Leaving tokenOf().");
    return '<wsse:UsernameToken><wsse:Username>' + name +
      '</wsse:Username><wsse:Password>x</wsse:Password>' +
      '</wsse:UsernameToken>';
  };
  r = await ask('development', encryptOne(envelope({
    security: tokenOf('wmsbob') }), WSSE, 'UsernameToken', false));
  t.check(issuedTo(r, 'wmsbob'),
          'J4. development: a UsernameToken encrypted in the security ' +
          'header is opened and authenticates', brief(r));
  const toHeader = '<wsa:To xmlns:wsa="' + WSA + '" wsu:Id="to">' + BASE +
    '/sts</wsa:To>';
  const map = [
    applications.updateApplication('wmsback', { mode: 'set',
      attribute: 'wstrustEncryptRequest', value: 'true' }),
    applications.updateApplication('wmsback', { mode: 'add',
      attribute: 'wstrustEncryptRequestElements', value: '//wsa:To' })];
  t.check(map.every(function (one) { return one && one.ok; }),
          'precondition: wmsback requires wsa:To encrypted',
          JSON.stringify(map));
  r = await ask('development', encryptOne(envelope({ header: toHeader,
    security: tokenOf('wmsbob') }), WSA, 'To', true));
  t.check(issuedTo(r, 'wmsbob'),
          'J5. development: a header encrypted as a WS-Security 1.1 ' +
          'EncryptedHeader is opened and satisfies the application\'s map',
          brief(r));
  r = await ask('development', envelope({ header: toHeader,
                                          security: tokenOf('wmsbob') }));
  t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR && r
    .errorCode === 'STS-WSTRUST-0075' &&
          /FailedCheck/.test(String(r.body)),
          'J5. the same header in the clear is STS-WSTRUST-0075 while the ' +
          'application requires it', brief(r));
  applications.updateApplication('wmsback', { mode: 'set',
    attribute: 'wstrustEncryptRequest', value: '' });
  applications.updateApplication('wmsback', { mode: 'remove',
    attribute: 'wstrustEncryptRequestElements', value: '//wsa:To' });
  r = await ask('development', encryptOne(envelope({ header: toHeader,
    security: tokenOf('wmsbob') }), WSA, 'To', true));
  t.check(issuedTo(r, 'wmsbob'),
          'J5. with no map but arbitrary ciphertext accepted, an ' +
          'encrypted header is opened', brief(r));
  // rcbj on #1908: off, ciphertext is accepted only where a map names it.
  t.check(accept(''), 'precondition: wmsback accepts only mapped ciphertext');
  r = await ask('development', encryptOne(envelope({ header: toHeader,
    security: tokenOf('wmsbob') }), WSA, 'To', true));
  t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR && r
    .errorCode === 'STS-WSTRUST-0080' &&
          /InvalidRequest/.test(String(r.body)),
          'J8. arbitrary ciphertext off and no map: STS-WSTRUST-0080',
          brief(r));
  applications.updateApplication('wmsback', { mode: 'add',
    attribute: 'wstrustEncryptRequestElements', value: '//wsa:To' });
  r = await ask('development', encryptOne(envelope({ header: toHeader,
    security: tokenOf('wmsbob') }), WSA, 'To', true));
  t.check(issuedTo(r, 'wmsbob'),
          'J8. off, an encrypted header the map names is opened', brief(r));
  r = await ask('development', encryptOne(envelope({ header: toHeader,
    security: tokenOf('wmsbob') }), WSSE, 'UsernameToken', false));
  t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR && r
    .errorCode === 'STS-WSTRUST-0080' &&
          /UsernameToken/.test(String(r.body)),
          'J8. off, an encrypted element the map does not name is ' +
          'STS-WSTRUST-0080', brief(r));
  // rcbj on #1908: a map's prefix is the service's binding, never the
  // request's. The request binds `wsa` to a namespace of its own on the
  // Header, sends the real wsa:To in the clear in the default namespace,
  // and encrypts a decoy `wsa:To` in its own namespace.
  t.check(accept('true') && applications.updateApplication('wmsback', {
    mode: 'set', attribute: 'wstrustEncryptRequest', value: 'true' }).ok,
          'precondition: wmsback requires wsa:To encrypted');
  const decoy = encryptOne(envelope({
    header: '<To xmlns="' + WSA + '">' + BASE + '/sts</To>' +
      '<wsa:To>decoy</wsa:To>',
    security: tokenOf('wmsbob') }).replace('<s:Header>',
      '<s:Header xmlns:wsa="urn:decoy">'), 'urn:decoy', 'To', false);
  r = await ask('development', decoy);
  t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR && r
    .errorCode === 'STS-WSTRUST-0075',
          'J9. a decoy in a namespace the request binds to `wsa` does not ' +
          'satisfy //wsa:To, and the real header in the clear is ' +
          'STS-WSTRUST-0075', brief(r));
  applications.updateApplication('wmsback', { mode: 'set',
    attribute: 'wstrustEncryptRequest', value: '' });
  applications.updateApplication('wmsback', { mode: 'remove',
    attribute: 'wstrustEncryptRequestElements', value: '//wsa:To' });
  const messageId = '<wsa:MessageID xmlns:wsa="' + WSA + '" wsu:Id="mid">' +
    'urn:uuid:' + nodeCrypto.randomUUID() + '</wsa:MessageID>';
  r = await ask('product', sign('alice', { header: messageId,
                                           signIds: ['mid'] }));
  t.check(issuedTo(r, 'wmsalice'),
          'J6. product: a signature over a header beyond the Timestamp ' +
          '(wsa:MessageID) verifies', brief(r));
  r = await ask('product', sign('alice', { header: messageId,
    signIds: ['mid'], after: function (xml) {
      return xml.replace('urn:uuid:', 'urn:uuid:0');
    } }));
  t.check(failed(r, 'STS-WSTRUST-0045'),
          'J6. that header altered after signing is STS-WSTRUST-0045',
          brief(r));
  const broken = sealed(tokenOf('wmsbob'), 'Element', 'ED-broken', true)
    .data.replace(/(<xenc:CipherData><xenc:CipherValue>)([^<]{8})/g,
                  function (all, open, head) {
                    return open + head.split('').reverse().join('');
                  });
  r = await ask('development', envelope({ security: broken }));
  t.check(r.status === HttpStatus.INTERNAL_SERVER_ERROR && r
    .errorCode === 'STS-WSTRUST-0075' &&
          /FailedCheck/.test(String(r.body)) && !r.signIn,
          'J7. a ciphertext that will not open is STS-WSTRUST-0075',
          brief(r));

  // -------------------------------------------------------------------------
  // K. ONE LOG LINE PER OUTCOME (#2594)
  //
  // A request is read more than once: prepared, then answered, and — with
  // ciphertext in it — over the message as it arrived and over an opened
  // copy. Each reading used to log its own refusal, so an accepted request
  // signed before its Body was encrypted logged STS-WSTRUST-0045 ("altered
  // after it was signed") twice, and one refused request logged its line
  // once per reading. The WsTrust here is the test's own, over a logger
  // that records every info line.
  // -------------------------------------------------------------------------
  const lines = [];
  const baseDeps = wstrustModule.WsTrust.defaultDeps();
  const realLog = baseDeps.log;
  const spyLog = new Proxy(realLog, {
    get: function (target, prop) {
      if (prop === 'info') {
        return function () {
          const args = Array.prototype.slice.call(arguments);
          if (args.length) {
            lines.push(args.map(String).join(' '));
          }
          return target.info.apply(target, args);
        };
      }
      const value = target[prop];
      return typeof value === 'function' ? value.bind(target) : value;
    } });
  const spied = new wstrustModule.WsTrust(
    Object.assign({}, baseDeps, { log: spyLog }));
  const askSpied = async function (xml) {
    log.debug("Entering askSpied().");
    lines.length = 0;
    config.setOverride('global.mode', 'product');
    try {
      const req = {};
      const doc = new xmldom.DOMParser().parseFromString(xml, 'text/xml');
      await spied.prepareMessageSignature(req, doc);
      const answer = await spied.handleRst(xml, 'application/soap+xml', {
        base: BASE,
        connection: { socket: null, revocation: null,
                      signature: req.stsMessageSignature || null } });
      log.debug("Leaving askSpied().");
      return answer;
    } finally {
      config.clearOverride('global.mode');
    }
  };
  const tagged = function (code) {
    log.debug("Entering tagged(). " + code);
    log.debug("Leaving tagged().");
    return lines.filter(function (line) {
      return line.indexOf('[' + code + ']') === 0;
    });
  };
  // Signed, then the Body encrypted with the key in the EncryptedData's own
  // KeyInfo: the signature stands first in the header, so the reading over
  // the message as it arrived is taken first and fails its digests.
  const signedThenSealed = encryptBody(true)(sign('alice'));
  r = await askSpied(signedThenSealed);
  t.check(issuedTo(r, 'wmsalice') && tagged('STS-WSTRUST-0045').length === 0,
          'K1. an accepted request signed before its Body was encrypted ' +
          'logs no STS-WSTRUST-0045 for its reading over the ciphertext',
          brief(r) + ' ' + JSON.stringify(lines));
  r = await askSpied(signedThenSealed);
  t.check(failed(r, 'STS-WSTRUST-0050') &&
          tagged('STS-WSTRUST-0050').length === 1 &&
          tagged('STS-WSTRUST-0045').length === 0,
          'K2. the same request again is answered and logged once as the ' +
          'replay the opened reading found, not as the ciphertext\'s 0045',
          brief(r) + ' ' + JSON.stringify(lines));
  r = await askSpied(sign('alice', { after: function (xml) {
    return xml.replace('Context="urn:uuid:', 'Context="urn:uuid:0');
  } }));
  t.check(failed(r, 'STS-WSTRUST-0045') &&
          tagged('STS-WSTRUST-0045').length === 1,
          'K3. a refused request in the clear logs its refusal once, not ' +
          'once for the prepare step and once for the answer',
          brief(r) + ' ' + JSON.stringify(lines));
  r = await askSpied(encryptBody(true)(sign('alice', { after:
    function (xml) {
      return xml.replace('Context="urn:uuid:', 'Context="urn:uuid:0');
    } })));
  t.check(failed(r, 'STS-WSTRUST-0045') &&
          tagged('STS-WSTRUST-0045').length === 1,
          'K4. an encrypted request altered after signing is refused ' +
          'STS-WSTRUST-0045 and logs it once, though it was read four times',
          brief(r) + ' ' + JSON.stringify(lines));
  accept('');

  // -------------------------------------------------------------------------
  // H. THE ENDPOINT
  // -------------------------------------------------------------------------
  config.setOverride('global.mode', 'product');
  const server = http.createServer(app);
  await new Promise(function (done) {
    server.listen(0, '127.0.0.1', done);
  });
  try {
    const post = function (body) {
      log.debug("Entering post().");
      log.debug("Leaving post().");
      return new Promise(function (resolve, reject) {
        const req = http.request({
          host: '127.0.0.1', port: server.address().port, path: '/sts',
          method: 'POST',
          headers: { 'content-type': 'application/soap+xml' } },
        function (res) {
          let text = '';
          res.on('data', function (chunk) {
            text += chunk;
          });
          res.on('end', function () {
            resolve({ status: res.statusCode, body: text });
          });
        });
        req.on('error', reject);
        req.end(body);
      });
    };
    const over = sign('alice');
    let got = await post(over);
    t.check(got.status === HttpStatus.OK && />wmsalice</.test(got.body),
            'H1. over HTTP, the endpoint issues for a signed request',
            got.status + ' ' + got.body.slice(0, 500));
    got = await post(over);
    t.check(got.status === HttpStatus.INTERNAL_SERVER_ERROR &&
            /FailedAuthentication/.test(got.body),
            'H2. and refuses the same request sent again',
            got.status + ' ' + got.body.slice(0, 500));
  } finally {
    server.close();
    config.clearOverride('global.mode');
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
  name: 'wstrust_message_signature',
  describe: 'WS-Trust: a WS-Security signature over the Body and Timestamp ' +
            'authenticates the requester its certificate maps to, and is ' +
            'refused when it does not verify, is wrapped, stale, replayed, ' +
            'revoked or nobody\'s (#521); response encryption uses the ' +
            'signature\'s certificate element (#1668)',
  run: run
};
