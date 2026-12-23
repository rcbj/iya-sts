// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: oidcc_conformance_findings.js
//
// ===========================================================================
// WHAT THE OPENID FOUNDATION'S CONFORMANCE SUITE FOUND BEYOND FAPI (#187,
// 2026-09-24), held in process so a regression is caught without the suite's
// three containers. `tests/protocol/sts_oidcc_conformance.js` and its
// siblings are the plans themselves; this file is the regression check for
// each service fix they led to, and `oauth-oidc/CLAUDE.md` 3bp is the record.
//
//   1. RFC 6749 SECTION 6 IN EVERY MODE. A refresh token presented by a
//      client other than the one it was issued to, or asking for scope its
//      grant never carried, is refused with both compliance modes off — the
//      suite's oidcc-refresh-token redeemed the second client's token as the
//      first and was given tokens.
//   2. RFC 6749 SECTION 4.1.2 IN EVERY MODE. A code presented twice is
//      refused and what it bought is revoked, unless the realm opts back in
//      to the old courtesy with `oauth2.codeReplayIdempotent` — which RFC
//      9700 mode ignores.
//   3. A request_uri's SHA-256 fragment is checked only while
//      `oauth2.requestUriFragmentCheck` is on (OpenID Connect Core 6.2 asks
//      no OP to).
//   4. OpenID Federation 1.1 section 12.1.1.1's claims, asked of every
//      request object from a relying party registered automatically.
//   5. ECDH-ES's Concat KDF with the header's apu and apv (RFC 7518 section
//      4.6.2), which the JWE decryption left out.
//   6. OpenID4VCI Credential Response encryption to an EC key.
//   7. A request naming no response_type is told it names none, rather
//      than that response_type "" is not supported (2026-11-04).
//   8. An unregistered redirect_uri or post_logout_redirect_uri is refused
//      in a sentence whose number agrees, naming no directory attribute
//      (2026-11-04; the endpoint's own page is rp_initiated_logout.js e).
// ===========================================================================

delete process.env.CONFIG_FILE;

const log = require('bunyan').createLogger({
  name: 'oidcc_conformance_findings',
  level: process.env.LOG_LEVEL || 'info' });

const realms = require('../common/realms');
const bcp = require('../oauth-oidc/oauth2_bcp');
// The agent register is the directory's, and an unreadable one refuses (#3028).
require('../ldap/ldap_server');

// ONE throwaway realm for the whole file, removed at the end: a realm left
// standing is a failure in a later file (tests/sender_constraints.js), and
// every realm made — even one removed again — leaves an OpenID Federation
// registration event in the default realm's directory, whose 2,000-entry cap
// the full in-process run reaches (tests/xacml_pep_realms.js found it when
// this file made six). The sections that need a setting set it for their
// own call and clear it after.
const REALM = 'occf';
let made = false;

function ensureRealm() {
  log.debug("Entering ensureRealm().");
  if (!realms.get(REALM)) {
    realms.create({ id: REALM, label: REALM });
    made = true;
  }
  log.debug("Leaving ensureRealm().");
}

// `fn` in the realm with `overrides` set, each cleared again afterwards.
function inRealm(overrides, fn) {
  log.debug("Entering inRealm().");
  ensureRealm();
  const keys = Object.keys(overrides || {});
  keys.forEach(function (key) {
    realms.setOverride(REALM, key, String(overrides[key]));
  });
  try {
    const answer = realms.run(realms.get(REALM), fn);
    log.debug("Leaving inRealm().");
    return answer;
  } finally {
    keys.forEach(function (key) {
      realms.clearOverride(REALM, key);
    });
  }
}

// ---------------------------------------------------------------------------
// 1. RFC 6749 SECTION 6.
// ---------------------------------------------------------------------------
function checkRefreshBinding(t) {
  log.debug("Entering checkRefreshBinding().");
  t.log.info('=== 1. a refresh token is its own client\'s, in every mode ===');
  const other = inRealm({}, function () {
    return bcp.checkRefreshRequest({
      claims: { jti: 'occf-1', client_id: 'client-two', scope: 'openid' },
      clientId: 'client-one', body: {} });
  });
  t.equal(other && other.errorCode, 'STS-OAUTH-0141',
          '1a. a refresh token issued to one client and presented by ' +
          'another is refused with RFC 9700 mode off (oidcc-refresh-token)');
  t.equal(other && other.error, 'invalid_grant', '1b. as invalid_grant');
  t.check(/RFC 6749 section 6/.test(String(other && other.description)),
          '1c. and the refusal cites RFC 6749, whose rule it is',
          other && other.description);

  const own = inRealm({}, function () {
    return bcp.checkRefreshRequest({
      claims: { jti: 'occf-2', client_id: 'client-one', scope: 'openid' },
      clientId: 'client-one', body: {} });
  });
  t.equal(own && own.ok, true, '1d. its own client redeems it');

  const wider = inRealm({}, function () {
    return bcp.checkRefreshRequest({
      claims: { jti: 'occf-3', client_id: 'client-one', scope: 'openid' },
      clientId: 'client-one', body: { scope: 'openid profile' } });
  });
  t.equal(wider && wider.errorCode, 'STS-OAUTH-0142',
          '1e. a refresh asking for more than its grant is refused, ' +
          'invalid_scope, in every mode');

  const narrower = inRealm({}, function () {
    return bcp.checkRefreshRequest({
      claims: { jti: 'occf-4', client_id: 'client-one',
                scope: 'openid profile' },
      clientId: 'client-one', body: { scope: 'openid' } });
  });
  t.equal(narrower && narrower.ok, true, '1f. and a narrower one is not');

  const unnamed = inRealm({}, function () {
    return bcp.checkRefreshRequest({
      claims: { jti: 'occf-5', client_id: 'client-one' },
      clientId: '', body: {} });
  });
  t.equal(unnamed && unnamed.ok, true,
          '1g. a refresh naming no client stays RFC 9700 mode\'s refusal ' +
          '(STS-OAUTH-0140): outside it there is nobody to compare');

  // 1h (2026-11-04): a grant that carried no scope is said to carry none,
  // never quoted as "".
  const scopeless = inRealm({}, function () {
    return bcp.checkRefreshRequest({
      claims: { jti: 'occf-6', client_id: 'client-one' },
      clientId: 'client-one', body: { scope: 'openid' } });
  });
  t.check(scopeless && scopeless.errorCode === 'STS-OAUTH-0142' &&
          /This grant carries no scope, and the request asks for: openid\.$/
            .test(String(scopeless.description)) &&
          !/""/.test(String(scopeless.description)),
          '1h. a refresh widening a grant that carried no scope says the ' +
          'grant carries none, quoting no empty scope',
          scopeless && scopeless.description);
  log.debug("Leaving checkRefreshBinding().");
}

// ---------------------------------------------------------------------------
// 2. RFC 6749 SECTION 4.1.2.
// ---------------------------------------------------------------------------
function checkCodeSingleUse(t) {
  log.debug("Entering checkCodeSingleUse().");
  t.log.info('=== 2. a code is single use, in every mode ===');
  const replay = function () {
    return bcp.checkCodeReplay({ clientId: 'client-one', secondsAgo: 3,
                                 issuedJtis: ['at-jti', 'rt-jti', ''] });
  };

  const plain = inRealm({}, replay);
  t.equal(plain && plain.errorCode, 'STS-OAUTH-0143',
          '2a. a code presented twice is refused with RFC 9700 mode off ' +
          '(oidcc-codereuse)');
  t.equal(plain && plain.error, 'invalid_grant', '2b. as invalid_grant');
  t.equal(JSON.stringify(plain && plain.revoke),
          JSON.stringify(['at-jti', 'rt-jti']),
          '2c. naming the tokens the first redemption bought, to revoke ' +
          '(oidcc-codereuse-30seconds)');

  t.equal(inRealm({ 'oauth2.codeReplayIdempotent': true }, replay).ok,
          true,
          '2d. oauth2.codeReplayIdempotent restores the old courtesy');
  t.equal(inRealm({ 'oauth2.codeReplayIdempotent': true,
                   'oauth2.rfc9700': true }, replay).errorCode,
          'STS-OAUTH-0143',
          '2e. and RFC 9700 mode ignores it');
  log.debug("Leaving checkCodeSingleUse().");
}

// ---------------------------------------------------------------------------
// 3. OPENID CONNECT CORE 6.2's FRAGMENT, CHECKED ONLY WHILE ASKED.
// ---------------------------------------------------------------------------
function checkFragmentSetting(t) {
  log.debug("Entering checkFragmentSetting().");
  t.log.info('=== 3. a request_uri fragment is checked while the realm ' +
             'says so ===');
  const ro = require('../oauth-oidc/request_object');
  // A fragment of the right shape that is the digest of something else —
  // what the suite's request_uri modules send.
  const other = require('crypto').createHash('sha256')
    .update('random bytes').digest('base64url');
  const uri = 'https://c.example/ro#' + other;
  t.check(/SHA-256 of a different/.test(inRealm({}, function () {
    return ro.fragmentProblem(uri, 'eyJhbGciOiJub25lIn0.eyJhIjoxfQ.');
  })), '3a. by default a digest fragment of other content is refused');
  t.equal(inRealm({ 'oauth2.requestUriFragmentCheck': false }, function () {
    return ro.fragmentProblem(uri, 'eyJhbGciOiJub25lIn0.eyJhIjoxfQ.');
  }), '', '3b. with oauth2.requestUriFragmentCheck off it is only a ' +
          'version name (oidcc-request-uri-*)');
  log.debug("Leaving checkFragmentSetting().");
}

// ---------------------------------------------------------------------------
// 4. OPENID FEDERATION 1.1 SECTION 12.1.1.1 ON EVERY REQUEST OBJECT.
// ---------------------------------------------------------------------------
function checkFederationRequestObject(t) {
  log.debug("Entering checkFederationRequestObject().");
  t.log.info('=== 4. an automatic RP\'s request object, every time ===');
  const reg = require('../oidfed/oidfed_registration').OidfedRegistration;
  const now = Math.floor(Date.now() / 1000);
  const rp = 'https://rp.example.org';
  const op = 'https://op.example.org';
  const good = { aud: op, iss: rp, client_id: rp, jti: 'j1', exp: now + 60 };
  t.equal(reg.proofClaimsProblem(good, 'request', rp, op, now, 0), '',
          '4a. the claims section 12.1.1.1 asks for pass');
  const cases = [
    ['a sub', Object.assign({}, good, { sub: rp }), /no sub/],
    ['no jti', Object.assign({}, good, { jti: undefined }), /no jti/],
    ['no exp', Object.assign({}, good, { exp: undefined }), /no exp/],
    ['no iss', Object.assign({}, good, { iss: undefined }), /iss must/],
    ['no aud', Object.assign({}, good, { aud: undefined }), /aud must/],
    ['another aud', Object.assign({}, good, { aud: [op, rp] }), /aud must/]
  ];
  cases.forEach(function (c, i) {
    t.check(c[2].test(reg.proofClaimsProblem(c[1], 'request', rp, op, now,
                                             0)),
            '4' + String.fromCharCode(98 + i) + '. a request object with ' +
            c[0] + ' is refused (openid-federation-automatic-client-' +
            'registration-invalid-*)');
  });
  log.debug("Leaving checkFederationRequestObject().");
}

// ---------------------------------------------------------------------------
// 5. ECDH-ES WITH apu AND apv (RFC 7518 section 4.6.2), against Appendix C's
// own worked example: Bob's key opens a JWE whose content key is the one the
// appendix derives with PartyUInfo "Alice" and PartyVInfo "Bob".
// ---------------------------------------------------------------------------
function checkEcdhPartyInfo(t) {
  log.debug("Entering checkEcdhPartyInfo().");
  t.log.info('=== 5. ECDH-ES honours apu and apv ===');
  const nodeCrypto = require('crypto');
  const stsCrypto = require('../common/crypto');
  const aliceEpk = { kty: 'EC', crv: 'P-256',
    x: 'gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0',
    y: 'SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps' };
  const bob = { kty: 'EC', crv: 'P-256',
    x: 'weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ',
    y: 'e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck',
    d: 'VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw' };
  // RFC 7518 Appendix C's derived key.
  const cek = Buffer.from('VqqN6vgjbSBcIijNcacQGg', 'base64url');
  const header = Buffer.from(JSON.stringify({
    alg: 'ECDH-ES', enc: 'A128GCM', apu: 'QWxpY2U', apv: 'Qm9i',
    epk: aliceEpk })).toString('base64url');
  const iv = nodeCrypto.randomBytes(12);
  const cipher = nodeCrypto.createCipheriv('aes-128-gcm', cek, iv);
  cipher.setAAD(Buffer.from(header, 'ascii'));
  const ciphertext = Buffer.concat([cipher.update('{"vp_token":{}}', 'utf8'),
                                    cipher.final()]);
  const compact = [header, '', iv.toString('base64url'),
                   ciphertext.toString('base64url'),
                   cipher.getAuthTag().toString('base64url')].join('.');
  let opened = null;
  try {
    opened = stsCrypto.decryptJweCompact(compact, {
      privateKey: nodeCrypto.createPrivateKey({ key: bob, format: 'jwk' }),
      allowedAlg: ['ECDH-ES'], allowedEnc: ['A128GCM'] });
  } catch (e) {
    log.debug("Caught in checkEcdhPartyInfo(): " + ((e && e.message) || e));
    opened = { plaintext: 'refused: ' + e.message };
  }
  t.equal(opened.plaintext, '{"vp_token":{}}',
          '5a. a JWE whose header carries apu and apv is opened with the ' +
          'key RFC 7518 Appendix C derives (the conformance suite\'s ' +
          'direct_post.jwt modules)');
  log.debug("Leaving checkEcdhPartyInfo().");
}

// ---------------------------------------------------------------------------
// 6. OPENID4VCI CREDENTIAL RESPONSE ENCRYPTION TO AN EC KEY (#187): the HAIP
// issuer plan asks for ECDH-ES to a P-256 key, which this issuer refused
// (RSA-OAEP-256 only). Each algorithm is taken with the key type it fits.
// ---------------------------------------------------------------------------
function checkCredentialResponseEcdh(t) {
  log.debug("Entering checkCredentialResponseEcdh().");
  t.log.info('=== 6. a Credential Response encrypted to an EC key ===');
  const nodeCrypto = require('crypto');
  const stsCrypto = require('../common/crypto');
  const issuer = require('../oid4vc/vc_issuer');
  const pair = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
                            { alg: 'ECDH-ES' });
  t.equal(issuer.encryptionProblem({ jwk: jwk, enc: 'A128GCM' }), '',
          '6a. an EC P-256 key with ECDH-ES is accepted');
  t.check(/ECDH-ES only/.test(issuer.encryptionProblem({
    jwk: Object.assign({}, jwk, { alg: 'RSA-OAEP-256' }), enc: 'A128GCM' })),
          '6b. but not with RSA-OAEP-256, which is an RSA key\'s');
  t.check(/EC public key on/.test(issuer.encryptionProblem({
    jwk: Object.assign({}, jwk, { crv: 'secp256k1' }), enc: 'A128GCM' })),
          '6c. and not on a curve outside P-256, P-384 and P-521');
  const compact = issuer.encryptToJwe('{"credentials":[]}',
                                      { jwk: jwk, enc: 'A128GCM' });
  let opened = null;
  try {
    opened = stsCrypto.decryptJweCompact(compact, {
      privateKey: pair.privateKey,
      allowedAlg: ['ECDH-ES'], allowedEnc: ['A128GCM'] });
  } catch (e) {
    log.debug("Caught in checkCredentialResponseEcdh(): " +
              ((e && e.message) || e));
    opened = { plaintext: 'refused: ' + e.message };
  }
  t.equal(opened.plaintext, '{"credentials":[]}',
          '6d. the response is an ECDH-ES JWE the wallet\'s key opens');
  // Section 8.2's zip (DEF, raw DEFLATE before encryption), which the HAIP
  // plan's second happy flow asks for.
  t.equal(issuer.encryptionProblem({ jwk: jwk, enc: 'A128GCM', zip: 'DEF' }),
          '', '6e. zip DEF is accepted');
  t.check(/zip DEF only/.test(issuer.encryptionProblem({
    jwk: jwk, enc: 'A128GCM', zip: 'GZIP' })), '6f. and nothing else');
  // The wallet's side by hand, to an RSA key so that the unwrap is one call:
  // decryptJweCompact() reads no compressed JWE (this service accepts none).
  const rsa = nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsaJwk = rsa.publicKey.export({ format: 'jwk' });
  const zipped = issuer.encryptToJwe('{"credentials":["x"]}',
    { jwk: rsaJwk, enc: 'A128GCM', zip: 'DEF' }).split('.');
  const zhead = JSON.parse(Buffer.from(zipped[0], 'base64url')
    .toString('utf8'));
  let inflated = '';
  try {
    const cek = nodeCrypto.privateDecrypt({ key: rsa.privateKey,
      padding: nodeCrypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256' }, Buffer.from(zipped[1], 'base64url'));
    const decipher = nodeCrypto.createDecipheriv('aes-128-gcm', cek,
      Buffer.from(zipped[2], 'base64url'));
    decipher.setAAD(Buffer.from(zipped[0], 'ascii'));
    decipher.setAuthTag(Buffer.from(zipped[4], 'base64url'));
    inflated = require('zlib').inflateRawSync(Buffer.concat([
      decipher.update(Buffer.from(zipped[3], 'base64url')),
      decipher.final()])).toString('utf8');
  } catch (e) {
    log.debug("Caught in checkCredentialResponseEcdh(): " +
              ((e && e.message) || e));
    inflated = 'refused: ' + e.message;
  }
  t.check(zhead.zip === 'DEF' && inflated === '{"credentials":["x"]}',
          '6g. a zip DEF response says so in its header and its content is ' +
          'raw DEFLATE of the payload (RFC 7518 section 7.3)',
          JSON.stringify(zhead).slice(0, 80) + ' ' + inflated);
  log.debug("Leaving checkCredentialResponseEcdh().");
}

// ---------------------------------------------------------------------------
// 7. A REQUEST NAMING NO RESPONSE TYPE (2026-11-04). The suite's
//    oidcc-response-type-missing photographs the refusal, which read
//    `response_type "" is not supported`; it now says the request names
//    none. The error and the code are unchanged.
// ---------------------------------------------------------------------------
function authorizationRequest(query) {
  log.debug("Entering authorizationRequest().");
  const headers = { host: 'sts.occf.example' };
  log.debug("Leaving authorizationRequest().");
  return { method: 'GET', path: '/oauth2/authorize',
           url: '/oauth2/authorize', originalUrl: '/oauth2/authorize',
           query: query, headers: headers, cookies: {}, body: '',
           protocol: 'https', secure: true, ip: '127.0.0.1',
           socket: { remoteAddress: '127.0.0.1' },
           get: function (k) {
             return headers[String(k).toLowerCase()];
           } };
}

function checkMissingResponseType(t) {
  log.debug("Entering checkMissingResponseType().");
  t.log.info('=== 7. a request naming no response_type says so ===');
  const oauth2 = require('../oauth-oidc/oauth2');
  const server = new oauth2.OAuth2Server(oauth2.OAuth2Server.defaultDeps());
  const vet = function (responseType) {
    log.debug("Entering vet().");
    const query = { client_id: 'occf-client-' + process.pid,
                    redirect_uri: 'https://occf-client.example/cb',
                    scope: 'openid', state: 's', nonce: 'n',
                    code_challenge: 'x'.repeat(43),
                    code_challenge_method: 'S256' };
    if (responseType !== undefined) {
      query.response_type = responseType;
    }
    const out = server.vetAuthorizationRequest(authorizationRequest(query));
    log.debug("Leaving vet().");
    return { code: out.code || '', error: out.error || '',
             description: String(out.description || '') };
  };
  const missing = vet(undefined);
  const empty = vet('');
  const unknown = vet('banana');
  t.check([missing, empty].every(function (r) {
    return r.code === 'STS-OAUTH-0162' &&
      r.error === 'unsupported_response_type' &&
      r.description === 'This request names no response_type, and every ' +
        'authorization request must name one (RFC 6749 section 3.1.1).';
  }), '7a. a request with no response_type, or an empty one, is told it ' +
      'names none (oidcc-response-type-missing), quoting no ""',
      JSON.stringify([missing, empty]));
  t.check(unknown.code === 'STS-OAUTH-0162' &&
          unknown.description === 'response_type "banana" is not supported.',
          '7b. one naming a response type this server does not know still ' +
          'quotes it', JSON.stringify(unknown));
  log.debug("Leaving checkMissingResponseType().");
}

// ---------------------------------------------------------------------------
// 8. "NONE OF THE 1": THE REGISTERED-LIST REFUSALS AS SENTENCES.
// ---------------------------------------------------------------------------
function checkRegisteredListSentences(t) {
  log.debug("Entering checkRegisteredListSentences().");
  t.log.info('=== 8. a registered-list refusal agrees in number ===');
  const one = { redirect_uris: ['https://a.example/cb'],
                post_logout_redirect_uris: ['https://a.example/out'] };
  const two = { redirect_uris: ['https://a.example/cb', 'https://b.example/cb'],
                post_logout_redirect_uris: ['https://a.example/out',
                                            'https://b.example/out'] };
  const inBcp = function (client) {
    log.debug("Entering inBcp().");
    const out = inRealm({ 'oauth2.rfc9700': true }, function () {
      return bcp.checkRedirectUri({ redirectUri: 'https://c.example/cb',
                                    client: client, clientId: 'occf-c' });
    });
    log.debug("Leaving inBcp().");
    return String((out && out.description) || '');
  };
  const clean = function (text) {
    return !/the 1 |\(s\)|ou=|oauthRedirectUri|none of/.test(text);
  };
  const single = inBcp(one);
  const plural = inBcp(two);
  // #1331: the registered URIs are never named, nor how many there are.
  const SAYS = 'RFC 9700 section 2.1: "https://c.example/cb" is not a ' +
    'redirect URI registered for this client, and a redirect_uri must ' +
    'match a registered one by exact string comparison (RFC 3986 section ' +
    '6.2.1).';
  const discloses = function (text) {
    return /a\.example|b\.example|\bthe 2\b|\b2 (?:redirect|post-logout)/
      .test(String(text));
  };
  t.check(single === SAYS && plural === SAYS && clean(single) &&
          clean(plural) && !discloses(single) && !discloses(plural),
          '8a. RFC 9700 mode: an unregistered redirect_uri is refused in ' +
          'one sentence that names only the address sent, never the ' +
          'registered ones or their number (#1331)',
          single + ' | ' + plural);
  const out1 = bcp.checkPostLogoutRedirectUri({ client: one,
    target: 'https://c.example/out' });
  const out2 = bcp.checkPostLogoutRedirectUri({ client: two,
    target: 'https://c.example/out' });
  t.check(out1.reason === 'it is not a post-logout redirect URI this ' +
          'client registered' && out2.reason === out1.reason &&
          out1.notRegistered === true && out1.registered === undefined &&
          out1.citation === 'RP-Initiated Logout 1.0 section 3' &&
          clean(String(out1.description)) && clean(String(out2.description)) &&
          !discloses(JSON.stringify(out1)) && !discloses(JSON.stringify(out2)),
          '8b. a post_logout_redirect_uri: the same, for one and for two, ' +
          'and nothing in the answer names a registered address (#1331)',
          JSON.stringify([out1, out2]));
  log.debug("Leaving checkRegisteredListSentences().");
}

function removeRealms() {
  log.debug("Entering removeRealms().");
  if (made && realms.get(REALM)) {
    realms.remove(REALM);
  }
  made = false;
  log.debug("Leaving removeRealms().");
}

function run(t) {
  log.debug("Entering run().");
  try {
    checkRefreshBinding(t);
    checkCodeSingleUse(t);
    checkFragmentSetting(t);
    checkFederationRequestObject(t);
    checkEcdhPartyInfo(t);
    checkCredentialResponseEcdh(t);
    checkMissingResponseType(t);
    checkRegisteredListSentences(t);
  } finally {
    removeRealms();
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'oidcc_conformance_findings',
  describe: 'the service fixes the OpenID conformance suite\'s OpenID ' +
            'Connect plans led to (#187): RFC 6749 section 6 and section ' +
            '4.1.2 in every mode',
  run: run
};
