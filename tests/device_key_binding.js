// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: device_key_binding.js
//
// ===========================================================================
// RFC 8628 AND OPENID CONNECT KEY BINDING (#150, 2026-09-26), in process.
//
//   1. the device codes: held under their digests and never as themselves
//      (#614), a user code normalised, pending then slow_down with
//      the interval grown by five, answered once, redeemed once, another
//      client's poll finding nothing, expiry, and the sweep;
//   2. DPoP: a server nonce held under its digest (#614), an ML-DSA-44
//      proof verified and bound to its AKP thumbprint, and so every SLH-DSA
//      and composite one, an AKP key carrying `priv` refused, and an AKP
//      key naming another parameter set refused;
//   3. Key Binding: c_s256 required where bound_key was granted and ignored
//      where it was not, and a bound ID Token presented without a proof from
//      its key refused.
// ===========================================================================

delete process.env.CONFIG_FILE;

const crypto = require('crypto');
const config = require('../common/config');
const realms = require('../common/realms');
const stsCrypto = require('../common/crypto');
const device = require('../oauth-oidc/device_authorization');
const dpop = require('../oauth-oidc/dpop');
const pqJose = require('../common/pq_jose');
const oauth2 = require('../oauth-oidc/oauth2');
const scopePolicy = require('../common/scope_policy');
// The agent register is the directory's, and an unreadable one refuses (#3028).
require('../ldap/ldap_server');

const log = require('bunyan').createLogger({ name: 'device_key_binding',
  level: process.env.LOG_LEVEL || 'info' });

const HTU = 'https://sts.test/oauth2/token';

// A DeviceAuthorization with the test's clock and a claim that is once.
function instance(clock) {
  log.debug("Entering instance().");
  const taken = new Set();
  const deps = Object.assign(device.DeviceAuthorization.defaultDeps(), {
    now: function () {
      return clock.now;
    },
    claims: {
      // By scope and value, as the claim table keys it: the answer
      // (#2845) and the redemption are two claims on one device code.
      claim: function (opts) {
        const key = opts.scope + ' ' + opts.value;
        const ok = !taken.has(key);
        taken.add(key);
        return Promise.resolve(ok ? { ok: true } :
                                    { ok: false, reason: 'taken' });
      }
    }
  });
  log.debug("Leaving instance().");
  return new device.DeviceAuthorization(deps);
}

function proof(alg, extra, jwkOver) {
  log.debug("Entering proof().");
  const pq = pqJose.isPqAlg(alg);
  const pair = pq ? null :
    crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  let jwk;
  let sign;
  if (/^ML-DSA-(44|65|87)$/.test(alg)) {
    const k = crypto.generateKeyPairSync(alg.toLowerCase());
    jwk = { kty: 'AKP', alg: alg, pub: k.publicKey.export({ format: 'jwk' })
      .pub };
    sign = function (input) {
      return crypto.sign(null, input, k.privateKey);
    };
  } else if (pq) {
    // SLH-DSA and the composites: node has no key type for a composite, so
    // the pair and the signature are `pq_jose.js`'s.
    const k = pqJose.generate(alg);
    jwk = { kty: 'AKP', alg: alg, pub: k.pub.toString('base64url') };
    sign = function (input) {
      return pqJose.sign(alg, k.priv, input);
    };
  } else {
    const j = pair.publicKey.export({ format: 'jwk' });
    jwk = { kty: 'EC', crv: j.crv, x: j.x, y: j.y };
    sign = function (input) {
      return crypto.sign('sha256', input, { key: pair.privateKey,
                                            dsaEncoding: 'ieee-p1363' });
    };
  }
  jwk = Object.assign(jwk, jwkOver || {});
  const header = { typ: 'dpop+jwt', alg: alg, jwk: jwk };
  const payload = Object.assign({ jti: crypto.randomBytes(12)
    .toString('base64url'), htm: 'POST', htu: HTU,
    iat: Math.floor(Date.now() / 1000) }, extra || {});
  const input = Buffer.from(JSON.stringify(header)).toString('base64url') +
    '.' + Buffer.from(JSON.stringify(payload)).toString('base64url');
  log.debug("Leaving proof().");
  return { jwt: input + '.' + sign(Buffer.from(input, 'ascii'))
    .toString('base64url'), jwk: jwk };
}

async function run(t) {
  log.debug("Entering run().");
  config.setOverride('oauth2.deviceAuthorization', true);
  try {
    await body(t);
  } finally {
    config.clearOverride('oauth2.deviceAuthorization');
  }
  log.debug("Leaving run().");
}

async function body(t) {
  log.debug("Entering body().");
  t.log.info('=== 1. the device codes ===');
  const clock = { now: 1000000000000 };
  const d = instance(clock);
  const made = d.create('dev-client', 'The Television', 'openid', '');
  const typed = made.userCode.slice(0, 4).toLowerCase() + ' - ' +
    made.userCode.slice(4);
  t.check(/^[A-Z]{8}$/.test(made.userCode) &&
          /^[A-Za-z0-9_-]{43}$/.test(made.deviceCode) &&
          d.byUserCode(typed) && d.byUserCode(typed).deviceKey ===
            stsCrypto.credentialDigest(made.deviceCode) &&
          d.byUserCode(typed).userCode === made.userCode,
          '1a. a 256-bit device code and an eight-letter user code, found ' +
          'however it is typed (section 6.1)');
  // #614: the store holds the two codes' digests and neither code.
  const rows = JSON.stringify(realms.handleFor('oauth2.deviceCodes')
    .dump('default'));
  t.check(rows.indexOf(made.deviceCode) < 0 &&
          rows.indexOf(made.userCode) < 0 &&
          rows.indexOf('d|' + stsCrypto.credentialDigest(made.deviceCode)) >=
            0 &&
          rows.indexOf('u|' + stsCrypto.credentialDigest(made.userCode)) >= 0,
          '1a-ii. the store is keyed by the codes\' digests and holds ' +
          'neither code (#614)', rows.slice(0, 300));
  const initial = Number(made.interval);
  const first = d.poll(made.deviceCode, 'dev-client');
  const fast = d.poll(made.deviceCode, 'dev-client');
  t.check(first.state === 'pending' && fast.state === 'slow_down' &&
          fast.record.interval === initial + 5 &&
          d.poll(made.deviceCode, 'another').state === 'unknown',
          '1b. pending, then slow_down with the interval grown by five; ' +
          'another client finds nothing', JSON.stringify(fast.record));
  const answered = await d.answer(typed, 'dev-alice', true,
    { acr: 'pwd', amr: ['pwd'], authTime: 12345, sessionId: 'sid-1' });
  t.check(answered.ok && answered.record.approval.sessionId === 'sid-1' &&
          !(await d.answer(typed, 'dev-alice', true, {})).ok &&
          !d.byUserCode(typed),
          '1c. approved with what the session proved, and once');
  const approved = d.poll(made.deviceCode, 'dev-client');
  t.check(approved.state === 'approved' &&
          await d.redeem(approved.record) &&
          !(await d.redeem(approved.record)) &&
          d.poll(made.deviceCode, 'dev-client').state === 'redeemed',
          '1d. approved, redeemed once');
  const late = d.create('dev-client', '', 'openid', '');
  clock.now += 3600 * 1000;
  t.check(d.poll(late.deviceCode, 'dev-client').state === 'expired' &&
          !d.byUserCode(late.userCode),
          '1e. past its lifetime, expired');
  clock.now += 3 * 3600 * 1000;
  const swept = await d.sweep();
  t.check(d.poll(made.deviceCode, 'dev-client').state === 'unknown' &&
          /removed/.test(swept.summary),
          '1f. the sweep removes what finished long ago', swept.summary);

  t.log.info('=== 2. DPoP keys ===');
  const ml = proof('ML-DSA-44');
  const mlChecked = dpop.verifyProof(ml.jwt, { htm: 'POST', htu: HTU });
  t.check(mlChecked.ok && mlChecked.jkt === stsCrypto.jwkThumbprint(ml.jwk) &&
          dpop.SIGNING_ALGS.indexOf('ML-DSA-87') >= 0,
          '2a. an ML-DSA-44 proof verifies and binds to its AKP thumbprint',
          JSON.stringify(mlChecked).slice(0, 300));
  // Every post-quantum algorithm since 2026-12-08, not ML-DSA alone: each
  // is an AKP key, so each binds to its RFC 9964 thumbprint.
  const morePq = ['SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128s',
                  'ML-DSA-44-ES256', 'ML-DSA-65-ES256', 'ML-DSA-65-ES384',
                  'ML-DSA-87-ES384', 'ML-DSA-44-Ed25519',
                  'ML-DSA-65-Ed25519', 'ML-DSA-87-Ed448'];
  const pqRefused = morePq.filter(function (alg) {
    const made = proof(alg);
    const checked = dpop.verifyProof(made.jwt, { htm: 'POST', htu: HTU });
    return !(checked.ok &&
             checked.jkt === stsCrypto.jwkThumbprint(made.jwk) &&
             dpop.SIGNING_ALGS.indexOf(alg) >= 0);
  });
  t.check(pqRefused.length === 0,
          '2b. an SLH-DSA or composite proof verifies and binds to its AKP ' +
          'thumbprint', JSON.stringify(pqRefused));
  const priv = dpop.verifyProof(proof('ML-DSA-44', null, { priv: 'AAAA' })
    .jwt, { htm: 'POST', htu: HTU });
  const other = dpop.verifyProof(proof('ML-DSA-44', null,
                                       { alg: 'ML-DSA-65' }).jwt,
                                 { htm: 'POST', htu: HTU });
  t.check(!priv.ok && priv.errorCode === 'STS-OAUTH-0101' &&
          !other.ok && other.errorCode === 'STS-OAUTH-0102',
          '2c. an AKP key with priv, or naming another parameter set, is ' +
          'refused', JSON.stringify([priv.errorCode, other.errorCode]));

  // #614: a server nonce is held under its digest, never as itself, and is
  // still found current when presented.
  const nonce = dpop.issueNonce();
  const nonceRows = JSON.stringify(realms.handleFor('dpop.issuedNonces')
    .dump('default'));
  t.check(dpop.nonceIsCurrent(nonce) && !dpop.nonceIsCurrent(
            stsCrypto.credentialDigest(nonce)) &&
          nonceRows.indexOf(nonce) < 0 &&
          nonceRows.indexOf(stsCrypto.credentialDigest(nonce)) >= 0,
          '2e. a DPoP nonce is held under its digest, found when presented, ' +
          'and its digest is not itself a nonce (#614)',
          nonceRows.slice(0, 200));

  t.log.info('=== 3. Key Binding ===');
  const code = 'a-code-' + crypto.randomBytes(8).toString('hex');
  const hash = crypto.createHash('sha256').update(code, 'ascii')
    .digest('base64url');
  const withHash = { claims: { c_s256: hash } };
  const wrongHash = { claims: { c_s256: 'nope' } };
  const server = oauth2;
  const refusal = function (scope, pr) {
    return server.boundKeyProofRefusal(scope, code, pr);
  };
  t.check(refusal('openid', null) === null &&
          refusal('openid bound_key', withHash) === null &&
          refusal('openid bound_key', null).code === 'STS-OAUTH-0702' &&
          refusal('openid bound_key', wrongHash).code === 'STS-OAUTH-0703',
          '3a. c_s256 is required and checked where bound_key was granted');
  const jwk = ml.jwk;
  const jkt = stsCrypto.jwkThumbprint(jwk);
  const bound = { sub: 'x', cnf: { jwk: jwk } };
  t.check(server.boundIdTokenRefusal({ sub: 'x' }, '') === null &&
          server.boundIdTokenRefusal(bound, jkt) === null &&
          server.boundIdTokenRefusal(bound, '').code === 'STS-OAUTH-0707' &&
          server.boundIdTokenRefusal(bound, 'another').code ===
            'STS-OAUTH-0707',
          '3b. a bound ID Token needs a proof from the key it names');

  t.log.info('=== 4. Key Binding turned off (#315) ===');
  // The default set holds bound_key under `identity` and `legacy`; since
  // #1589 the default is `openid` alone, so the check names `identity`.
  config.setOverride('oauth2.undeclaredClientScopes', 'identity');
  t.check(server.keyBindingOn() === true &&
          scopePolicy.defaultScopes().indexOf('bound_key') >= 0,
          '4a. on by default, and bound_key is in the identity default set');
  config.setOverride('oauth2.keyBinding', false);
  try {
    t.check(server.keyBindingOn() === false &&
            scopePolicy.defaultScopes().indexOf('bound_key') < 0 &&
            scopePolicy.defaultScopes().indexOf('openid') >= 0,
            '4b. off: bound_key leaves the default scope set, openid stays');
    t.check(refusal('openid bound_key', null) === null &&
            refusal('openid bound_key', wrongHash) === null,
            '4c. off: a grant naming bound_key needs no c_s256');
  } finally {
    config.clearOverride('oauth2.keyBinding');
    config.clearOverride('oauth2.undeclaredClientScopes');
  }
  log.debug("Leaving body().");
}

module.exports = {
  name: 'device_key_binding',
  describe: 'RFC 8628 device codes and OpenID Connect Key Binding (#150): ' +
            'the codes\' life, ML-DSA DPoP keys, c_s256 and section 7, ' +
            'and oauth2.keyBinding off (#315)',
  run: run
};
