// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_platform_kit.js
//
// ---------------------------------------------------------------------------
// AN OUTSIDE ISSUER OF ASSERTIONS ABOUT AGENTS (#3028, section 20).
//
// A key of its own, its JWKS, and assertions signed with it: a Workload
// Authorization Grant, an Identity Assertion Authorization Grant, or a plain
// JWT. Not a job, and nothing from the service.
// ---------------------------------------------------------------------------

const crypto = require('crypto');
const kit = require('./agent_job_kit.js');

const log = require('bunyan').createLogger({ name: 'agent_platform_kit',
  level: process.env.LOG_LEVEL || 'info' });

const GRANT = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
// The same, for an assertion that names a DPoP key.
const DPOP_GRANT = 'urn:ietf:params:oauth:grant-type:jwt-dpop';
const WAG = 'oauth-wag+jwt';
const ID_JAG = 'oauth-id-jag+jwt';
const LIFE_S = 120;

function b64u(value) {
  log.debug('Entering b64u().');
  log.debug('Leaving b64u().');
  return Buffer.from(JSON.stringify(value)).toString('base64url');
}

/**
 * One issuer, with a key nobody else holds.
 *
 * @param name - its issuer identifier
 * @returns the issuer: its `jwks` and `sign(claims, header)`
 */
function issuer(name) {
  log.debug('Entering issuer(). ' + name);
  const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const kid = 'k-' + kit.stamp();
  const jwk = Object.assign(pair.publicKey.export({ format: 'jwk' }),
    { kid: kid, alg: 'ES256', use: 'sig' });

  // `claims` and `header` go over the defaults; undefined leaves one out.
  function sign(claims, header) {
    log.debug('Entering sign().');
    const now = Math.floor(Date.now() / 1000);
    const input = b64u(Object.assign({ alg: 'ES256', typ: 'JWT', kid: kid },
      header || {})) + '.' + b64u(Object.assign({ iss: name, iat: now,
      exp: now + LIFE_S, jti: crypto.randomUUID() }, claims));
    const signature = crypto.sign('sha256', Buffer.from(input),
      { key: pair.privateKey, dsaEncoding: 'ieee-p1363' });
    log.debug('Leaving sign().');
    return input + '.' + signature.toString('base64url');
  }

  // An RFC 9449 proof by this same key, for one POST.
  function proof(target) {
    log.debug('Entering proof().');
    log.debug('Leaving proof().');
    return sign({ iss: undefined, exp: undefined, htm: 'POST',
      htu: target }, { typ: 'dpop+jwt', kid: undefined,
      jwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y } });
  }

  // What `cnf.jkt` says of this key (RFC 7638).
  const jkt = crypto.createHash('sha256').update(JSON.stringify({
    crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest('base64url');
  log.debug('Leaving issuer().');
  return { issuer: name, kid: kid, jwks: { keys: [jwk] }, sign: sign,
           proof: proof, jkt: jkt };
}

module.exports = { issuer: issuer, GRANT: GRANT,
                   DPOP_GRANT: DPOP_GRANT, WAG: WAG, ID_JAG: ID_JAG };
