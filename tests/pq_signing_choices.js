// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
'use strict';

// ---------------------------------------------------------------------------
// File: pq_signing_choices.js
// An algorithm choice for every token and assertion the service signs
// (#2694, phase 5 of #2683), each beside its nearest sibling's control.
//
//   A. THE SETTINGS: each new row exists in its group with the control its
//      sibling uses (an enum), offers what it argues, and defaults to what
//      was signed before; the named authorization server's member refuses
//      a value outside the list (STS-ADMIN-1120); a refused write of the
//      setting changes nothing.
//   B. THE DPoP KEYS AND THE FAPI CHOICE: `FapiClient.newKey()` makes an
//      ML-DSA-65 key whose proof an independent ML-DSA verifier (noble)
//      accepts, an Ed25519 one with no `y`; the relationship's choices
//      default to PS256 and ES256, honour a post-quantum one, and fall back
//      while keys.postQuantumSigning is off; a Bluesky server that does not
//      list the algorithm is named.
//   C. THE PERSON'S DID KEY: generateSigningJwkPair() makes AKP pairs for
//      ML-DSA and the composites whose private half signs what noble (or
//      the service's verifier, for a composite) verifies.
//   D. THE ENDPOINTS, in a child process: a refresh token whose inner JWS is
//      ML-DSA or composite and whose outer JWE is ML-KEM or HPKE, its inner
//      signature checked against /oauth2/jwks by noble (and, for
//      ML-DSA-65-ES384, both halves by noble and node), then redeemed; one
//      signed under a previous choice still redeems; the default is the
//      access token's algorithm; with keys.postQuantumSigning off the realm's
//      default signs. Then the access-token status list, GET /gnap/keys and
//      a GNAP JWT, a software statement and signed_metadata, each under
//      ML-DSA-65, the published alg and kid the ones that signed. And
//      (#2712) a named authorization server's own refresh_token_signing_alg
//      (ML-DSA-65, ML-DSA-65-ES384) inside its own refresh_token_encryption
//      alg and enc (ML-KEM-768, HPKE-10-KE), verified the same way and
//      redeemed at its own token endpoint.
//
// **SECTION D IS IN A CHILD** for `tests/refresh_token_encryption.js`'s
// reason: the whole protocol stack in `run.js`'s one process changes what
// later files see.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const nodeCrypto = require('crypto');
const childProcess = require('child_process');
const nobleDsa = require('@noble/post-quantum/ml-dsa.js');

const log = require('bunyan').createLogger({ name: 'pq_signing_choices',
  level: process.env.LOG_LEVEL || 'info' });
const HttpStatus = require('../common/http_status');

const ROOT = path.join(__dirname, '..');

const COMPOSITES = ['ML-DSA-44-ES256', 'ML-DSA-65-ES256', 'ML-DSA-65-ES384',
                    'ML-DSA-87-ES384', 'ML-DSA-44-Ed25519',
                    'ML-DSA-65-Ed25519', 'ML-DSA-87-Ed448'];
const ML_DSA = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];
// The composites with a provisional COSE number (#2686), which the status
// list's CWT form can sign; the two -03 composites have none.
const COSE_COMPOSITES = ['ML-DSA-44-ES256', 'ML-DSA-65-ES256',
                         'ML-DSA-65-ES384', 'ML-DSA-87-ES384',
                         'ML-DSA-44-Ed25519'];

// The settings rows by key.
function rowOf(config, key) {
  log.debug("Entering rowOf(). " + key);
  log.debug("Leaving rowOf().");
  return config.SETTINGS.filter(function (one) {
    return one.key === key;
  })[0] || null;
}

// The decoded protected header of a compact JWS or JWE.
function headerOf(compact) {
  log.debug("Entering headerOf().");
  log.debug("Leaving headerOf().");
  return JSON.parse(Buffer.from(String(compact).split('.')[0], 'base64url')
    .toString('utf8'));
}

// Whether noble verifies an ML-DSA JWS with an AKP public key.
function nobleVerifies(alg, jws, pub) {
  log.debug("Entering nobleVerifies(). " + alg);
  const parts = String(jws).split('.');
  const scheme = { 'ML-DSA-44': nobleDsa.ml_dsa44,
                   'ML-DSA-65': nobleDsa.ml_dsa65,
                   'ML-DSA-87': nobleDsa.ml_dsa87 }[alg];
  let ok = false;
  try {
    ok = !!scheme && scheme.verify(Buffer.from(pub, 'base64url'),
      Buffer.from(parts[0] + '.' + parts[1], 'ascii'),
      Buffer.from(parts[2], 'base64url'));
  } catch (e) {
    log.debug("Caught in nobleVerifies(): " + ((e && e.message) || e));
    ok = false;
  }
  log.debug("Leaving nobleVerifies(). " + ok);
  return ok;
}

function checkSettings(t, config) {
  log.debug("Entering checkSettings().");
  t.log.info('=== A. the settings, beside their siblings ===');
  const registry = require('../common/crypto_impl/algorithm_registry');
  const all = registry.asymmetricJoseNames();
  const cases = [
    ['oauth2.refreshTokenSigningAlg', 'OAuth 2.0 / OIDC', 'access-token',
     ['access-token'].concat(all)],
    ['oauth2.softwareStatementSigningAlg', 'OAuth 2.0 / OIDC', 'RS256', all],
    ['gnap.accessTokenSigningAlg', 'GNAP', 'default',
     ['default'].concat(all)]
  ];
  cases.forEach(function (one) {
    const row = rowOf(config, one[0]);
    t.check(!!row && row.type === 'enum' && row.group === one[1] &&
            row.runtime === true,
            'A1. ' + one[0] + ' is a runtime enum in ' + one[1] +
            ', the control its sibling uses', JSON.stringify(row && {
              type: row.type, group: row.group }));
    t.equal(row && row.dflt, one[2], 'A2. ' + one[0] + ' defaults to ' +
            one[2] + ', what was signed before');
    t.equal(JSON.stringify(row && row.enumValues), JSON.stringify(one[3]),
            'A3. and offers every asymmetric JWS algorithm');
  });
  const keys = config.SETTINGS.map(function (one) {
    return one.key;
  });
  t.check(keys.indexOf('oauth2.refreshTokenSigningAlg') + 1 ===
          keys.indexOf('oauth2.refreshTokenEncryptionAlg'),
          'A4. the refresh token\'s signing row sits just before its ' +
          'encryption rows, on the same page');
  const status = rowOf(config, 'oauth2.accessTokenStatusListSigningAlg');
  t.check(!!status && status.dflt === 'RS256' &&
          ML_DSA.every(function (alg) {
            return status.enumValues.indexOf(alg) >= 0;
          }) && COSE_COMPOSITES.every(function (alg) {
            return status.enumValues.indexOf(alg) >= 0;
          }) && status.enumValues.every(function (alg) {
            return (COMPOSITES.indexOf(alg) < 0 ||
                    COSE_COMPOSITES.indexOf(alg) >= 0) &&
              !/^SLH-DSA/.test(alg);
          }),
          'A5. the status list offers ML-DSA and the five composites with a ' +
          'COSE identifier (#2686), not SLH-DSA or the two -03 composites, ' +
          'which the CWT form has no identifier for; RS256 by default',
          status && status.enumValues.join(', '));
  const metadata = rowOf(config, 'oauth2.signedMetadataAlgorithm');
  t.check(ML_DSA.concat(COMPOSITES).every(function (alg) {
    return metadata.enumValues.indexOf(alg) >= 0;
  }) && metadata.dflt === 'ES384', 'A6. signed_metadata offers every ' +
          'ML-DSA set and composite, ES384 still the default');
  const did = rowOf(config, 'did.personKeyAlgorithm');
  t.check(ML_DSA.concat(COMPOSITES).every(function (alg) {
    return did.enumValues.indexOf(alg) >= 0;
  }) && did.dflt === 'ES384' && did.enumValues.every(function (alg) {
    return !/^SLH-DSA/.test(alg);
  }), 'A7. a person\'s DID key may be ML-DSA or a composite, ES384 the ' +
          'default');
  t.equal(config.value('oauth2.refreshTokenSigningAlg'), 'access-token',
          'A8. the running value is the default');
  const refused = config.setOverride('oauth2.refreshTokenSigningAlg',
                                     'HS256');
  t.check(refused && refused.ok === false &&
          config.value('oauth2.refreshTokenSigningAlg') === 'access-token',
          'A9. a value outside the list is refused and changes nothing',
          JSON.stringify(refused));
  log.debug("Leaving checkSettings().");
}

function checkFapi(t, config) {
  log.debug("Entering checkFapi().");
  t.log.info('=== B. the DPoP keys and the FAPI choice ===');
  const FapiClient = require('../federation/fapi_client');
  const AtprotoClient = require('../federation/atproto_client');
  const key = FapiClient.newKey('ML-DSA-65');
  t.check(key.alg === 'ML-DSA-65' && key.jwk.kty === 'AKP' &&
          !key.jwk.priv && !key.pem && !!key.priv,
          'B1. an ML-DSA-65 DPoP key is an AKP JWK, its public half alone in ' +
          'the header', JSON.stringify(Object.keys(key.jwk)));
  const proof = FapiClient.proof(key, 'POST', 'https://as.example/token',
                                 'n-1');
  const header = headerOf(proof);
  t.check(header.alg === 'ML-DSA-65' && header.typ === 'dpop+jwt' &&
          nobleVerifies('ML-DSA-65', proof, header.jwk.pub),
          'B2. its proof names ML-DSA-65 and an independent verifier (noble) ' +
          'accepts it against the header\'s own jwk');
  const ed = FapiClient.newKey('EdDSA');
  t.check(ed.jwk.kty === 'OKP' && ed.jwk.y === undefined && !!ed.pem,
          'B3. an EdDSA key has no y');
  const legacy = FapiClient.newKey();
  t.check(legacy.alg === 'ES256' && legacy.jwk.crv === 'P-256' &&
          headerOf(FapiClient.proof({ pem: legacy.pem, jwk: legacy.jwk },
            'GET', 'https://rs.example/', '')).alg === 'ES256',
          'B4. no choice is ES256, and a key sealed before #2694 (a PEM ' +
          'and no alg) still signs ES256');
  t.equal(FapiClient.signingAlgOf({}), 'PS256',
          'B5. no fedFapiSigningAlg is PS256');
  t.equal(FapiClient.dpopAlgOf({}), 'ES256', 'B6. no fedDpopAlg is ES256');
  t.equal(FapiClient.signingAlgOf({ fedFapiSigningAlg: 'ML-DSA-65-ES384' }),
          'ML-DSA-65-ES384', 'B7. a composite choice is honoured');
  t.equal(FapiClient.signingAlgOf({ fedFapiSigningAlg: 'RS256' }), 'PS256',
          'B8. one outside the list is the default');
  config.setOverride('keys.postQuantumSigning', false);
  try {
    t.equal(FapiClient.signingAlgOf({ fedFapiSigningAlg: 'ML-DSA-65' }),
            'PS256', 'B9. with keys.postQuantumSigning off a post-quantum ' +
            'choice signs PS256');
    t.equal(FapiClient.dpopAlgOf({ fedDpopAlg: 'ML-DSA-44' }), 'ES256',
            'B10. and a post-quantum DPoP key is ES256');
  } finally {
    config.clearOverride('keys.postQuantumSigning');
  }
  t.check(AtprotoClient.dpopAlgProblem(
    { dpop_signing_alg_values_supported: ['ES256'] }, key) !== '' &&
          AtprotoClient.dpopAlgProblem(
            { dpop_signing_alg_values_supported: ['ES256'] }, legacy) === '' &&
          AtprotoClient.dpopAlgProblem({}, key) === '',
          'B11. a Bluesky server listing ES256 alone is named for an ' +
          'ML-DSA key, and one listing nothing is asked');
  log.debug("Leaving checkFapi().");
}

function checkDidKeys(t, stsCrypto) {
  log.debug("Entering checkDidKeys().");
  t.log.info('=== C. a person\'s DID key ===');
  const failures = [];
  ML_DSA.concat(COMPOSITES).forEach(function (alg) {
    try {
      const pair = stsCrypto.generateSigningJwkPair(alg);
      const jws = stsCrypto.signJws({ sub: 'c' },
                                    Buffer.from(pair.privateJwk.priv,
                                                'base64url'),
                                    { algorithm: alg });
      const ok = ML_DSA.indexOf(alg) >= 0
        ? nobleVerifies(alg, jws, pair.publicJwk.pub)
        : stsCrypto.verifyCompactJws(jws, pair.publicJwk,
          { algorithms: [alg] }).claims.sub === 'c';
      // Since #2714 the pair carries a seed-form PKCS#8 PEM too, for an
      // application's DID key (tests/application_did_pq.js reads it).
      if (!ok || pair.publicJwk.kty !== 'AKP' ||
          !/^-----BEGIN PRIVATE KEY-----/.test(String(pair.privateKeyPem)) ||
          pair.kid !== stsCrypto.jwkThumbprint(pair.publicJwk)) {
        failures.push(alg);
      }
    } catch (e) {
      log.debug("Caught in checkDidKeys(): " + ((e && e.message) || e));
      failures.push(alg + ': ' + ((e && e.message) || e));
    }
  });
  t.check(!failures.length, 'C1. every ML-DSA and composite DID key pair is ' +
          'an AKP JWK whose private half signs what its public half verifies',
          failures.join('; '));
  let refused = false;
  try {
    stsCrypto.generateSigningJwkPair('SLH-DSA-SHA2-128s');
  } catch (e) {
    log.debug("Caught in checkDidKeys(): " + ((e && e.message) || e));
    refused = true;
  }
  t.check(refused, 'C2. an SLH-DSA DID key is not made');
  log.debug("Leaving checkDidKeys().");
}

// The child: the whole stack on an ephemeral port. It runs under `node -e`,
// which the code style exempts from the Entering/Leaving lines.
function childMain() {
  /* eslint-disable no-console */
  const ROOT_DIR = process.env.PQ_ROOT;
  const OUT = process.env.PQ_OUT;
  const noble = require(process.env.PQ_NOBLE);
  const nodeCryptoChild = require('crypto');
  const http = require('http');
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  function hdr(compact) {
    return JSON.parse(Buffer.from(String(compact).split('.')[0], 'base64url')
      .toString('utf8'));
  }
  function request(port, method, urlPath, form, headers) {
    return new Promise(function (resolve) {
      const body = form ? new URLSearchParams(form).toString() : '';
      const all = Object.assign({}, headers || {});
      if (form) {
        all['content-type'] = 'application/x-www-form-urlencoded';
        all['content-length'] = Buffer.byteLength(body);
      }
      const req = http.request({ host: '127.0.0.1', port: port,
        path: urlPath, method: method, headers: all }, function (res) {
        let text = '';
        res.on('data', function (c) { text += c; });
        res.on('end', function () {
          let json = null;
          try {
            json = JSON.parse(text);
          } catch (e) {
            // Not JSON (a status list is a JWT); the text is kept.
            json = null;
          }
          resolve({ status: res.statusCode, text: text, json: json });
        });
      });
      req.end(body);
    });
  }
  const SCHEMES = { 'ML-DSA-44': noble.ml_dsa44, 'ML-DSA-65': noble.ml_dsa65,
                    'ML-DSA-87': noble.ml_dsa87 };
  // An ML-DSA JWS, or ML-DSA-65-ES384 (draft-ietf-jose-pq-composite-sigs-07
  // sections 4 and 5: the ML-DSA half under the label as context, the
  // ECDSA P-384 half DER over M'), verified with noble and node alone.
  function independent(jws, jwk) {
    const parts = String(jws).split('.');
    const input = Buffer.from(parts[0] + '.' + parts[1], 'ascii');
    const sig = Buffer.from(parts[2], 'base64url');
    const pub = Buffer.from(jwk.pub, 'base64url');
    if (SCHEMES[jwk.alg]) {
      return SCHEMES[jwk.alg].verify(pub, input, sig);
    }
    if (jwk.alg !== 'ML-DSA-65-ES384') {
      return null;
    }
    const label = Buffer.from('COMPSIG-MLDSA65-ECDSA-P384-SHA512', 'ascii');
    const mPrime = Buffer.concat([
      Buffer.from('CompositeAlgorithmSignatures2025', 'ascii'), label,
      Buffer.from([0]),
      nodeCryptoChild.createHash('sha512').update(input).digest()]);
    const mlPub = pub.subarray(0, 1952);
    const point = pub.subarray(1952);
    const mlSig = sig.subarray(0, 3309);
    const ecSig = sig.subarray(3309);
    const ec = nodeCryptoChild.createPublicKey({ format: 'jwk', key: {
      kty: 'EC', crv: 'P-384',
      x: point.subarray(1, 49).toString('base64url'),
      y: point.subarray(49, 97).toString('base64url') } });
    return noble.ml_dsa65.verify(mlPub, mPrime, mlSig, label) &&
      nodeCryptoChild.verify('sha384', mPrime,
                             { key: ec, dsaEncoding: 'der' }, ecSig);
  }

  (async function () {
    require(ROOT_DIR + '/common/protocol_stack');
    const app = require(ROOT_DIR + '/common/app');
    const config = require(ROOT_DIR + '/common/config');
    const ldap = require(ROOT_DIR + '/ldap/ldap_server');
    const applications = require(ROOT_DIR + '/common/applications');
    const rt = require(ROOT_DIR + '/oauth-oidc/refresh_token_crypto');
    const servers = require(ROOT_DIR + '/oauth-oidc/authorization_servers');
    const errorCodes = require(ROOT_DIR + '/common/error_codes');
    const statements = require(ROOT_DIR + '/oauth-oidc/software_statement');
    const server = http.createServer(app);
    await new Promise(function (r) { server.listen(0, '127.0.0.1', r); });
    const port = server.address().port;
    const base = 'http://127.0.0.1:' + port;
    const client = { client_id: 'pq-client',
                     client_secret: 'pq-client-secret-0123456789' };
    ldap.createUser('pq-alice', { invent: false });
    applications.createApplication({ identifier: 'pq-client',
      protocols: ['oauth2'],
      fields: { oauthClientId: 'pq-client',
                oauthClientSecret: client.client_secret,
                oauthTokenEndpointAuthMethod: 'client_secret_post',
                oauthGrantType: ['password', 'refresh_token'] } });
    const set = function (key, value) {
      const done = config.setOverride(key, value);
      if (!done || done.ok === false) {
        throw new Error('setting ' + key + '=' + value + ' was refused: ' +
                        JSON.stringify(done));
      }
    };
    const jwks = async function () {
      return ((await request(port, 'GET', '/oauth2/jwks')).json || {}).keys ||
        [];
    };
    const keyFor = async function (kid) {
      return (await jwks()).filter(function (k) {
        return k.kid === kid;
      })[0] || null;
    };
    const issue = function () {
      return request(port, 'POST', '/oauth2/token', Object.assign({
        grant_type: 'password', username: 'pq-alice', password: 'anything',
        scope: 'openid offline_access' }, client));
    };
    const redeem = function (refresh) {
      return request(port, 'POST', '/oauth2/token', Object.assign({
        grant_type: 'refresh_token', refresh_token: refresh }, client));
    };

    // D1. The default: the access token's algorithm, inside an A256KW JWE.
    let r = await issue();
    const accessAlg = r.json && hdr(r.json.access_token).alg;
    const defaultInner = r.json && rt.open(r.json.refresh_token);
    note(r.status === HttpStatus.OK && hdr(defaultInner).alg === accessAlg,
         'D1. by default the inner JWS is signed with the access token\'s ' +
         'algorithm, as before', r.status + ' ' + accessAlg + ' / ' +
         (defaultInner && hdr(defaultInner).alg));

    // D2. Each pairing: a post-quantum or composite inner JWS, an ML-KEM or
    // HPKE outer JWE, the inner signature verified independently against
    // the published key, then the refresh grant.
    const pairings = [
      ['ML-DSA-65', 'ML-KEM-768', 'A256GCM'],
      ['ML-DSA-65-ES384', 'ML-KEM-1024+A256KW', 'A256GCM'],
      ['ML-DSA-87', 'HPKE-0', 'A128GCM'],
      ['ML-DSA-44', 'ML-KEM-512', 'A128CBC-HS256'],
      ['ML-DSA-44-Ed25519', 'HPKE-1-KE', 'A256GCM']
    ];
    let previous = null;
    for (const one of pairings) {
      set('oauth2.refreshTokenSigningAlg', one[0]);
      set('oauth2.refreshTokenEncryptionAlg', one[1]);
      set('oauth2.refreshTokenEncryptionEnc', one[2]);
      r = await issue();
      const refresh = r.json && r.json.refresh_token;
      const outer = refresh ? hdr(refresh) : {};
      const inner = refresh ? rt.open(refresh) : '';
      const innerHeader = inner ? hdr(inner) : {};
      const published = innerHeader.kid ? await keyFor(innerHeader.kid) : null;
      const verified = published ? independent(inner, published) : false;
      note(r.status === HttpStatus.OK && outer.alg === one[1] && outer
        .cty === 'JWT' &&
           innerHeader.alg === one[0] && !!published &&
           published.alg === one[0] && verified !== false,
           'D2. ' + one[0] + ' inside ' + one[1] + '/' + one[2] + ': the ' +
           'inner JWS names the published key' +
           (verified === null ? ' (a composite noble has no label for here: ' +
            'redeemed below)' : ', and noble verifies it'),
           r.status + ' outer=' + JSON.stringify(outer) + ' inner=' +
           JSON.stringify(innerHeader) + ' published=' + !!published +
           ' verified=' + verified);
      const redeemed = refresh ? await redeem(refresh) : { status: 0 };
      note(redeemed.status === HttpStatus.OK && redeemed.json &&
           hdr(rt.open(redeemed.json.refresh_token)).alg === one[0],
           'D3. and the refresh grant redeems it, handing back one signed ' +
           'the same way', redeemed.status + ' ' +
           String(redeemed.text).slice(0, 160));
      if (!previous && redeemed.json) {
        previous = redeemed.json.refresh_token;
      }
    }

    // D4. A token signed under a previous choice still redeems.
    set('oauth2.refreshTokenSigningAlg', 'ES256');
    set('oauth2.refreshTokenEncryptionAlg', 'A256KW');
    set('oauth2.refreshTokenEncryptionEnc', 'A256GCM');
    const old = previous ? await redeem(previous) : { status: 0 };
    note(old.status === HttpStatus.OK && old.json &&
         hdr(rt.open(old.json.refresh_token)).alg === 'ES256',
         'D4. an ML-DSA-65 refresh token issued before the choice changed ' +
         'to ES256 still redeems, and its successor is ES256',
         old.status + ' ' + String(old.text).slice(0, 160));

    // D5. keys.postQuantumSigning off: the realm's default signs.
    set('oauth2.refreshTokenSigningAlg', 'ML-DSA-65');
    set('keys.postQuantumSigning', false);
    r = await issue();
    const offAlg = r.json ? hdr(rt.open(r.json.refresh_token)).alg : '';
    note(r.status === HttpStatus.OK && offAlg && !/ML-DSA/.test(offAlg),
         'D5. with keys.postQuantumSigning off an ML-DSA choice signs with ' +
         'the realm\'s default instead', r.status + ' ' + offAlg);
    config.clearOverride('keys.postQuantumSigning');
    config.clearOverride('oauth2.refreshTokenSigningAlg');

    // D6. The named server's member refuses a value outside the list.
    servers.create({ id: 'pq-named' });
    const member = servers.setMember('pq-named',
      'refresh_token_signing_alg', 'HS256');
    const kept = servers.setMember('pq-named',
      'refresh_token_signing_alg', 'ML-DSA-65');
    note(member && member.ok === false &&
         errorCodes.codeOf(member) === 'STS-ADMIN-1120' &&
         kept && kept.ok === true,
         'D6. a named server\'s refresh_token_signing_alg outside the list ' +
         'is refused STS-ADMIN-1120, and ML-DSA-65 is kept',
         JSON.stringify(member) + ' ' + JSON.stringify(kept));

    // D6b. THE NAMED SERVER END TO END (#2712, the gap #2700 left): its own
    // refresh_token_signing_alg inside its own refresh_token_encryption_alg
    // and _enc, issued and redeemed at /{id}/oauth2/token, the inner
    // signature verified independently against /oauth2/jwks. The realm's
    // settings are at their defaults here, so every difference is the
    // server's.
    const named = [['ML-DSA-65', 'ML-KEM-768', 'A256GCM'],
                   ['ML-DSA-65-ES384', 'HPKE-10-KE', 'A256GCM']];
    for (const one of named) {
      servers.setMember('pq-named', 'refresh_token_signing_alg', one[0]);
      servers.setMember('pq-named', 'refresh_token_encryption_alg', one[1]);
      servers.setMember('pq-named', 'refresh_token_encryption_enc', one[2]);
      r = await request(port, 'POST', '/pq-named/oauth2/token',
        Object.assign({ grant_type: 'password', username: 'pq-alice',
                        password: 'anything',
                        scope: 'openid offline_access' }, client));
      const refresh = r.json && r.json.refresh_token;
      const outer = refresh ? hdr(refresh) : {};
      const inner = refresh ? rt.open(refresh) : '';
      const innerHeader = inner ? hdr(inner) : {};
      const published = innerHeader.kid ? await keyFor(innerHeader.kid) : null;
      const verified = published ? independent(inner, published) : false;
      note(r.status === HttpStatus.OK &&
           outer.alg === one[1] && outer.enc === one[2] &&
           outer.cty === 'JWT' && innerHeader.alg === one[0] &&
           !!published && published.alg === one[0] && verified === true,
           'D6b. the named server seals ' + one[0] + ' inside ' + one[1] +
           '/' + one[2] + ', and the inner signature verifies against ' +
           '/oauth2/jwks by noble' + (/ES384/.test(one[0]) ? ' and node' : ''),
           r.status + ' outer=' + JSON.stringify(outer) + ' inner=' +
           JSON.stringify(innerHeader) + ' verified=' + verified);
      const redeemed = refresh ? await request(port, 'POST',
        '/pq-named/oauth2/token', Object.assign({
          grant_type: 'refresh_token', refresh_token: refresh }, client))
        : { status: 0, text: '' };
      const nextOuter = redeemed.json ? hdr(redeemed.json.refresh_token) : {};
      note(redeemed.status === HttpStatus.OK && nextOuter.alg === one[1] &&
           hdr(rt.open(redeemed.json.refresh_token)).alg === one[0],
           'D6c. and it redeems there, its successor sealed the same way',
           redeemed.status + ' ' + String(redeemed.text).slice(0, 160));
    }
    const atRealm = await issue();
    note(atRealm.status === HttpStatus.OK &&
         hdr(atRealm.json.refresh_token).alg === 'A256KW' &&
         hdr(atRealm.json.refresh_token).enc === 'A256GCM',
         'D6d. while the realm\'s own server still seals A256KW / A256GCM',
         atRealm.status + ' ' + (atRealm.json &&
           JSON.stringify(hdr(atRealm.json.refresh_token))));
    ['refresh_token_signing_alg', 'refresh_token_encryption_alg',
     'refresh_token_encryption_enc'].forEach(function (name) {
      servers.resetMember('pq-named', name);
    });

    // D7. The access-token status list, both forms.
    set('oauth2.accessTokenStatusListSigningAlg', 'ML-DSA-65');
    const list = await request(port, 'GET',
                               '/status-lists/access-tokens');
    const listHeader = list.status === HttpStatus.OK ? hdr(list.text) : {};
    const listKey = listHeader.kid ? await keyFor(listHeader.kid) : null;
    note(list.status === HttpStatus.OK && listHeader.alg === 'ML-DSA-65' &&
         listKey &&
         independent(list.text.trim(), listKey) === true,
         'D7. the status list is signed ML-DSA-65, by the key its kid names ' +
         'in /oauth2/jwks, verified by noble',
         list.status + ' ' + JSON.stringify(listHeader));
    const cwt = await request(port, 'GET', '/status-lists/access-tokens',
      null, { accept: 'application/statuslist+cwt' });
    note(cwt.status === HttpStatus.OK,
         'D8. and the CWT form is served under it',
         cwt.status + ' ' + String(cwt.text).slice(0, 120));
    config.clearOverride('oauth2.accessTokenStatusListSigningAlg');

    // D9. GNAP: GET /gnap/keys names what signs, default and chosen.
    let keys = await request(port, 'GET', '/gnap/keys');
    const defaultGnap = keys.json && keys.json.jwt;
    note(keys.status === HttpStatus.OK && defaultGnap && defaultGnap.kid &&
         !!(await keyFor(defaultGnap.kid)),
         'D9. GET /gnap/keys names the realm default and a kid in ' +
         '/oauth2/jwks', keys.status + ' ' + JSON.stringify(defaultGnap));
    set('gnap.accessTokenSigningAlg', 'ML-DSA-65');
    keys = await request(port, 'GET', '/gnap/keys');
    const chosen = keys.json && keys.json.jwt;
    const gnapKey = chosen && chosen.kid ? await keyFor(chosen.kid) : null;
    note(chosen && chosen.alg === 'ML-DSA-65' && gnapKey &&
         gnapKey.alg === 'ML-DSA-65',
         'D10. with gnap.accessTokenSigningAlg ML-DSA-65 it names ' +
         'ML-DSA-65 and that key\'s kid', JSON.stringify(chosen));
    const gnapTokens = require(ROOT_DIR + '/gnap/gnap_tokens');
    note(gnapTokens.jwtSigningAlg() === 'ML-DSA-65',
         'D11. and the JWT formats sign ML-DSA-65', gnapTokens.jwtSigningAlg());
    config.clearOverride('gnap.accessTokenSigningAlg');

    // D12. A software statement this realm issues.
    set('oauth2.softwareStatementSigningAlg', 'ML-DSA-65');
    const made = await statements.issueAsync({ identifier: 'pq-client',
      metadata: { client_name: 'pq' }, base: base });
    const statement = made && made.softwareStatement;
    const stHeader = statement ? hdr(statement) : {};
    const stKey = stHeader.kid ? await keyFor(stHeader.kid) : null;
    note(made && made.ok && stHeader.alg === 'ML-DSA-65' && stKey &&
         independent(statement, stKey) === true,
         'D12. an issued software statement is ML-DSA-65, verified by noble ' +
         'against /oauth2/jwks', JSON.stringify(made && (made.errors ||
           stHeader)));
    const checked = statement
      ? await statements.verify(statement, { base: base }) : null;
    note(checked && checked.ok === true && checked.issuerKind === 'realm',
         'D13. and this realm verifies its own ML-DSA-65 statement',
         JSON.stringify(checked && (checked.description || checked.ok)));
    config.clearOverride('oauth2.softwareStatementSigningAlg');

    // D14. signed_metadata under a composite.
    set('oauth2.signedMetadataAlgorithm', 'ML-DSA-65-ES384');
    const meta = await request(port, 'GET',
                               '/.well-known/oauth-authorization-server');
    const signedMeta = meta.json && meta.json.signed_metadata;
    const metaHeader = signedMeta ? hdr(signedMeta) : {};
    const metaKey = metaHeader.kid ? await keyFor(metaHeader.kid) : null;
    note(signedMeta && metaHeader.alg === 'ML-DSA-65-ES384' && metaKey &&
         independent(signedMeta, metaKey) === true,
         'D14. signed_metadata is ML-DSA-65-ES384, both halves verified by ' +
         'noble and node', meta.status + ' ' + JSON.stringify(metaHeader));
    config.clearOverride('oauth2.signedMetadataAlgorithm');

    server.close();
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'the endpoint half threw',
                    detail: e.stack });
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function checkEndpoints(t) {
  log.debug("Entering checkEndpoints().");
  t.log.info('=== D. the endpoints, in a child process ===');
  const out = path.join(os.tmpdir(), 'pq-choices-' + process.pid + '-' +
                        nodeCrypto.randomBytes(8).toString('hex') + '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', 'const HttpStatus = require(' +
      JSON.stringify(require('path').join(__dirname, '..',
        'common', 'http_status')) +
      ');\n(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', PQ_ROOT: ROOT,
        PQ_OUT: out,
        PQ_NOBLE: require.resolve('@noble/post-quantum/ml-dsa.js') }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in checkEndpoints(): " + ((e && e.message) || e));
    // No report: the child died before writing one; reported below.
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    // Never written, which the read above has already reported.
    log.debug("Caught in checkEndpoints(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings), 'the child process reported its ' +
                                        'findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-800))) {
    log.debug("Leaving checkEndpoints().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving checkEndpoints().");
}

async function run(t) {
  log.debug("Entering run().");
  const config = require('../common/config');
  const stsCrypto = require('../common/crypto');
  checkSettings(t, config);
  checkFapi(t, config);
  checkDidKeys(t, stsCrypto);
  checkEndpoints(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'pq_signing_choices',
  describe: 'an algorithm choice for every token and assertion the service ' +
            'signs (#2694): the settings beside their siblings, the FAPI and ' +
            'DPoP choices, post-quantum DID keys, and nested refresh tokens ' +
            'with a post-quantum inner JWS and an ML-KEM or HPKE outer JWE ' +
            'verified independently and redeemed',
  run: run
};
