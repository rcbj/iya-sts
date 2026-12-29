// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: gnap_proof_matching.js
//
// ===========================================================================
// WHAT A GNAP KEY PROOF, A LOCATION AND A NAME ARE MATCHED AGAINST, in
// process. Each case has its control: the request that must still work.
//
//   1. ONE KEY PROOF, ONE USE, HOWEVER ITS SIGNATURE IS WRITTEN. A JWS proof
//      is remembered by what its signature IS: the same proof with its
//      base64url respelled, and an ECDSA one with s replaced by n - s, are
//      the replay they are (STS-GNAP-0271). Two proofs signed one after the
//      other by the same key are two proofs, and both are taken.
//   2. A LOCATION IS UNDER A RESOURCE SERVER'S URI at a path segment, a
//      query or a fragment, never by its first characters alone.
//   3. A MUTUAL TLS TOKEN IS PRESENTED UNDER ITS CLIENT'S TRUST MODEL, so an
//      application held to `pki` is held to it at the resource server too.
//   4. A NAME A CALLER SENDS IS LOOKED UP AMONG THE NAMES THERE ARE: `alg`,
//      a Subject Identifier's `format` and `hash_method` called `toString`
//      or `constructor` are refused as unknown.
//   5. WHAT CANNOT BE READ IS A REFUSAL and not an exception: a JOSE header
//      that is `null` or not an object, a certificate whose key node does
//      not load, and a biscuit whose start is no date.
// ===========================================================================

delete process.env.CONFIG_FILE;

const crypto = require('crypto');
const errorCodes = require('../common/error_codes');
const stsCrypto = require('../common/crypto');
const pqJose = require('../common/pq_jose');
const keys = require('../gnap/gnap_keys');
const gnapProof = require('../gnap/gnap_proof');
const gnapGrants = require('../gnap/gnap_grants');
const gnapRequest = require('../gnap/gnap_request');
const gnapRs = require('../gnap/gnap_rs');
const tokenBiscuit = require('../gnap/token_biscuit');

const log = require('bunyan').createLogger({ name: 'gnap_proof_matching',
  level: process.env.LOG_LEVEL || 'info' });

const BASE = 'https://as.test';
const PATH = '/gnap/tx';

// The order of each curve's group: s and n - s verify alike.
const ORDER = {
  ES256: BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84' +
                'f3b9cac2fc632551'),
  ES384: BigInt('0xffffffffffffffffffffffffffffffffffffffffffffffff' +
                'c7634d81f4372ddf581a0db248b0a77aecec196accc52973'),
  ES512: BigInt('0x01ff' + 'f'.repeat(62) +
                'fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47' +
                'aebb6fb71e91386409')
};
const HASH = { ES256: 'sha256', ES384: 'sha384', ES512: 'sha512' };
const CURVE = { ES256: 'P-256', ES384: 'P-384', ES512: 'P-521' };

function codeOf(result) {
  log.debug("Entering codeOf().");
  log.debug("Leaving codeOf().");
  return errorCodes.codeOf(result) || result.errorCode;
}

function b64u(value) {
  log.debug("Entering b64u().");
  log.debug("Leaving b64u().");
  return Buffer.from(value).toString('base64url');
}

// A GnapProof on the real modules, answering for this test's base URL.
function proofInstance() {
  log.debug("Entering proofInstance().");
  log.debug("Leaving proofInstance().");
  return new gnapProof.GnapProof(Object.assign(
    gnapProof.GnapProof.defaultDeps(), {
      baseUrlOf: function () {
        return BASE;
      }
    }));
}

function keyFor(alg) {
  log.debug("Entering keyFor(). " + alg);
  const pair = CURVE[alg]
    ? crypto.generateKeyPairSync('ec', { namedCurve: CURVE[alg] })
    : crypto.generateKeyPairSync('ed25519');
  log.debug("Leaving keyFor().");
  return { alg: alg, privateKey: pair.privateKey,
           jwk: Object.assign(pair.publicKey.export({ format: 'jwk' }),
                              { kid: 'k-' + alg, alg: alg }) };
}

function requestWith(compact, raw) {
  log.debug("Entering requestWith().");
  log.debug("Leaving requestWith().");
  return { method: 'POST', url: PATH, rawBody: raw,
           headers: { host: 'as.test', 'content-type': 'application/json',
                      'detached-jws': compact } };
}

// A grant request and its detached proof, in three parts.
function signed(key, headerOver) {
  log.debug("Entering signed().");
  const raw = Buffer.from(JSON.stringify({
    access_token: { access: ['photos'] },
    client: { key: { proof: 'jwsd', jwk: key.jwk } } }));
  const header = headerOver !== undefined ? headerOver
    : { typ: 'gnap-binding-jwsd', alg: key.alg, kid: key.jwk.kid,
        htm: 'POST', uri: BASE + PATH,
        created: Math.floor(Date.now() / 1000) };
  const head = b64u(JSON.stringify(header));
  const input = head + '.' +
    b64u(crypto.createHash('sha256').update(raw).digest());
  const signature = crypto.sign(HASH[key.alg] || null,
                                Buffer.from(input, 'ascii'),
                                { key: key.privateKey,
                                  dsaEncoding: 'ieee-p1363' });
  log.debug("Leaving signed().");
  return { raw: raw, head: head, signature: signature };
}

function verify(instance, key, parts, signatureText) {
  log.debug("Entering verify().");
  const req = requestWith(parts.head + '..' + signatureText, parts.raw);
  const descriptor = keys.describe({ proof: 'jwsd', jwk: key.jwk });
  const out = instance.verifyRequest(req, instance.readBody(req), descriptor,
                                     {});
  log.debug("Leaving verify().");
  return out.ok ? 'ok' : codeOf(out);
}

// The other s of an ECDSA signature, r and s of equal length.
function negated(alg, signature) {
  log.debug("Entering negated().");
  const half = signature.length / 2;
  const s = BigInt('0x' + signature.subarray(half).toString('hex'));
  const other = (ORDER[alg] - s).toString(16).padStart(half * 2, '0');
  log.debug("Leaving negated().");
  return Buffer.concat([signature.subarray(0, half),
                        Buffer.from(other, 'hex')]);
}

function proofsOnce(t) {
  log.debug("Entering proofsOnce().");
  const instance = proofInstance();
  ['ES256', 'ES384', 'ES512', 'EdDSA'].forEach(function (alg) {
    const key = keyFor(alg);
    const parts = signed(key);
    const text = b64u(parts.signature);
    const got = { first: verify(instance, key, parts, text),
                  same: verify(instance, key, parts, text),
                  padded: verify(instance, key, parts, text + '='),
                  spaced: verify(instance, key, parts,
                                 text.slice(0, 4) + '*' + text.slice(4)) };
    if (ORDER[alg]) {
      got.negated = verify(instance, key, parts,
                           b64u(negated(alg, parts.signature)));
    }
    t.check(got.first === 'ok' && got.same === 'STS-GNAP-0271',
            '1a. ' + alg + ': a key proof is taken once',
            JSON.stringify(got));
    t.check(got.padded !== 'ok' && got.spaced !== 'ok' &&
            got.negated !== 'ok',
            '1b. ' + alg + ': the same proof written another way is not a ' +
            'new one', JSON.stringify(got));
  });
  // Negated first: whichever of the two arrives first is the one use.
  const ec = keyFor('ES256');
  const one = signed(ec);
  const early = verify(instance, ec, one, b64u(negated('ES256',
                                                       one.signature)));
  const late = verify(instance, ec, one, b64u(one.signature));
  t.check(early === 'ok' && late === 'STS-GNAP-0271',
          '1c. and in the other order too', early + ' / ' + late);
  const again = [signed(ec), signed(ec)].map(function (parts) {
    return verify(instance, ec, parts, b64u(parts.signature));
  });
  t.check(again.join() === 'ok,ok',
          '1d. two proofs the client signed are both taken, in the same ' +
          'second too', again.join());
  // A composite's ECDSA half is at the end, in DER, and as malleable: its
  // name is the same whatever is there, and another signing has another.
  const composite = pqJose.generate('ML-DSA-65-ES256');
  const [sigA, sigB] = [1, 2].map(function (n) {
    return Buffer.from(stsCrypto.jwsSignatureOver('ML-DSA-65-ES256',
      composite.priv, Buffer.from('input ' + n)));
  });
  const altered = Buffer.from(sigA);
  altered[altered.length - 1] ^= 1;
  const named = [sigA, altered, sigB].map(function (one) {
    return stsCrypto.jwsSignatureName('ML-DSA-65-ES256', one);
  });
  t.check(named[0] === named[1] && named[0] !== named[2],
          '1e. a composite signature is named by its post-quantum half');
  log.debug("Leaving proofsOnce().");
}

function locations(t) {
  log.debug("Entering locations().");
  const deps = gnapGrants.GnapGrants.defaultDeps();
  const grants = new gnapGrants.GnapGrants(deps);
  const app = { identifier: 'photo-rs', registeredBy: 'administrator',
                fields: {} };
  grants.gnapApplications = function () {
    return [app];
  };
  let uris = ['https://rs.example/photos'];
  grants.fieldValues = function (one, name) {
    return name === 'resourceServerUri' ? uris : [];
  };
  const req = { headers: { host: 'as.test' }, protocol: 'https',
                secure: true, get: function (name) {
                  return this.headers[String(name).toLowerCase()];
                } };
  const named = function (location) {
    const refused = grants.unregisteredLocationRefusal(req, [
      { access: [{ type: 'x', locations: [location] }] }]);
    const found = grants.resourceServersFor([
      { type: 'x', locations: [location] }]);
    return (refused ? codeOf(refused) : 'known') + ' ' +
      (Array.isArray(found) ? found : Object.keys(found)).join();
  };
  const under = ['https://rs.example/photos', 'https://rs.example/photos/1',
                 'https://rs.example/photos?album=2',
                 'https://rs.example/photos#top'].map(named);
  t.check(under.every(function (one) {
    return one === 'known photo-rs';
  }), '2a. a location at or under a resource server\'s URI names it',
          JSON.stringify(under));
  const beside = ['https://rs.example/photos-private',
                  'https://rs.example/photosets/1'].map(named);
  uris = ['https://rs.example'];
  beside.push(named('https://rs.example.evil.test/photos'),
              named('https://rs.example@evil.test/photos'),
              named('https://rs.example:8443/photos'));
  t.check(beside.every(function (one) {
    return one === 'STS-GNAP-0903 ';
  }), '2b. one that only begins with the same characters does not',
          JSON.stringify(beside));
  const root = named('https://rs.example/photos');
  uris = ['https://rs.example/'];
  t.check(root === 'known photo-rs' &&
          named('https://rs.example/photos') === 'known photo-rs',
          '2c. a URI that is a whole origin, with or without its last ' +
          'slash, has everything on that origin under it', root);
  log.debug("Leaving locations().");
}

function presentedTrust(t) {
  log.debug("Entering presentedTrust().");
  const seen = [];
  const key = keyFor('ES256');
  const real = gnapRs.GnapRs.defaultDeps();
  const rs = new gnapRs.GnapRs(Object.assign(real, {
    store: Object.assign({}, real.store, {
      tokenByValue: function () {
        return { jti: 'j1', instanceId: 'strict-client', grantId: 'g1',
                 flags: [], key: { proof: 'mtls', jwk: key.jwk } };
      },
      getGrant: function () {
        return null;
      }
    }),
    revocation: { tokenProblem: function () {
      return null;
    } },
    monitor: { record: function () {
      return undefined;
    } },
    grants: { resolveKeyReference: function () {
      return null;
    }, mtlsTrustOfIdentifier: function (identifier) {
      return identifier === 'strict-client' ? 'pki' : 'pinned';
    } },
    proof: { readBody: function () {
      return { ok: true, hadContent: false, raw: Buffer.alloc(0) };
    }, verifyRequest: function (_req, _body, _descriptor, options) {
      seen.push(options);
      return { ok: true, replayKeys: [] };
    } }
  }));
  const answer = rs.presentation({ method: 'GET', url: '/photos',
    headers: { authorization: 'GNAP the-token' } });
  t.check(answer.ok && seen.length === 1 && seen[0].mtlsTrust === 'pki',
          '3. a token presented to a resource server is proved under the ' +
          'trust model of the client it was issued to',
          JSON.stringify([answer.ok, answer.why, seen]));
  log.debug("Leaving presentedTrust().");
}

function names(t) {
  log.debug("Entering names().");
  const key = keyFor('ES256');
  const algs = ['toString', 'constructor', 'hasOwnProperty', '__proto__']
    .map(function (alg) {
      const out = keys.describe({ proof: 'jwsd',
                                  jwk: Object.assign({}, key.jwk,
                                                     { alg: alg }) });
      return out.ok ? 'ok' : codeOf(out);
    });
  t.check(algs.every(function (one) {
    return one === 'STS-GNAP-0013';
  }), '4a. a JWK whose alg is a name every object has is refused',
          algs.join());
  const formats = ['constructor', 'toString', '__proto__'].map(
    function (format) {
      try {
        const out = gnapRequest.checkSubId({ format: format, x: 1 }, 'user');
        return out.ok ? 'ok' : codeOf(out);
      } catch (e) {
        log.debug("Caught in names(): " + ((e && e.message) || e));
        return 'threw ' + e.message;
      }
    });
  t.check(formats.every(function (one) {
    return one === 'STS-GNAP-0034';
  }), '4b. so is such a Subject Identifier format', formats.join());
  const hashes = ['constructor', 'toString', '__proto__'].map(
    function (method) {
      const out = gnapRequest.parseGrantRequest({
        access_token: { access: ['photos'] },
        client: { key: { proof: 'jwsd', jwk: key.jwk } },
        interact: { start: ['redirect'],
                    finish: { method: 'redirect', nonce: 'n1',
                              uri: 'https://client.test/cb',
                              hash_method: method } } });
      return out.ok ? 'ok' : codeOf(out);
    });
  t.check(hashes.every(function (one) {
    return one === 'STS-GNAP-0050';
  }), '4c. and such a hash_method', hashes.join());
  log.debug("Leaving names().");
}

function unreadable(t) {
  log.debug("Entering unreadable().");
  const instance = proofInstance();
  const key = keyFor('ES256');
  const got = [null, 7, 'text', []].map(function (header) {
    try {
      const parts = signed(key, header);
      return verify(instance, key, parts, b64u(parts.signature));
    } catch (e) {
      log.debug("Caught in unreadable(): " + ((e && e.message) || e));
      return 'threw ' + e.message;
    }
  });
  t.check(got.every(function (one) {
    return one === 'STS-GNAP-0262';
  }), '5a. a JOSE header that is no object is refused as one',
          got.join());
  const reader = new keys.GnapKeys(keys.GnapKeys.defaultDeps());
  reader.certificateFrom = function () {
    return { raw: Buffer.from('3000', 'hex'), get publicKey() {
      throw new Error('unsupported');
    } };
  };
  let cert = '';
  try {
    const out = reader.describe({ proof: 'jwsd', cert: 'AAAA' });
    cert = out.ok ? 'ok' : codeOf(out);
  } catch (e) {
    log.debug("Caught in unreadable(): " + ((e && e.message) || e));
    cert = 'threw ' + e.message;
  }
  t.check(cert === 'STS-GNAP-0008',
          '5b. a certificate whose public key cannot be read is refused',
          cert);
  const biscuit = new tokenBiscuit.TokenBiscuit(
    tokenBiscuit.TokenBiscuit.defaultDeps());
  const now = Math.floor(Date.now() / 1000);
  const readWith = function (over) {
    const facts = Object.assign({ gnap_token: ['j1'],
      issuer: ['https://as.test/gnap/tx'], subject: ['alice'],
      issued_at: [new Date(now * 1000)],
      expires: [new Date((now + 60) * 1000)],
      not_before: [new Date(now * 1000)], client_instance: ['c1'],
      cnf_jkt: ['A'.repeat(43)] }, over);
    biscuit.query = function (_answers, rule) {
      const name = /<- (\w+)\(/.exec(rule)[1];
      if (name === 'access') {
        return [[0, '"photos"']];
      }
      return (facts[name] || []).map(function (one) {
        return [one];
      });
    };
    const out = biscuit.readModel({});
    return out.ok ? 'ok' : codeOf(out) + ' ' + out.why;
  };
  const read = [readWith({}), readWith({ not_before: [] }),
                readWith({ not_before: ['soon'] })];
  t.check(read[0] === 'ok' && read[1] === 'ok' &&
          read[2].indexOf('STS-GNAP-0323') === 0,
          '5c. a biscuit whose start is no date is refused, never read as ' +
          'one with no start', read.join());
  log.debug("Leaving unreadable().");
}

async function run(t) {
  log.debug("Entering run().");
  proofsOnce(t);
  locations(t);
  presentedTrust(t);
  names(t);
  unreadable(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'gnap_proof_matching',
  describe: 'A GNAP key proof is used once however its signature is ' +
            'written, a location is matched by path segment, a token keeps ' +
            'its client\'s mutual TLS trust, and unknown names are refused',
  run: run
};
