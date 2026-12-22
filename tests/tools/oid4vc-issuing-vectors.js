// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/oid4vc-issuing-vectors.js
//
// ---------------------------------------------------------------------------
// OPENID4VCI'S RULES, AS NODE ANSWERS THEM (#444): the `issuing` section of
// `oid4vc-node.json`, required by `oid4vc-vectors.js`.
//
//   metadata     vciMetadata() under several settings;
//   offers       makeOffer(), and checkTxCode() with spendPreAuthorizedCode()
//                as one offer is redeemed, guessed at and redeemed again;
//   requests     POST /oid4vci/credential, by its own handler: a request, the
//                token it came with, and the refusal or the issue;
//   deferred     the deferred endpoint, before, at and after its time;
//   notified     the notification endpoint;
//   times        the validity of a credential and of its status;
//   jwtvc        a jwt_vc_json.
//
// The stores and the claims are maps, and a credential is not built: what is
// recorded is who was let through, to what, and in which words the others
// were refused. A tool, not service code: it logs nothing.
// ---------------------------------------------------------------------------

const nodeCrypto = require('crypto');
const path = require('path');

const T = 1750000000000;
const BASE = 'https://sts.example.com';

function digestOf(text) {
  return nodeCrypto.createHash('sha256').update(String(text))
    .digest('base64url');
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function pairOf(type, options) {
  const pair = nodeCrypto.generateKeyPairSync(type, options);
  return { key: pair.privateKey, publicKey: pair.publicKey,
           public: pair.publicKey.export({ format: 'jwk' }) };
}

function jws(pair, header, payload) {
  const segment = function (value) {
    return Buffer.from(JSON.stringify(value)).toString('base64url');
  };
  const input = segment(header) + '.' + segment(payload);
  const signature = pair.public.kty === 'EC'
    ? nodeCrypto.sign('sha256', Buffer.from(input),
                      { key: pair.key, dsaEncoding: 'ieee-p1363' })
    : nodeCrypto.sign(null, Buffer.from(input), pair.key);
  return input + '.' + signature.toString('base64url');
}

// Values that are used once, as `cluster_claims.js` answers them.
function claimsOf(down) {
  const used = new Set();
  return { claim: async function (o) {
    if (down) {
      return { ok: false, reason: 'store', why: 'down' };
    }
    const key = o.scope + '|' + o.value;
    if (used.has(key)) {
      return { ok: false, reason: 'used' };
    }
    used.add(key);
    return { ok: true };
  } };
}

// Random values that count.
function counting(stsCrypto) {
  let n = 0;
  return Object.assign({}, stsCrypto, {
    randomBytes: function (count) {
      return Buffer.from(Array.from({ length: count }, function () {
        n += 1;
        return n % 256;
      }));
    },
    randomInt: function (min) {
      n += 1;
      return min + n;
    },
    randomUuid: function () { return 'a-uuid'; }
  });
}

function responseOf(errorCodes) {
  const out = { status: 0, body: null, headers: {} };
  const res = {
    status: function (code) { out.status = code; return res; },
    type: function () { return res; },
    set: function (name, value) { out.headers[name] = value; return res; },
    get: function () { return ''; },
    send: function (body) { out.body = body; return res; },
    end: function () { return res; }
  };
  return { res: res, answer: function () {
    let body = null;
    if (out.body) {
      body = JSON.parse(out.body);
    }
    return { status: out.status, body: body,
             code: errorCodes.codeOf(res) || '' };
  } };
}

function handlersOf(module) {
  const out = {};
  const note = function (path, fn) { out[path] = fn; };
  module.registerRoutes({ get: note, post: note });
  return out;
}

async function offerVectors(ROOT, stsCrypto) {
  const drawn = stsCrypto.randomInt;
  try {
    return await offersOf(ROOT, stsCrypto);
  } finally {
    stsCrypto.randomInt = drawn;
  }
}

function offersOf(ROOT, stsCrypto) {
  const { VcOffers, DigestKeyedStore } =
    require(path.join(ROOT, 'oid4vc/vc_offers'));
  const make = function (settings, product, down) {
    const random = counting(stsCrypto);
    const values = Object.assign({ 'oid4vci.offerTtlS': 600,
      'oid4vci.txCodeLength': 5, 'oid4vci.txCodeMaxAttempts': 3,
      'oid4vci.walletInvocation': '' }, settings);
    // `newTxCode()` asks the module rather than its dependencies.
    stsCrypto.randomInt = random.randomInt;
    const deps = Object.assign(VcOffers.defaultDeps(), {
      logArtifact: function () {}, stsCrypto: random,
      baseUrlOf: function () { return BASE; },
      randomId: function (n) {
        return random.randomBytes(n).toString('base64url');
      },
      mode: { verifiesCredentials: function () { return product; } },
      config: { value: function (key) { return values[key]; } },
      clusterClaims: claimsOf(down) });
    ['credentialOffers', 'issuerStates', 'preAuthorizedCodes',
     'deferredTransactions'].forEach(function (name) {
      deps[name] = new DigestKeyedStore(new Map());
    });
    return { offers: new VcOffers(deps), deps: deps, values: values };
  };
  const made = [];
  const SETTINGS = [{}, { 'oid4vci.walletInvocation': 'haip-vci',
    'oid4vci.txCodeLength': 8 }, { 'oid4vci.txCodeLength': 2,
    'oid4vci.offerTtlS': 0 }];
  for (const settings of SETTINGS) {
    for (const mode of ['same-device', 'cross-device', 'deferred']) {
      for (const by of [false, true]) {
        const one = make(settings, true);
        const stamped = one.offers.makeOffer({}, {
          configurationIds: ['IdentityCredential', 'x"\u00e9'], mode: mode,
          user: { username: 'ada' }, byReference: by, signingAlg: 'ES256',
          wallet: by ? 'https://wallet.test/w' : '' });
        delete stamped.built.mode;
        made.push({ settings: one.values, mode: mode, byReference: by,
                    answer: stamped });
      }
    }
  }
  // One offer, and what is presented to it in turn: `code` is right, wrong,
  // absent; `at` moves the clock.
  const TURNS = [
    ['right', 'right'], ['none', 'right', 'right'],
    ['wrong', 'wrong', 'right'], ['wrong', 'wrong', 'wrong', 'right'],
    ['late'], ['wrong', 'late', 'right'], ['wrong', 'wrong', 'none']
  ];
  const redeemed = [];
  return (async function () {
    for (const turns of TURNS) {
      for (const how of [[true, false], [false, false], [true, true]]) {
        const one = make({}, how[0], how[1]);
        const built = one.offers.makeOffer({}, { mode: 'cross-device',
          configurationIds: ['IdentityCredential'],
          user: { username: 'ada' } }).built;
        const store = one.deps.preAuthorizedCodes;
        const steps = [];
        for (const turn of turns) {
          const now = Date.now;
          if (turn === 'late') {
            Date.now = function () { return T + 600001; };
          }
          const code = built.preAuthorizedCode;
          const record = store.get(code);
          let answer = null;
          if (!record) {
            answer = 'STS-OAUTH-0207';
          } else if (record.expires < Date.now()) {
            store.delete(code);
            answer = 'STS-OAUTH-0208';
          } else {
            const tx = await one.offers.checkTxCode(code, record,
              turn === 'none' ? undefined
                : turn === 'wrong' ? '00000' : built.txCode);
            if (tx.ok) {
              store.delete(code);
              const spent = await one.offers.spendPreAuthorizedCode(code,
                                                                    record);
              answer = spent.ok ? 'ok' : spent.errorCode;
            } else {
              answer = tx.store ? 'STS-VC-0051'
                : tx.missing ? 'STS-OAUTH-0209'
                  : tx.spent ? 'STS-OAUTH-0210' : 'STS-OAUTH-0211';
              if (tx.attemptsLeft !== undefined && !tx.spent) {
                answer += ' ' + tx.attemptsLeft;
              }
            }
          }
          Date.now = now;
          steps.push({ turn: turn, answer: answer });
        }
        redeemed.push({ product: how[0], down: how[1], steps: steps });
      }
    }
    return { made: made, redeemed: redeemed };
  })();
}

function proofCases(ec, ed, di) {
  const HEADER = { typ: 'openid4vci-proof+jwt', alg: 'ES256',
                   jwk: ec.public };
  const CLAIMS = { aud: BASE, iat: T / 1000, nonce: 'live' };
  const jwk = di.didJwkOf(ec.public);
  const key = di.didKeyOf(ec.public);
  const one = function (header, claims, pair) {
    return jws(pair || ec, Object.assign({}, HEADER, header),
               Object.assign({}, CLAIMS, claims));
  };
  const good = one({}, {});
  const byKid = function (kid) { return one({ jwk: undefined, kid: kid }); };
  return { good: good, kid: byKid(jwk + '#0'), all: [good,
    byKid(jwk + '#0'), byKid(key + '#' + key.slice(8)), byKid(jwk),
    byKid(jwk + '#'), byKid(jwk + '#1'), byKid(key + '#x'), byKid('#x'),
    byKid('did:web:x#1'), byKid('did:web:mine#k'), byKid('did:web:mine#no'),
    byKid('did:example:1#x'), byKid('did:jwk:AAAA#0'), byKid('did:key:z1#z1'),
    byKid('x'), byKid(7), byKid(''), byKid(di.didJwkOf(ed.public) + '#0'),
    one({ jwk: undefined }), one({ jwk: null }), one({ kid: 'x' }),
    one({ jwk: ed.public }), one({ jwk: {} }), one({ jwk: 7 }),
    one({ jwk: { kty: 'EC', crv: 'P-256', x: 'AA', y: 'AA' } }),
    one({ typ: 'JWT' }), one({ typ: undefined }), one({ alg: 'none' }),
    one({ alg: 'HS256' }), one({ alg: undefined }), one({ alg: 'ES384' }),
    one({ alg: 'EdDSA', jwk: ed.public }, {}, ed), one({ crit: ['x'] }),
    one({}, { aud: 'https://other' }), one({}, { aud: [BASE] }),
    one({}, { aud: undefined }), one({}, { iat: undefined }),
    one({}, { iat: 0 }), one({}, { iat: T / 1000 - 600 }),
    one({}, { iat: T / 1000 - 601 }), one({}, { iat: T / 1000 + 600 }),
    one({}, { iat: T / 1000 + 601 }), one({}, { iat: String(T / 1000) }),
    one({}, { nonce: undefined }), one({}, { nonce: 'never' }),
    one({}, { nonce: 'expired' }), one({}, { nonce: 7 }),
    '', 'a.b', 'a.b.c', good + 'A', good.slice(0, -8) + 'AAAAAAAA',
    good + '.x'] };
}

function attestationCases(attester, other, ec, ed) {
  const HEADER = { typ: 'key-attestation+jwt', alg: 'ES256' };
  const CLAIMS = { iat: T / 1000, exp: T / 1000 + 60, nonce: 'live',
    attested_keys: [ec.public, ed.public], key_storage: ['iso_18045_high'],
    user_authentication: 'iso_18045_basic' };
  const one = function (header, claims, pair) {
    return jws(pair || attester, Object.assign({}, HEADER, header),
               Object.assign({}, CLAIMS, claims));
  };
  return [one({}, {}), one({ typ: 'JWT' }, {}), one({ alg: 'none' }, {}),
    one({ alg: 'ML-DSA-65' }, {}), one({ alg: 'ES384' }, {}),
    one({}, {}, other), one({}, { iat: undefined }),
    one({}, { exp: undefined }), one({}, { exp: T / 1000 }),
    one({}, { exp: T / 1000 - 1 }), one({}, { exp: 'x' }),
    one({}, { nbf: T / 1000 + 1 }), one({}, { nonce: 'never' }),
    one({}, { nonce: 'expired' }), one({}, { nonce: undefined }),
    one({}, { attested_keys: undefined }), one({}, { attested_keys: [] }),
    one({}, { attested_keys: ec.public }),
    one({}, { attested_keys: [7, null, Object.assign({ d: 'x' },
                                                     ec.public)] }),
    one({}, { attested_keys: [ed.public] }),
    one({}, { key_storage: 7, user_authentication: undefined }),
    '', 'a.b.c', 'a.b', one({}, {}) + 'A'];
}

function bodiesOf(proofs, attestations, rsa, ec) {
  const CONFIG = 'IdentityCredential';
  const proof = { proofs: { jwt: [proofs.good] } };
  const body = function (more) {
    return Object.assign({ credential_configuration_id: CONFIG }, proof,
                         more);
  };
  const scoped = { scope: 'openid identity_credential' };
  const granted = { authorization_details: [{ type: 'openid_credential',
    credential_configuration_id: CONFIG,
    credential_identifiers: [CONFIG + ':1', 'odd'] }] };
  const out = [];
  const add = function (b, claims, more) {
    out.push(Object.assign({ body: b, claims: claims || scoped,
                             own: true, product: true }, more));
  };
  // What may be asked for.
  const NAMES = ['IdentityCredential', 'IdentityCredentialJwtVcJson',
    'IdentityCredentialLdpVc', 'IdentityCredentialDid',
    'IdentityCredentialLdpVcDid', 'IdentityCredentialMdoc', 'nothing', '',
    7, ['IdentityCredential']];
  const TOKENS = [scoped, {}, { scope: 'identity_credential_mdoc' },
    { scope: ['identity_credential', 'identity_credential_ldp'] },
    { scope: 7 }, { scope: 'IDENTITY_CREDENTIAL' },
    { scope: 'openid\tidentity_credential_did\nx' },
    { authorization_details: [{ type: 'openid_credential',
      credential_configuration_id: 'IdentityCredentialMdoc' }] },
    { authorization_details: [{ type: 'other',
      credential_configuration_id: 'IdentityCredentialMdoc' }, null, 7] },
    { authorization_details: 'x', scope: null }];
  NAMES.forEach(function (name) {
    TOKENS.forEach(function (claims) {
      add(body({ credential_configuration_id: name }), claims);
      add(body({ credential_configuration_id: name }), claims,
          { product: false });
    });
    add(body({ credential_configuration_id: name }), granted);
    add({ credential_identifier: name, proofs: proof.proofs }, granted);
  });
  [CONFIG + ':1', 'odd', CONFIG + ':2', 7].forEach(function (name) {
    add({ credential_identifier: name, proofs: proof.proofs }, granted);
    add({ credential_identifier: name, proofs: proof.proofs }, granted,
        { own: false });
    add({ credential_identifier: name, proofs: proof.proofs }, scoped);
    add(body({ credential_identifier: name }), granted);
  });
  add({}, scoped);
  // How the answer is encrypted.
  const E = function (more, jwk) {
    return { credential_response_encryption: Object.assign({
      jwk: jwk || ec.public, enc: 'A128GCM' }, more) };
  };
  [E({}), E({ alg: 'ECDH-ES' }), E({ alg: 'RSA-OAEP-256' }),
   E({}, rsa.public), E({ alg: 'ECDH-ES' }, rsa.public),
   E({ alg: 'RSA-OAEP-256' }, rsa.public),
   E({ alg: 'RSA-OAEP' }, Object.assign({ alg: 'RSA-OAEP-256' },
                                        rsa.public)),
   E({}, Object.assign({}, ec.public, { alg: 'ECDH-ES+A128KW' })),
   E({}, Object.assign({}, ec.public, { crv: 'secp256k1' })),
   E({}, Object.assign({}, ec.public, { y: undefined })),
   E({}, { kty: 'AKP', alg: 'ML-KEM-768', pub: 'AA' }), E({}, { kty: 'AKP' }),
   E({}, { kty: 'oct', k: 'AA' }), E({}, {}), E({ jwk: undefined }),
   E({ enc: undefined }), E({ enc: 'A192GCM' }), E({ enc: 'A256GCM' }),
   E({ enc: 7 }), E({ zip: 'DEF' }), E({ zip: 'GZIP' }), E({ zip: null }),
   { credential_response_encryption: 'x' }, {}].forEach(function (more) {
    add(body(more));
    add(body(more), scoped, { settings: {
      'oid4vci.responseEncryptionRequired': 'true',
      'oid4vci.responseEncryptionEncValues': 'A256GCM' } });
  });
  // The proofs.
  const with_ = function (value) {
    return Object.assign({ credential_configuration_id: CONFIG }, value);
  };
  proofs.all.forEach(function (jwt) {
    add(with_({ proofs: { jwt: [jwt] } }));
  });
  [{}, { proofs: {} }, { proofs: 7 }, { proofs: { jwt: [] } },
   { proofs: { jwt: proofs.good } }, { proof: { jwt: proofs.good } },
   { proof: { jwt: '' } }, { proof: 'x' },
   { proofs: { jwt: [proofs.good, proofs.good] } },
   { proofs: { jwt: [proofs.good, proofs.all[49]] } },
   { proofs: { jwt: Array(4).fill(proofs.good) } },
   { proofs: { jwt: Array(5).fill(proofs.good) } },
   { proofs: { attestation: [] } },
   { proofs: { attestation: Array(3).fill(attestations[0]) } },
   { proofs: { jwt: [], attestation: [attestations[0]] } }
  ].forEach(function (value) { add(with_(value)); });
  attestations.forEach(function (token) {
    add(with_({ proofs: { attestation: [token] } }));
  });
  proofs.attested.forEach(function (jwt) {
    add(with_({ proofs: { jwt: [jwt] } }));
  });
  add(with_(proof), scoped, { settings: {
    'oid4vci.keyAttestationRequired': 'true' } });
  add(with_({ proofs: { jwt: [proofs.attested[0]] } }), scoped, { settings: {
    'oid4vci.keyAttestationRequired': 'true' } });
  add(with_(proof), scoped, { down: true });
  add(with_(proof), scoped, { again: true });
  // Bound to the person's DID.
  const bound = { settings: {
    'oid4vci.didHolderBinding': 'IdentityCredential' } };
  const PEOPLE = [{}, { disabled: true }, { proven: false },
    { proven: false, enrolled: 'realm' }, { proven: false, enrolled: 'issued' },
    { proven: false, enrolled: 'value' }, { proven: false, owner: 'bob' },
    { proven: false, owner: 'ada' }, { name: '' }];
  const person = { sub: 'urn:uuid:1', scope: 'identity_credential' };
  PEOPLE.forEach(function (one) {
    [person, { sub: 'URN:UUID:1', scope: person.scope },
     { sub: 'ada', scope: person.scope },
     { sub: 'urn:uuid:1', authorization_details: [{
       type: 'openid_credential', credential_configuration_id: CONFIG }] }
    ].forEach(function (claims) {
      add(with_({ proofs: { jwt: [proofs.kid] } }), claims,
          Object.assign({ person: one }, bound));
    });
    add(with_({ proofs: { jwt: [proofs.kid] } }), person,
        Object.assign({ person: one, revoked: true }, bound));
    add(with_({ proofs: { jwt: [proofs.kid] } }), person,
        Object.assign({ person: one, unverified: true }, bound));
    add(with_(proof), person, Object.assign({ person: one }, bound));
    add(with_({ proofs: { jwt: [proofs.all[9]] } }), person,
        Object.assign({ person: one }, bound));
  });
  // An ldp_vc is bound to a key with a suite.
  add({ credential_configuration_id: 'IdentityCredentialLdpVc',
        proofs: { jwt: [proofs.rsa] } }, { scope: 'identity_credential_ldp' });
  add({ credential_configuration_id: CONFIG,
        proofs: { jwt: [proofs.rsa] } });
  return out;
}

async function requestVectors(ROOT, stsCrypto, errorCodes, under) {
  const { VcIssuer } = require(path.join(ROOT, 'oid4vc/vc_issuer'));
  const di = require(path.join(ROOT, 'oid4vc/vc_data_integrity'));
  const vcIssued = require(path.join(ROOT, 'oid4vc/vc_issued'));
  const { VcIssued } = vcIssued;
  const ec = pairOf('ec', { namedCurve: 'P-256' });
  const ed = pairOf('ed25519');
  const rsa = pairOf('rsa', { modulusLength: 2048 });
  const attester = pairOf('ec', { namedCurve: 'P-256' });
  const other = pairOf('ec', { namedCurve: 'P-256' });
  const attestations = attestationCases(attester, other, ec, ed);
  const proofs = proofCases(ec, ed, di);
  proofs.attested = attestations.map(function (token) {
    return jws(ec, { typ: 'openid4vci-proof+jwt', alg: 'ES256',
      jwk: ec.public, key_attestation: token },
    { aud: BASE, iat: T / 1000, nonce: 'live' });
  });
  const rsaInput = [{ typ: 'openid4vci-proof+jwt', alg: 'RS256',
    jwk: rsa.public }, { aud: BASE, iat: T / 1000, nonce: 'live' }]
    .map(function (one) {
      return Buffer.from(JSON.stringify(one)).toString('base64url');
    }).join('.');
  proofs.rsa = rsaInput + '.' + nodeCrypto.sign('sha256',
    Buffer.from(rsaInput), rsa.key).toString('base64url');
  const cases = bodiesOf(proofs, attestations, rsa, ec);
  const KEYS = ['oid4vci.responseEncryptionRequired',
    'oid4vci.responseEncryptionEncValues', 'oid4vci.keyAttestationRequired',
    'oid4vci.didHolderBinding', 'oid4vci.proofIatWindowS',
    'oid4vci.cNonceTtlS', 'oid4vci.batchSize', 'oauth2.clockSkewS'];
  const groups = {};
  cases.forEach(function (one) {
    const key = JSON.stringify(one.settings || {});
    (groups[key] = groups[key] || []).push(one);
  });
  const run = async function (one) {
    const issued = [];
    const who = one.person || {};
    const claims = claimsOf(one.down);
    const nonces = new Map([['live', T + 300000], ['expired', T - 1],
                            ['7', T + 1]].map(function (row) {
      return [digestOf(row[0]), row[1]];
    }));
    const nameForSubject = function (sub) {
      return /^urn:uuid:1$/i.test(sub) && who.name === undefined ? 'ada' : '';
    };
    const people = {
      nameForSubject: nameForSubject,
      subjectForName: function () { return 'urn:uuid:1'; } };
    const did = di.didJwkOf(ec.public);
    const issuer = new VcIssuer(Object.assign(VcIssuer.defaultDeps(), {
      logArtifact: function () {}, baseUrlOf: function () { return BASE; },
      vciNonces: nonces, clusterClaims: claims,
      mode: { issuesUnauthorizedCredentialConfigurations: function () {
        return !one.product;
      } },
      personPublishing: function () { return true; },
      hostedProofKey: function (kid) {
        return kid.indexOf('did:web:mine') !== 0 ? null
          : kid === 'did:web:mine#k'
            ? { jwk: ec.public, did: 'did:web:mine',
                kid: 'did:web:mine?versionId=1#k' }
            : { error: 'no such key' };
      },
      nameForSubject: nameForSubject,
      stats: Object.assign({}, VcIssuer.defaultDeps().stats, {
        isRevoked: function () { return !!one.revoked; } }),
      vcIssued: new VcIssued(Object.assign(VcIssued.defaultDeps(), people)),
      accountDisabled: function () { return !!who.disabled; },
      provenSubjectsOf: function () {
        return who.proven === false ? [] : [{ subject: did },
                                            { subject: 'did:web:mine' }];
      },
      enrolledSubjectsOf: function () {
        return who.enrolled ? [{ subject: did, proof: who.enrolled }] : [];
      },
      selfIssuedOwnerOf: function () { return who.owner || ''; },
      deferredAccessTokens: { has: function () { return false; } },
      tokenSigningAlg: function () { return ''; }
    }));
    issuer.presentedIssuerToken = function () {
      return { accessToken: 't', verified: !one.unverified,
               claims: Object.assign({ jti: 'j' }, one.claims) };
    };
    issuer.vciMetadata = function () { return { credential_issuer: BASE }; };
    issuer.grantedIdentifiers = function () {
      const out = [];
      if (one.own) {
        [].concat(one.claims.authorization_details || [])
          .forEach(function (d) {
            ((d || {}).credential_identifiers || []).forEach(function (id) {
              out.push(id);
            });
          });
      }
      return out;
    };
    issuer.attesterKeys = function () {
      return [{ label: 'trusted key attester 1',
                cert: { publicKey: attester.publicKey, raw: Buffer.alloc(0),
                        toString: function () { return ''; } } }];
    };
    issuer.subjectClaimsFrom = function () { return {}; };
    issuer.holderNameFrom = function () { return ''; };
    issuer.rememberIssued = function () {};
    issuer.buildCredentialFor = async function (configId, c, jwk, i, d, n,
                                                subject, alg, kid) {
      issued.push({ config: configId, jwk: jwk, kid: kid });
      return { credential: 'c', disclosures: [] };
    };
    issuer.sendCredentialResponse = function (res, status) {
      res.status(status);
    };
    const handle = handlersOf(issuer)['/oid4vci/credential'];
    let answer = null;
    for (let i = 0; i < (one.again ? 2 : 1); i++) {
      if (i) {
        // Another node, which still holds the nonce.
        nonces.set(digestOf('live'), T + 300000);
        issued.length = 0;
      }
      const reply = responseOf(errorCodes);
      try {
        await handle({ body: clone(one.body), get: function () { return ''; },
                       path: '/', headers: {} }, reply.res);
        answer = Object.assign(reply.answer(), { issued: issued.slice() });
      } catch (e) {
        answer = { thrown: String(e.message) };
      }
    }
    return Object.assign({}, one, { answer: answer });
  };
  const out = [];
  for (const key of Object.keys(groups)) {
    out.push(await under(JSON.parse(key), KEYS, async function () {
      const list = [];
      for (const one of groups[key]) {
        list.push(await run(one));
      }
      return { requests: list };
    }));
  }
  return { groups: out, holder: ec.public, attester: attester.public };
}

async function laterVectors(ROOT, stsCrypto, errorCodes, under) {
  const { VcIssuer } = require(path.join(ROOT, 'oid4vc/vc_issuer'));
  const deferred = [];
  for (const at of [T, T + 4999, T + 5000, T + 600000, T + 600001]) {
    const store = new Map([['tx', { readyAt: T + 5000, expires: T + 600000,
      configId: 'IdentityCredential', claims: {}, holderJwks: [{}],
      holderKids: [] }]]);
    const issuer = new VcIssuer(Object.assign(VcIssuer.defaultDeps(), {
      logArtifact: function () {}, deferredTransactions: store }));
    issuer.presentedIssuerToken = function () { return {}; };
    issuer.vciMetadata = function () { return {}; };
    issuer.buildCredentialFor = async function () {
      return { credential: 'c', disclosures: [] };
    };
    issuer.rememberIssued = function () {};
    issuer.sendCredentialResponse = function (res, status) {
      res.status(status);
    };
    const handle = handlersOf(issuer)['/oid4vci/deferred_credential'];
    const now = Date.now;
    Date.now = function () { return at; };
    for (const id of ['other', 'tx', 'tx']) {
      const reply = responseOf(errorCodes);
      await handle({ body: { transaction_id: id }, path: '/',
                     get: function () { return ''; } }, reply.res);
      const answer = reply.answer();
      deferred.push({ at: at, id: id, status: answer.status,
                      code: answer.code });
    }
    Date.now = now;
  }
  const notified = [];
  const issuer = new VcIssuer(Object.assign(VcIssuer.defaultDeps(), {
    logArtifact: function () {}, notificationIds: new Map([
      ['live', { expires: T }], ['old', { expires: T - 1 }]]) }));
  issuer.presentedIssuerToken = function () { return {}; };
  const handle = handlersOf(issuer)['/oid4vci/notification'];
  for (const body of [{}, { notification_id: 'live' },
    { notification_id: 'old', event: 'credential_accepted' },
    { notification_id: 'live', event: 'credential_accepted' },
    { notification_id: 'live', event: 'credential_deleted',
      event_description: 'gone' },
    { notification_id: 'live', event: 'credential_failure',
      event_description: 7 },
    { notification_id: 'live', event: 'x' },
    { notification_id: 'never', event: 'x' }]) {
    const reply = responseOf(errorCodes);
    handle({ body: clone(body) }, reply.res);
    notified.push({ body: body, answer: reply.answer() });
  }
  const times = [];
  const TIMES = ['oid4vci.credentialLifetimeS', 'oid4vci.mdocValidityDays'];
  for (const settings of [{}, { 'oid4vci.credentialLifetimeS': '3600' },
    { 'oid4vci.credentialLifetimeS': '86399',
      'oid4vci.mdocValidityDays': '10' }]) {
    times.push(await under(settings, TIMES, function () {
      const one = new VcIssuer(VcIssuer.defaultDeps());
      const rows = [T, T + 3599999, T - 2800000, T + 800000].map(
        function (at) {
          const now = Date.now;
          Date.now = function () { return at; };
          const row = { at: at,
            times: one.unlinkableTimes(Math.floor(at / 1000)),
            status: ['dc+sd-jwt', 'jwt_vc_json', 'ldp_vc', 'mso_mdoc'].map(
              function (format) { return one.statusExpiryFor(format); }) };
          Date.now = now;
          return row;
        });
      return { rows: rows };
    }));
  }
  const ed = pairOf('ed25519');
  const jwtvc = [];
  const maker = new VcIssuer(Object.assign(VcIssuer.defaultDeps(), {
    logArtifact: function () {}, stsCrypto: counting(stsCrypto),
    certificateHeaderForAsync: async function () { return { x5c: ['AA'] }; }
  }));
  maker.credentialSignerAsync = async function () {
    return { alg: 'EdDSA', key: ed.key, kid: 'k', headerKid: 'k' };
  };
  await under({ 'keys.eddsaSigning': 'true' }, [], async function () {
    for (const kid of ['', 'did:jwk:x?versionId=1#0']) {
      for (const status of [null, { status: { status_list: { idx: 7,
        uri: 'https://s.test/1' } }, credentialStatus: { id: 'x' } }]) {
        const made = await maker.buildJwtVcJson({ sub: 'urn:uuid:1', b: 1,
          a: { c: [null] } }, { kty: 'EC' }, BASE, '', status, 'EdDSA', kid);
        jwtvc.push({ kid: kid, status: status, payload: made.payload,
          header: JSON.parse(Buffer.from(made.credential.split('.')[0],
                                         'base64url')) });
      }
    }
    return {};
  });
  return { deferred: deferred, notified: notified, times: times,
           jwtvc: jwtvc, ed: ed.key.export({ format: 'jwk' }) };
}

async function metadataVectors(ROOT, under) {
  const { VcIssuer } = require(path.join(ROOT, 'oid4vc/vc_issuer'));
  const KEYS = ['oid4vci.authorizationServer', 'oid4vci.batchSize',
    'oid4vci.responseEncryptionEncValues', 'oid4vci.didHolderBinding',
    'oid4vci.responseEncryptionRequired', 'oid4vci.issuerDisplayName',
    'oid4vci.requestEncryptionEncValues', 'oid4vci.keyAttestationRequired',
    'oid4vci.requestEncryptionRequired', 'oid4vci.mdocDoctype',
    'oid4vci.mdocSigningAlgorithm', 'oid4vci.mdocNamespace',
    'oid4vci.mdocAgeThresholds', 'oid4vci.mdocIssuingCountry',
    'oid4vc.bbs2023LegacyFormat', 'oid4vci.mdocIssuingAuthority'];
  const out = [];
  for (const settings of [{}, { 'keys.postQuantumSigning': 'false' },
    { 'oid4vc.walletCompatibility': 'true' }, { 'keys.eddsaSigning': 'true' },
    { 'oid4vci.mdocSigningAlgorithm': 'ML-DSA-65' },
    { 'keys.signingAlgorithms': 'ES256,RS256' },
    { 'oid4vci.keyAttestationRequired': 'true', 'oid4vci.batchSize': '9',
      'oid4vci.authorizationServer': 'https://as.example',
      'oid4vci.requestEncryptionRequired': 'true',
      'oid4vci.didHolderBinding':
        'IdentityCredential,IdentityCredentialLdpVc' }]) {
    for (const people of [false, true]) {
      out.push(await under(settings, KEYS, function () {
        const issuer = new VcIssuer(Object.assign(VcIssuer.defaultDeps(), {
          baseUrlOf: function () { return BASE; },
          stsDid: function () { return 'did:web:sts.example.com'; },
          issuerDidFor: function (id) {
            return /Did$/.test(id) ? 'did:web:sts.example.com' : '';
          },
          personPublishing: function () { return people; },
          vcClaims: { advertisedClaims: function (format) {
            return [{ path: [format] }];
          } } }));
        issuer.requestEncryptionKeys = function () {
          return { publicJwk: { kty: 'RSA' } };
        };
        issuer.requestKemKeys = function () { return []; };
        issuer.attesterKeys = function () { return []; };
        const meta = issuer.vciMetadata({});
        return { people: people, metadata: meta };
      }));
    }
  }
  return out;
}

async function build(ROOT, under) {
  const stsCrypto = require(path.join(ROOT, 'common/crypto'));
  const errorCodes = require(path.join(ROOT, 'common/error_codes'));
  const clock = Date.now;
  Date.now = function () { return T; };
  try {
    return {
      metadata: await metadataVectors(ROOT, under),
      offers: await offerVectors(ROOT, stsCrypto),
      requests: await requestVectors(ROOT, stsCrypto, errorCodes, under),
      later: await laterVectors(ROOT, stsCrypto, errorCodes, under)
    };
  } finally {
    Date.now = clock;
  }
}

module.exports = { build: build, claimsOf: claimsOf, clone: clone,
  handlersOf: handlersOf, jws: jws, pairOf: pairOf, responseOf: responseOf };
