// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/oid4vc-format-vectors.js
//
// ---------------------------------------------------------------------------
// THE CREDENTIAL FORMATS, AS NODE ANSWERS THEM (#444): the sections of
// `oid4vc-node.json` about a credential's bytes, required by
// `oid4vc-vectors.js`, which writes the file.
//
//   jose         vc_jose_cose.ts: a document secured as a JWT, an SD-JWT and
//                a COSE_Sign1, and each altered;
//   integrity    vc_data_integrity.ts's JCS suites, proof sets and chains;
//   mdocs        vc_mdoc_issue.ts and vc_mdoc.ts;
//   sdjwtvc      the SD-JWT VC of vc_issuer.ts and vc_verifier.ts.
//
// RANDOM VALUES COUNT UP FROM ZERO while a credential is made, so that both
// implementations make the same one; the keys are new at every run. A
// builder is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const nodeCrypto = require('crypto');
const path = require('path');

const NOW = 1750000000;

function pairOf(type, options) {
  const pair = nodeCrypto.generateKeyPairSync(type, options);
  return { key: pair.privateKey,
           public: pair.publicKey.export({ format: 'jwk' }),
           private: pair.privateKey.export({ format: 'jwk' }),
           pem: pair.privateKey.export({ format: 'pem', type: 'pkcs8' }) };
}

// A `crypto.js` whose random values count.
function counting(stsCrypto) {
  let n = 0;
  return Object.assign({}, stsCrypto, {
    randomBytes: function (count) {
      return Buffer.from(Array.from({ length: count }, function () {
        n = (n + 1) % 256;
        return n;
      }));
    },
    randomInt: function (min) {
      n += 1;
      // Out of order, so that the sorting shows.
      return min + ((n * 7919) % 100003);
    },
    randomUuid: function () { return '00000000-0000-4000-8000-000000000000'; }
  });
}

async function answered(fn) {
  try {
    const value = await fn();
    return { ok: value === undefined ? null : value };
  } catch (e) {
    return { error: String(e.message), code: e.code || '' };
  }
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function segment(value) {
  return Buffer.from(typeof value === 'string' ? value
    : JSON.stringify(value)).toString('base64url');
}

// A compact JWS over any header and payload.
function jws(pair, header, payload) {
  const input = segment(header) + '.' + segment(payload);
  const signature = pair.public.kty === 'EC'
    ? nodeCrypto.sign(pair.public.crv === 'P-384' ? 'sha384' : 'sha256',
      Buffer.from(input), { key: pair.key, dsaEncoding: 'ieee-p1363' })
    : nodeCrypto.sign(null, Buffer.from(input), pair.key);
  return input + '.' + signature.toString('base64url');
}

async function joseVectors(ROOT, keys) {
  const { VcJoseCose } = require(path.join(ROOT, 'oid4vc/vc_jose_cose'));
  const stsCrypto = require(path.join(ROOT, 'common/crypto'));
  const codec = require(path.join(ROOT, 'oid4vc/vc_status_codec'));
  const di = require(path.join(ROOT, 'oid4vc/vc_data_integrity'));
  const [ec, ec384, ed] = keys;
  const made = function () {
    return new VcJoseCose(Object.assign(VcJoseCose.defaultDeps(), {
      stsCrypto: counting(stsCrypto), clockSkewS: function () { return 60; }
    }));
  };
  const kidOf = function (pair) { return di.didJwkOf(pair.public) + '#0'; };
  const signerOf = function (pair) {
    return { publicJwk: pair.public, privateKey: pair.key, kid: kidOf(pair) };
  };
  const CREDENTIAL = { '@context': ['https://www.w3.org/ns/credentials/v2'],
    type: ['VerifiableCredential'], issuer: 'https://issuer.example',
    credentialSubject: { id: 'did:example:1', name: 'Ada', langs: ['en', 'fr',
      { code: 'de' }], address: { street: '1 Main', city: 'Caf\u00e9' } },
    validFrom: '2025-01-01T00:00:00Z' };
  const PRESENTATION = { '@context': CREDENTIAL['@context'],
    type: 'VerifiablePresentation', holder: 'did:example:1' };
  const PATHS = [[], ['credentialSubject.name'], ['credentialSubject.langs[1]',
    'credentialSubject.langs[0]', 'credentialSubject.langs'],
    ['credentialSubject.address.street', 'credentialSubject.address',
     'validFrom'], ['issuer'], ['type'], ['nothing'], [''], ['a..b'],
    ['credentialSubject.name[0]'], ['credentialSubject[0]'],
    ['credentialSubject.langs[7]'], ['credentialSubject.langs[2].code'],
    ['[0]'], ['credentialSubject.name', 'credentialSubject.name'],
    ['credentialSubject[name]'], ['..credentialSubject..name']];
  const issued = [];
  const tokens = [];
  for (const kind of ['vc', 'vp']) {
    const document = kind === 'vc' ? CREDENTIAL : PRESENTATION;
    for (const pair of [ed, ec, ec384]) {
      const jwt = await made().secureJwt(document, kind, signerOf(pair));
      const cose = await made().secureCose(document, kind, signerOf(pair));
      const which = keys.indexOf(pair);
      issued.push({ form: 'jwt', kind: kind, key: which, kid: kidOf(pair),
                    document: document, answer: { ok: jwt } });
      issued.push({ form: 'cose', kind: kind, key: which, kid: kidOf(pair),
                    document: document,
                    answer: { ok: cose.toString('base64') } });
      tokens.push({ form: 'jwt', text: jwt, kind: kind });
      tokens.push({ form: 'cose', text: cose.toString('base64'),
                    kind: kind });
    }
    for (const paths of PATHS) {
      const answer = await answered(function () {
        return made().secureSdJwt(document, kind, signerOf(ed), paths);
      });
      issued.push({ form: 'sdjwt', kind: kind, key: 2, kid: kidOf(ed),
                    document: document, paths: paths, answer: answer });
      if (answer.ok) {
        tokens.push({ form: 'sdjwt', text: answer.ok, kind: kind });
      }
    }
  }
  const JWT = { alg: 'EdDSA', kid: kidOf(ed), typ: 'vc+jwt', cty: 'vc' };
  const SD = Object.assign({}, JWT, { typ: 'vc+sd-jwt' });
  const jwt = function (header, payload) {
    tokens.push({ form: 'jwt', kind: 'vc',
                  text: jws(ed, Object.assign({}, JWT, header), payload) });
  };
  [{ typ: undefined }, { typ: 'JWT' }, { typ: 7 }, { typ: null },
   { typ: 'vp+jwt', cty: 'vp' }, { typ: 'vp+jwt' }, { cty: undefined },
   { cty: 'vp' }, { cty: 7 }, { kid: undefined }, { kid: 'https://x' },
   { kid: 'did:web:x#1' }, { kid: 7 }, { kid: kidOf(ec) }, { alg: 'none' },
   { alg: 'HS256' }, { alg: 'ES256' }, { crit: ['x'], x: 1 },
   { kid: kidOf(ed).replace('#0', '#1') }].forEach(function (header) {
    jwt(header, CREDENTIAL);
  });
  [{ exp: NOW }, { exp: NOW - 60 }, { exp: NOW - 61 }, { nbf: NOW + 60 },
   { nbf: NOW + 61 }, { exp: '1' }, { nbf: null }, { exp: -1.5 },
   { iat: 'x' }, { iat: NOW + 1e6 }, { vc: {} }, { vp: 1 },
   { vc: null }].forEach(function (more) {
    jwt({}, Object.assign({}, CREDENTIAL, more));
  });
  ['null', '[]', '7', '"x"', '{', ''].forEach(function (text) {
    jwt({}, text);
  });
  const sd = function (payload, disclosures, tail) {
    tokens.push({ form: 'sdjwt', kind: 'vc', text: [jws(ed, SD, payload)]
      .concat(disclosures).join('~') + (tail === undefined ? '~' : tail) });
  };
  const digest = function (text) {
    return nodeCrypto.createHash('sha256').update(text).digest('base64url');
  };
  const D = [['s', 'name', 'Ada'], ['s', 'element'], ['s', '_sd', 1],
    ['s', '...', 1], ['s'], [1, 'a', 2], ['s', 2, 3], { a: 1 },
    ['s', 'nested', { _sd: [digest(segment(['s', 'name', 'Ada']))] }],
    ['s', 'issuer', 'x']].map(segment).concat(['!!', '%%', segment('{')]);
  const at = function (i) { return digest(D[i]); };
  sd({ issuer: 'i', _sd: [at(0)] }, [D[0]]);
  sd({ issuer: 'i', _sd: [at(0)] }, [D[0], D[0]]);
  sd({ issuer: 'i', _sd: [at(0)] }, []);
  sd({ issuer: 'i', _sd: [at(0)] }, [D[0]], '');
  sd({ issuer: 'i', _sd: [at(0)] }, [D[0]], '~kb.jwt.x');
  sd({ issuer: 'i', _sd: [at(0), at(0)] }, [D[0]]);
  sd({ issuer: 'i', _sd: [at(0)], a: { _sd: [at(0)] } }, [D[0]]);
  sd({ issuer: 'i', _sd: [at(1)] }, [D[1]]);
  sd({ issuer: 'i', a: [{ '...': at(1) }, 1, { '...': 'none' }] }, [D[1]]);
  sd({ issuer: 'i', a: [{ '...': at(0) }] }, [D[0]]);
  sd({ issuer: 'i', a: [{ '...': at(1), b: 1 }] }, [D[1]]);
  sd({ issuer: 'i', _sd: [at(8)] }, [D[8], D[0]]);
  sd({ issuer: 'i', _sd: [at(8)] }, [D[8]]);
  sd({ issuer: 'i', _sd: [at(9)] }, [D[9]]);
  sd({ issuer: 'i', _sd: 'x' }, []);
  sd({ issuer: 'i', _sd: [7] }, []);
  sd({ issuer: 'i', _sd: [], _sd_alg: 'sha-512' }, []);
  sd({ issuer: 'i', _sd: [], _sd_alg: 'sha-256' }, ['', '']);
  D.forEach(function (one) {
    sd({ issuer: 'i', _sd: [digest(one)] }, [one]);
  });
  tokens.push({ form: 'sdjwt', kind: 'vc', text: jws(ed, SD, CREDENTIAL) });
  const cose = async function (header, payload, alg) {
    const bytes = await codec.coseSign1SignAsync({ alg: alg || 'EdDSA',
      key: alg ? ec.key : ed.key, payload: Buffer.from(payload),
      protectedHeader: new Map(header) });
    tokens.push({ form: 'cose', kind: 'vc', text: bytes.toString('base64') });
  };
  const KID = Buffer.from(kidOf(ed));
  const TYP = 'application/vc+cose';
  const text = JSON.stringify(CREDENTIAL);
  await cose([[4, KID]], text);
  await cose([[4, kidOf(ed)], [16, TYP]], text);
  await cose([[16, TYP]], text);
  await cose([[4, 7], [16, TYP]], text);
  await cose([[4, KID], [16, 'x']], text);
  await cose([[4, KID], [16, 7]], text);
  await cose([[4, KID], [16, TYP], [3, 'application/vp']], text);
  await cose([[4, KID], [16, TYP], [3, 7]], text);
  await cose([[4, KID], [16, 'application/vp+cose']], text);
  await cose([[4, KID], [16, TYP]], '[]');
  await cose([[4, KID], [16, TYP]], '{');
  await cose([[4, KID], [16, TYP]], '{"vc":1}');
  await cose([[4, KID], [16, TYP]], text, 'ES256');
  ['', '!', 'AAAAA', 'oA==', '9g==', 'gA==', '0oA=', '0oRA', '0oRB/w=='
  ].forEach(function (one) {
    tokens.push({ form: 'cose', kind: 'vc', text: one });
  });
  ['', '.', '..', 'a.b.c', '~', segment('null') + '.x.y', '{}'
  ].forEach(function (one) {
    tokens.push({ form: 'jwt', kind: 'vc', text: one });
    tokens.push({ form: 'sdjwt', kind: 'vc', text: one });
  });
  tokens.slice(0, 12).forEach(function (one) {
    [3, 40, one.text.length - 9].forEach(function (at) {
      const c = one.text.charAt(at) === 'A' ? 'B' : 'A';
      tokens.push(Object.assign({}, one, {
        text: one.text.slice(0, at) + c + one.text.slice(at + 1) }));
    });
    tokens.push(Object.assign({}, one, { text: ' ' + one.text + '\n' }));
  });
  const verified = [];
  for (const one of tokens) {
    for (const kind of [one.kind, one.kind === 'vc' ? 'vp' : 'vc', '']) {
      verified.push({ form: one.form, text: one.text, expected: kind,
        answer: await made().verify(one.form, one.text, kind, {}) });
    }
  }
  const METHODS = [ed.public, { publicKeyJwk: ed.public }, ed.private,
    { publicKeyJwk: ed.private }, { publicKeyJwk: ed.public, secretKeyJwk: 1 },
    { publicKeyJwk: null, kty: 'EC' }, { publicKeyJwk: 'x' }, ec.public,
    { id: 'x' }];
  const named = [];
  for (const method of METHODS) {
    named.push({ method: method, answer: await made().verify('jwt',
      tokens[0].text, 'vc', { verificationMethod: method }) });
  }
  const latin = Buffer.from(tokens[1].text, 'base64').toString('latin1');
  const enveloped = [
    made().envelope('jwt', 'vc', tokens[0].text),
    made().envelope('cose', 'vc', Buffer.from(tokens[1].text, 'base64')),
    { id: 'data:application/jwt,' + tokens[0].text },
    { id: 'data:application/vc+jwt;base64,' +
      Buffer.from(tokens[0].text).toString('base64') },
    { id: 'data:application/vc+cose,' + Array.from(latin).map(function (c) {
      return '%' + Buffer.from(c, 'utf8').toString('hex').match(/../g)
        .join('%');
    }).join('') },
    { id: 'data:application/vp+jwt,' + tokens[0].text },
    { id: 'data:application/application/vc+cose,x' },
    { id: 'data:application/vc+sd-jwt,' + jws(ed, SD, CREDENTIAL) + '~' },
    { id: 'data:text/plain,x' }, { id: 'data:,x' }, { id: 'x' }, {}, null,
    { id: 'data:application/vc+jwt;base64;x,y' },
    { id: 'data:application/vc+jwt' }, { id: 7 }
  ];
  const envelopes = [];
  for (const one of enveloped) {
    for (const kind of ['vc', 'vp']) {
      envelopes.push({ envelope: one, kind: kind,
        answer: await answered(function () {
          return made().verifyEnvelope(one, kind, {});
        }) });
    }
  }
  return { issued: issued, verified: verified, named: named,
           envelopes: envelopes, wraps: enveloped.slice(0, 2) };
}

async function integrityVectors(ROOT, keys) {
  const { VcDataIntegrity } = require(path.join(ROOT,
                                                'oid4vc/vc_data_integrity'));
  const [ec, ec384, ed] = keys;
  const di = new VcDataIntegrity(VcDataIntegrity.defaultDeps());
  // Signed at NOW, whatever the machine's clock says.
  const sign = function (document, options) {
    return di.signDocument(document, Object.assign({
      created: new Date(NOW * 1000).toISOString().replace('.000Z', 'Z')
    }, options));
  };
  const VP = { '@context': ['https://www.w3.org/ns/credentials/v2',
                            { b: 1, a: [1.5, null, 'Caf\u00e9'] }],
    type: ['VerifiablePresentation'], holder: di.didJwkOf(ed.public),
    '\ud83d\ude00': 1, '\ufb33': 2, z: { y: [], x: {} }, n: 1e21, m: 1e-7 };
  const OPTIONS = [
    {}, { challenge: 'n', domain: 'v' },
    { proofPurpose: 'assertionMethod', expires: '2025-06-16T00:00:00Z' },
    { created: '2025-06-15T15:06:40Z', id: 'urn:1' },
    { verificationMethod: di.didKeyOf(ed.public) + '#' +
      di.didKeyOf(ed.public).slice(8) },
    { proofMembers: { nonce: 'x', domain: 'y' } },
    { proofMembers: { type: 'x', proofValue: 1 } },
    { cryptosuite: 'ecdsa-jcs-2019' }, { cryptosuite: 'nonsense' },
    { previousProof: 'urn:0' }, { previousProof: ['urn:0', 'urn:9'] }
  ];
  const DOCS = [VP, { a: 1 }, {}, Object.assign({}, VP,
    { proof: { id: 'urn:0', type: 'x' } }), Object.assign({}, VP,
    { proof: [{ id: 'urn:0' }, { id: 'urn:9' }] })];
  const signed = [];
  for (const document of DOCS) {
    for (const options of OPTIONS) {
      signed.push({ document: document, options: options,
        answer: await answered(function () {
          return sign(document, Object.assign({
            publicJwk: ed.public, privateKey: ed.key }, options));
        }) });
    }
  }
  const good = [];
  for (const pair of [ed, ec, ec384]) {
    good.push(await sign(Object.assign({}, VP,
      { holder: di.didJwkOf(pair.public) }), { publicJwk: pair.public,
      privateKey: pair.key, challenge: 'n', domain: 'v' }));
  }
  good.push(await sign({ a: 1 }, { publicJwk: ed.public,
    privateKey: ed.key, challenge: 'n', domain: 'v' }));
  const verify = [];
  const add = async function (document, options) {
    const o = Object.assign({ expectedChallenge: 'n', expectedDomain: 'v',
                              now: NOW * 1000, clockSkewS: 60 }, options);
    const answer = await di.verifyProof(document, o);
    verify.push({ document: document, options: o, answer: answer });
  };
  for (const document of good) {
    await add(document, {});
    await add(document, { expectedChallenge: 'other' });
    await add(document, { expectedDomain: 'other' });
    await add(document, { expectedChallenge: null, expectedDomain: null });
    await add(document, { expectedPurpose: 'assertionMethod' });
    await add(document, { allowedCryptosuites: ['ecdsa-jcs-2019'] });
    await add(document, { allowedCryptosuites: [] });
    await add(document, { maxAgeS: 300 });
    await add(document, { now: (NOW + 361) * 1000, maxAgeS: 300 });
    await add(document, { now: (NOW + 360) * 1000, maxAgeS: 300 });
    await add(document, { now: (NOW - 61) * 1000 });
    await add(document, { now: (NOW - 60) * 1000 });
  }
  const CHANGES = [
    ['type', 'x'], ['type', undefined], ['cryptosuite', 'eddsa-jcs-2022'],
    ['cryptosuite', 'mldsa44-jcs-2024'], ['cryptosuite', 7],
    ['cryptosuite', undefined], ['cryptosuite', 'nonsense'],
    ['created', undefined], ['created', 'yesterday'], ['created', 7],
    ['created', '2025-06-15T15:06:40.123+01:00'],
    ['created', '2025-06-15T15:06:40'], ['created', '2025-06-15'],
    ['created', '2025-13-15T15:06:40Z'],
    ['expires', '2025-06-15T15:05:40Z'], ['expires', '2025-06-15T15:05:41Z'],
    ['expires', 7], ['expires', '2030-01-01T00:00:00Z'],
    ['proofPurpose', 'assertionMethod'], ['proofPurpose', undefined],
    ['challenge', undefined], ['challenge', 7], ['domain', undefined],
    ['domain', ['x', 'v']], ['domain', { v: 1 }], ['domain', []],
    ['verificationMethod', undefined], ['verificationMethod', 'did:web:x#1'],
    ['verificationMethod', di.didJwkOf(ec.public) + '#0'],
    ['verificationMethod', di.didJwkOf(keys[3].public) + '#0'],
    ['verificationMethod', { id: di.didJwkOf(ed.public) + '#0' }],
    ['proofValue', undefined], ['proofValue', 7], ['proofValue', 'z'],
    ['proofValue', 'uAAAA'], ['proofValue', 'z0'], ['proofValue', 'zAAAA'],
    ['previousProof', 'urn:1'], ['previousProof', null],
    ['previousProof', ''], ['@context', undefined], ['@context', []],
    ['@context', ['https://www.w3.org/ns/credentials/v2']],
    ['@context', 'https://www.w3.org/ns/credentials/v2'],
    ['@context', ['x']], ['extra', 1]
  ];
  for (const document of [good[0], good[1], good[3]]) {
    for (const change of CHANGES) {
      const changed = clone(document);
      changed.proof[change[0]] = change[1];
      if (change[1] === undefined) {
        delete changed.proof[change[0]];
      }
      await add(changed, {});
      await add(changed, { createdRequired: false });
    }
  }
  const DOCUMENTS = [null, 7, [], {}, { proof: null }, { proof: 'x' },
    { proof: [] }, { proof: [7, null] }, { proof: [{}] }, { proof: {} },
    Object.assign({}, good[0], { holder: 'did:example:1' }),
    Object.assign({}, good[0], { holder: { id: di.didJwkOf(ed.public) } }),
    Object.assign({}, good[0], { holder: { id: 7 } }),
    Object.assign({}, good[0], { holder: '' }),
    Object.assign({}, good[0], { extra: 1 }),
    Object.assign({}, good[3], { '@context': 'x' }),
    Object.assign({}, good[0], { proof: [good[1].proof, good[0].proof] }),
    Object.assign({}, good[0], { proof: [Object.assign({}, good[0].proof,
      { challenge: 'm' }), good[0].proof] }),
    Object.assign({}, good[0], { proof: [Object.assign({}, good[0].proof,
      { proofPurpose: 'x' }), good[0].proof] })];
  for (const document of DOCUMENTS) {
    await add(document, {});
  }
  // A chain, and what breaks one.
  const first = await sign(VP, { publicJwk: ed.public,
    privateKey: ed.key, id: 'urn:1' });
  const second = await sign(first, { publicJwk: ed.public,
    privateKey: ed.key, id: 'urn:2', previousProof: 'urn:1' });
  const third = await sign(second, { publicJwk: ed.public,
    privateKey: ed.key, id: 'urn:3', previousProof: ['urn:1', 'urn:2'] });
  const all = [];
  const broken = clone(third);
  broken.proof[0].created = '2025-06-15T15:06:41Z';
  const orphan = clone(third);
  orphan.proof.shift();
  for (const document of [first, second, third, broken, orphan, good[0], VP,
    { proof: null }, { proof: [] }, { proof: [7] }, null, []]) {
    const o = { expectedChallenge: null, expectedDomain: null,
                now: NOW * 1000, clockSkewS: 60 };
    all.push({ document: document,
               answer: await di.verifyAllProofs(document, o) });
  }
  const REASONS = keys.map(function (one) {
    return one.public;
  }).concat([{}, { kty: 'EC', crv: 'P-521' }, { kty: 'EC' }, { kty: 'OKP',
    crv: 'X25519' }, { kty: 'OKP' }, { kty: 'AKP', alg: 'ML-DSA-65' },
    { kty: 'AKP', alg: 'ML-DSA-44' }, { kty: 'AKP' }, { kty: 'oct' },
    { kty: 'RSA' }]);
  return { signed: signed, verified: verify, all: all,
           reasons: REASONS.map(function (jwk) {
             return { jwk: jwk, suite: di.cryptosuiteForJwk(jwk),
                      why: di.unsupportedReason(jwk) };
           }) };
}

async function documentSigner(ROOT) {
  const impl = path.join(ROOT, 'common/crypto_impl');
  const x509 = require(path.join(impl, 'x509'));
  const keyMaterial = require(path.join(impl, 'key_material'));
  const pair = await keyMaterial.generateKeyPair('ec-p256');
  const issued = await x509.issueCertificate({
    subject: [{ name: 'C', value: 'US' },
              { name: 'CN', value: 'a document signer' }],
    subjectPublicKey: pair.publicPem, issuerPrivateKey: pair.privatePem,
    signatureAlg: 'sha256-ecdsa', serial: '0102',
    notBefore: new Date((NOW - 3600) * 1000).toISOString(),
    notAfter: new Date((NOW + 86400) * 1000).toISOString(),
    extensions: { keyUsage: { present: true, critical: true,
                              usages: ['digitalSignature'] } }
  });
  return { pem: issued.pem, key: nodeCrypto.createPrivateKey(pair.privatePem),
           x509: new nodeCrypto.X509Certificate(issued.pem),
           der: Buffer.from(issued.pem.replace(/-----[^-]+-----|\s+/g, ''),
                            'base64') };
}

const CONTEXT = { clientId: 'redirect_uri:https://sts.test/cb', nonce: 'n-1',
  responseUri: 'https://sts.test/cb', doctype: 'org.iso.18013.5.1.mDL',
  namespace: 'org.iso.18013.5.1', elements: ['given_name', 'family_name'] };

// One DeviceResponse, with what `o` alters.
async function deviceResponse(codec, mdoc, signer, wallet, o) {
  const { Tagged } = codec;
  const enc = codec.cborEncode;
  const sign1 = function (key, alg, protect, unprotect, payload, detached) {
    const header = enc(new Map([[1, alg]].concat(protect)));
    const tbs = enc(['Signature1', header, Buffer.alloc(0), payload]);
    const signature = nodeCrypto.sign('sha256', tbs,
      { key: key, dsaEncoding: 'ieee-p1363' });
    return [header, new Map(unprotect), detached ? null : payload, signature];
  };
  const date = function (seconds) {
    return new Tagged(0, new Date(seconds * 1000).toISOString()
      .replace('.000Z', 'Z'));
  };
  const hash = o.hash || 'sha256';
  const elements = o.elements || [['given_name', 'Ada'],
    ['family_name', 'Lovelace'], ['portrait', Buffer.from([1, 2, 3])],
    ['birth_date', new Tagged(1004, '1815-12-10')], ['age', 36],
    ['weight', 1.5], ['more', new Map([['a', [null, true]], [7, 'b']])]];
  const digests = new Map();
  const items = elements.map(function (pair, i) {
    const item = new Tagged(24, enc(new Map([['digestID', i],
      ['random', Buffer.alloc(16, i)], ['elementIdentifier', pair[0]],
      ['elementValue', pair[1]]])));
    digests.set(i, nodeCrypto.createHash(hash).update(enc(item)).digest());
    return item;
  });
  const x = Buffer.from(wallet.public.x, 'base64url');
  const y = Buffer.from(wallet.public.y, 'base64url');
  const keyInfo = new Map([['deviceKey', new Map([[1, 2], [-1, 1], [-2, x],
                                                  [-3, y]])]]);
  const mso = new Map([['version', '1.0'], ['digestAlgorithm', 'SHA-256'],
    ['valueDigests', new Map([[CONTEXT.namespace, digests]])],
    ['deviceKeyInfo', keyInfo], ['docType', CONTEXT.doctype],
    ['validityInfo', new Map([['signed', date(NOW - 60)],
      ['validFrom', date(NOW - 60)], ['validUntil', date(NOW + 600)]])]]);
  const parts = { mso: mso, digests: digests, items: items, keyInfo: keyInfo,
                  names: new Map([[CONTEXT.namespace, items]]),
                  deviceNames: new Map(), alg: -7, deviceAlg: -7,
                  chain: signer.der, protect: [], date: date,
                  key: signer.key, deviceKey: wallet.key };
  (o.alter || function () {})(parts);
  const payload = o.payload || enc(new Tagged(24, enc(parts.mso)));
  const issuerAuth = sign1(parts.key, parts.alg, parts.protect,
    parts.chain ? [[33, parts.chain]] : [], payload, o.detachIssuer);
  const deviceNames = new Tagged(24, enc(parts.deviceNames));
  const transcript = mdoc.sessionTranscript(CONTEXT.clientId,
    o.nonce || CONTEXT.nonce, o.thumbprint || null, CONTEXT.responseUri);
  const auth = enc(new Tagged(24, enc(['DeviceAuthentication', transcript,
    CONTEXT.doctype, deviceNames])));
  const signature = sign1(parts.deviceKey, parts.deviceAlg, [], [], auth,
                          !o.attached);
  const document = new Map([['docType', CONTEXT.doctype],
    ['issuerSigned', new Map([['nameSpaces', parts.names],
      ['issuerAuth', o.tagged ? new Tagged(18, issuerAuth) : issuerAuth]])],
    ['deviceSigned', new Map([['nameSpaces', deviceNames],
      ['deviceAuth', new Map([[o.mac ? 'deviceMac' : 'deviceSignature',
                               signature]])]])]]);
  const response = new Map([['version', '1.0'], ['documents', [document]],
                            ['status', 0]]);
  (o.wrap || function () {})(response, document);
  return enc(response).toString('base64url');
}

async function mdocVectors(ROOT, keys, under) {
  const { VcMdoc } = require(path.join(ROOT, 'oid4vc/vc_mdoc'));
  const { VcMdocIssue } = require(path.join(ROOT, 'oid4vc/vc_mdoc_issue'));
  const codec = require(path.join(ROOT, 'oid4vc/vc_status_codec'));
  const stsCrypto = require(path.join(ROOT, 'common/crypto'));
  const { Tagged } = codec;
  const wallet = keys[0];
  const signer = await documentSigner(ROOT);
  let trust = 'yes';
  const mdoc = new VcMdoc(Object.assign(VcMdoc.defaultDeps(), {
    pki: function () {
      return { certificateBundle: function () { return { certificates: [] }; }
      };
    },
    certificateTrust: function () {
      return { anchorsAvailable: function () { return trust !== 'none'; },
        path: async function (purpose, leaf) {
          if (trust !== 'yes' || !leaf.equals(signer.der)) {
            return { ok: false, reason: 'no path was found' };
          }
          return { ok: true, chain: [{ pem: signer.pem, x509: signer.x509 },
                                     { pem: 'anchor' }] };
        } };
    } }));
  const map = function (p, name) { return p.mso.get(name); };
  const CASES = [
    {}, { tagged: true }, { nonce: 'other' }, { thumbprint: Buffer.alloc(32) },
    { mac: true }, { attached: true }, { detachIssuer: true },
    { payload: codec.cborEncode(7) }, { payload: Buffer.from([0xff]) },
    { payload: codec.cborEncode(new Tagged(24, codec.cborEncode(7))) },
    { hash: 'sha384' },
    { hash: 'sha384', alter: function (p) {
      p.mso.set('digestAlgorithm', 'SHA-384'); } },
    { hash: 'sha512', alter: function (p) {
      p.mso.set('digestAlgorithm', 'SHA-512'); } },
    { elements: [] }, { elements: [['given_name', 'Ada']] },
    { elements: [['given_name', null], ['family_name', false],
                 ['__proto__', 1]] }
  ];
  [
    function (p) { p.mso.set('digestAlgorithm', 'MD5'); },
    function (p) { p.mso.delete('digestAlgorithm'); },
    function (p) { p.mso.set('docType', 'x'); },
    function (p) { p.mso.delete('docType'); },
    function (p) { p.mso.delete('validityInfo'); },
    function (p) { p.mso.set('validityInfo', 7); },
    function (p) { map(p, 'validityInfo').set('validUntil', p.date(NOW)); },
    function (p) { map(p, 'validityInfo').set('validFrom', p.date(NOW)); },
    function (p) {
      map(p, 'validityInfo').set('validFrom', p.date(NOW + 1)); },
    function (p) {
      map(p, 'validityInfo').set('signed', p.date(NOW - 3601)); },
    function (p) {
      map(p, 'validityInfo').set('signed', p.date(NOW + 86401)); },
    function (p) {
      map(p, 'validityInfo').set('signed', '2025-06-15T15:06:40Z'); },
    function (p) {
      map(p, 'validityInfo').set('signed', new Tagged(0, 'x')); },
    function (p) { p.digests.set(0, Buffer.alloc(32)); },
    function (p) { p.digests.set(0, 'x'); },
    function (p) { p.digests.delete(1); },
    function (p) { p.mso.set('valueDigests', 7); },
    function (p) { p.mso.delete('valueDigests'); },
    function (p) { p.names.set('other', p.items); },
    function (p) { p.names.set('other', 7); },
    function (p) { p.names.set(CONTEXT.namespace, [7]); },
    function (p) { p.names.set(CONTEXT.namespace, [new Tagged(24, 'x')]); },
    function (p) { p.names.delete(CONTEXT.namespace); },
    function (p) { p.items.push(p.items[0]); },
    function (p) {
      p.mso.get('valueDigests').set('other', p.digests);
      p.names.set('other', p.items.slice(0, 1));
    },
    function (p) { p.keyInfo.delete('deviceKey'); },
    function (p) { p.keyInfo.set('deviceKey', 7); },
    function (p) { p.keyInfo.get('deviceKey').set(-1, 9); },
    function (p) { p.keyInfo.get('deviceKey').set(1, 9); },
    function (p) { p.keyInfo.get('deviceKey').set(-2, Buffer.alloc(32)); },
    function (p) { p.mso.delete('deviceKeyInfo'); },
    function (p) { p.deviceNames.set('n', new Map([['a', 1]])); },
    function (p) {
      p.deviceNames.set('n', new Map([['a', 1]]));
      p.keyInfo.set('keyAuthorizations', new Map([['nameSpaces', ['n']]]));
    },
    function (p) {
      p.deviceNames.set('n', new Map([['a', 1], ['b', 2]]));
      p.keyInfo.set('keyAuthorizations',
        new Map([['dataElements', new Map([['n', ['a']]])]]));
    },
    function (p) { p.deviceNames.set('n', 7); },
    function (p) { p.deviceNames = 7; },
    function (p) { p.alg = -35; }, function (p) { p.alg = -8; },
    function (p) { p.alg = -257; }, function (p) { p.alg = -48; },
    function (p) { p.alg = -9; }, function (p) { p.deviceAlg = -9; },
    function (p) { p.deviceAlg = -35; }, function (p) { p.deviceAlg = 7; },
    function (p) { p.key = wallet.key; },
    function (p) { p.deviceKey = signer.key; },
    function (p) { p.chain = null; }, function (p) { p.chain = 7; },
    function (p) { p.chain = [signer.der]; },
    function (p) { p.chain = [signer.der, 7]; },
    function (p) { p.chain = Buffer.from([1]); },
    function (p) { p.protect = [[33, signer.der]]; p.chain = null; },
    function (p) { p.mso.set('status', new Map([['status_list',
      new Map([['idx', 7], ['uri', 'https://s.test/1']])]])); },
    function (p) { p.mso.set('status', 7); },
    function (p) { p.mso.set('status', new Map([['status_list',
      new Map([['idx', -7], ['uri', 'https://s.test/1']])]])); }
  ].forEach(function (alter) {
    CASES.push({ alter: alter });
  });
  [
    function (r) { r.set('status', 10); }, function (r) { r.delete('status'); },
    function (r) { r.set('documents', []); },
    function (r) { r.set('documents', 7); },
    function (r) { r.set('documents', [7]); },
    function (r, d) { r.set('documents', [d, d]); },
    function (r) { r.delete('version'); },
    function (r, d) { d.set('docType', 'x'); },
    function (r, d) { d.delete('docType'); },
    function (r, d) { d.set('docType', 7); },
    function (r, d) { d.delete('issuerSigned'); },
    function (r, d) { d.get('issuerSigned').delete('issuerAuth'); },
    function (r, d) { d.get('issuerSigned').set('issuerAuth', [1, 2, 3]); },
    function (r, d) { d.get('issuerSigned').set('issuerAuth', [1, 2, 3, 4]); },
    function (r, d) { d.get('issuerSigned').delete('nameSpaces'); },
    function (r, d) { d.get('issuerSigned').set('nameSpaces', null); },
    function (r, d) { d.get('issuerSigned').get('issuerAuth')[1].set(1, -7); },
    function (r, d) {
      d.get('issuerSigned').get('issuerAuth')[0] = Buffer.alloc(0); },
    function (r, d) {
      d.get('issuerSigned').get('issuerAuth')[0] = Buffer.from([7]); },
    function (r, d) { d.delete('deviceSigned'); },
    function (r, d) { d.get('deviceSigned').delete('deviceAuth'); },
    function (r, d) { d.get('deviceSigned').delete('nameSpaces'); },
    function (r, d) {
      d.get('deviceSigned').set('nameSpaces', new Tagged(24,
        codec.cborEncode(new Map([['a', 1]])))); },
    function (r, d) { d.get('deviceSigned').set('deviceAuth', new Map()); }
  ].forEach(function (wrap) {
    CASES.push({ wrap: wrap });
  });
  const tokens = [];
  for (const one of CASES) {
    tokens.push(await deviceResponse(codec, mdoc, signer, wallet, one));
  }
  const good = Buffer.from(tokens[0], 'base64url');
  for (let i = 0; i < 400; i++) {
    const changed = Buffer.from(good);
    const at = (i * 7919) % good.length;
    changed[at] = changed[at] ^ (1 << (i % 8));
    tokens.push(changed.toString('base64url'));
  }
  tokens.push('', '!', 'AA', '9g', tokens[0] + '=', tokens[0].slice(0, -9));
  const verified = [];
  const ask = async function (token, more, how) {
    trust = how || 'yes';
    const context = Object.assign({ jwkThumbprint: null, anchorsPem: 'a',
                                    now: NOW * 1000 }, CONTEXT, more);
    const answer = await answered(function () {
      return mdoc.verify(token, context);
    });
    trust = 'yes';
    verified.push({ token: token, more: more, trust: how || 'yes',
                    answer: answer });
  };
  for (const token of tokens) {
    await ask(token, {});
  }
  await ask(tokens[0], {}, 'none');
  await ask(tokens[0], {}, 'no');
  await ask(tokens[0], { elements: [] });
  await ask(tokens[0], { elements: ['given_name', 'nothing'] });
  await ask(tokens[0], { namespace: 'other' });
  await ask(tokens[0], { doctype: 'other' });
  await ask(tokens[0], { clientId: 'other' });
  await ask(tokens[0], { responseUri: 'other' });

  const CLAIMS = [{ sub: 'u', given_name: 'Ada', family_name: 'Lovelace',
    birthdate: '1990-02-28', document_number: 'D1' }, {}, null,
    { given_name: '', family_name: null, birthdate: 'x' },
    { given_name: 7, birthdate: '2004-06-15' }, { birthdate: '2004-06-16' },
    { birthdate: '2004-02-29T00:00:00Z' }, { birthdate: '1990-99-99' },
    { birthdate: '0001-01-01' }, { birthdate: 7 },
    { document_number: ['a', 'b'] }];
  const HOLDERS = [wallet.public, keys[1].public, keys[2].public, null, {},
    Object.assign({}, wallet.public, { x: 'AAAA' }),
    { kty: 'EC', crv: 'P-256', x: 'AA' },
    { kty: 'AKP', alg: 'ML-DSA-65', pub: 'AAAA' },
    { kty: 'AKP', alg: 'ML-DSA-65' }, { kty: 'AKP', alg: 'x', pub: 'AA' }];
  const SETTINGS = [{}, { 'oid4vci.mdocNamespace': 'org.iso.18013.5.1',
    'oid4vci.mdocAgeThresholds': '16,21,21,65',
    'oid4vci.mdocIssuingCountry': 'FR',
    'oid4vci.mdocIssuingAuthority': 'A' },
    { 'keys.postQuantumSigning': 'false' },
    { 'oid4vc.walletCompatibility': 'true' }];
  const KEYS = ['oid4vci.mdocNamespace', 'oid4vci.mdocAgeThresholds',
    'oid4vci.mdocIssuingCountry', 'oid4vci.mdocIssuingAuthority'];
  const shown = function (elements) {
    return elements.map(function (one) {
      return [one.name, codec.cborEncode(one.value).toString('hex')];
    });
  };
  const issues = [];
  for (const settings of SETTINGS) {
    issues.push(await under(settings, KEYS, async function () {
      const door = counting(stsCrypto);
      door.coseSign1SignAsync = async function () {
        return Buffer.alloc(64, 9);
      };
      const issuer = new VcMdocIssue(Object.assign(VcMdocIssue.defaultDeps(),
                                                   { stsCrypto: door }));
      const from = (NOW - 60) * 1000;
      const until = (NOW + 86400 * 365) * 1000;
      const elements = CLAIMS.map(function (claims) {
        return { claims: claims,
                 elements: shown(issuer.elementsOf(claims, from, until)) };
      });
      const issued = [];
      const attempt = async function (more) {
        const input = Object.assign({ holderJwk: wallet.public,
          doctype: CONTEXT.doctype, namespace: CONTEXT.namespace,
          signedMs: NOW * 1000 + 123, validFromMs: from, validUntilMs: until,
          dsDer: signer.der, dsKey: null, coseAlg: -7, dsAlg: 'ES256' },
        more);
        input.elements = more.none ? []
          : issuer.elementsOf(CLAIMS[0], from, until);
        // Each credential starts its random values again.
        const again = counting(stsCrypto);
        door.randomBytes = again.randomBytes;
        door.randomInt = again.randomInt;
        issued.push({ more: more, answer: await answered(function () {
          return issuer.issue(input);
        }) });
      };
      for (const holder of HOLDERS) {
        await attempt({ holderJwk: holder });
      }
      for (const alg of [-9, -48, -49, -50, -54, -58, -8, -35, 0]) {
        await attempt({ coseAlg: alg });
        await attempt({ coseAlg: alg,
                        dsAlg: VcMdocIssue.nameOf(alg) || 'x' });
      }
      await attempt({ none: true });
      await attempt({ doctype: '' });
      await attempt({ namespace: '' });
      await attempt({ status: { idx: 5, uri: 'https://s.test/1' } });
      await attempt({ status: { idx: 5, uri: '' } });
      return { names: issuer.elementNames(), paths: issuer.claimPaths(),
               elements: elements, issued: issued };
    }));
  }
  return { context: CONTEXT, signer: { pem: signer.pem,
             der: signer.der.toString('hex'),
             subject: signer.x509.subject, validFrom: signer.x509.validFrom,
             validTo: signer.x509.validTo,
             validFromMs: Date.parse(signer.x509.validFrom),
             validToMs: Date.parse(signer.x509.validTo) },
           algs: mdoc.coseAlgs(), verified: verified, issues: issues };
}

async function sdJwtVectors(ROOT, keys) {
  const { VcIssuer } = require(path.join(ROOT, 'oid4vc/vc_issuer'));
  const { VcVerifier } = require(path.join(ROOT, 'oid4vc/vc_verifier'));
  const stsCrypto = require(path.join(ROOT, 'common/crypto'));
  const di = require(path.join(ROOT, 'oid4vc/vc_data_integrity'));
  const [ec, , ed] = keys;
  const nothing = function () {};
  const issuer = new VcIssuer(Object.assign(VcIssuer.defaultDeps(), {
    logArtifact: nothing, certificateHeaderForAsync: async function () {
      return { x5c: ['AA'] };
    } }));
  issuer.credentialSignerAsync = async function () {
    return { alg: 'EdDSA', key: ed.key, kid: 'k', headerKid: 'k' };
  };
  const CLAIMS = [{ sub: 'urn:uuid:1', given_name: 'Ada', age: 36,
    address: { b: 1, a: [2] }, 7: 'x', email: 'caf\u00e9@example.com' },
    { sub: 'urn:uuid:1' }];
  const vct = require(path.join(ROOT, 'oid4vc/vc_configs')).VCI_VCT;
  const issued = [];
  const bound = di.didJwkOf(ec.public) + '#0';
  for (const claims of CLAIMS) {
    for (const kid of ['', bound]) {
      for (const status of [null, { status: { status_list: { idx: 7,
        uri: 'https://s.test/1' } } }]) {
        issuer.deps.stsCrypto = counting(stsCrypto);
        const made = await issuer.buildSdJwtVc(claims, ec.public,
          'https://i.test', '', status, 'EdDSA', kid);
        issued.push({ claims: claims, kid: kid, status: status, vct: vct,
          nbf: made.payload.nbf, exp: made.payload.exp,
          credential: made.credential });
      }
    }
  }
  const verifier = new VcVerifier(Object.assign(VcVerifier.defaultDeps(), {
    logArtifact: nothing, nowSec: function () { return NOW; },
    config: { value: function () { return 300; } },
    vpConfig: { expectedVct: function () { return 'v'; } },
    hostedKey: function (kid) {
      return kid.indexOf('did:web:mine') === 0 ? { jwk: ec.public }
        : { error: 'x' };
    } }));
  verifier.verifyIssuerSignatureAsync = async function (token) {
    if (String(token).split('.').length !== 3) {
      throw new Error('not one of ours');
    }
    await stsCrypto.verifyCompactJwsAsync(token, ed.public,
                                          { algorithms: ['EdDSA'] });
    return { certificatePem: 'cert' };
  };
  const digest = function (text, name) {
    return nodeCrypto.createHash(name || 'sha256').update(text)
      .digest('base64url');
  };
  const D = [['s', 'given_name', 'Ada'], ['s', 'family_name', 'L'],
             ['s', 'v'], ['s', 'vct', 'x'], { a: 1 }].map(segment)
    .concat(['!!', segment('{')]);
  const PAYLOAD = { iss: 'https://i.test', vct: 'v', sub: 'u', nbf: NOW,
    exp: NOW + 60, cnf: { jwk: ec.public }, _sd_alg: 'sha-256',
    _sd: [digest(D[0]), digest(D[1])] };
  const HEADER = { alg: 'EdDSA', typ: 'dc+sd-jwt', kid: 'k' };
  // `o`: the payload, header, Disclosures and the binding's parts.
  const present = function (o) {
    const payload = Object.assign({}, PAYLOAD, o.payload);
    const unbound = [jws(ed, Object.assign({}, HEADER, o.header), payload)]
      .concat(o.disclosures || [D[0], D[1]]).join('~') + '~';
    const name = { 'sha-384': 'sha384', 'SHA-512': 'sha512' }[
      payload._sd_alg];
    return unbound + (o.raw !== undefined ? o.raw : jws(o.key || ec,
      Object.assign({ alg: 'ES256', typ: 'kb+jwt' }, o.bindingHeader),
      Object.assign({ nonce: 'n', aud: 'v', iat: NOW,
                      sd_hash: digest(unbound, name) }, o.binding)));
  };
  const ONES = [{},
    { header: { typ: 'vc+sd-jwt' } }, { header: { typ: 'JWT' } },
    { header: { typ: undefined } }, { header: { alg: 'none' } },
    { disclosures: [] }, { disclosures: [D[0]] },
    { disclosures: [D[0], D[0]] }, { disclosures: [D[2]] },
    { disclosures: [D[5]] }, { disclosures: ['', D[0], ''] },
    { payload: { _sd: [digest(D[6])] }, disclosures: [D[6]] },
    { payload: { _sd: [digest(D[4])] }, disclosures: [D[4]] },
    { payload: { _sd: [digest(D[3])] }, disclosures: [D[3]] },
    { payload: { _sd: undefined, a: [{ '...': digest(D[2]) },
      { b: { _sd: [digest(D[0])] } }] }, disclosures: [D[2], D[0]] },
    { payload: { _sd: 'x' } }, { payload: { _sd_alg: 'md5' } },
    { payload: { _sd_alg: undefined } },
    { payload: { _sd_alg: 'sha-384', _sd: [digest(D[0], 'sha384')] },
      disclosures: [D[0]] },
    { payload: { _sd_alg: 'SHA-512', _sd: [digest(D[0], 'sha512')] },
      disclosures: [D[0]] },
    { payload: { vct: 'w' } }, { payload: { vct: 7, sub: true } },
    { payload: { vct: undefined, sub: { a: 1 } } },
    { payload: { exp: NOW } }, { payload: { exp: NOW + 1 } },
    { payload: { exp: 0, nbf: 0 } }, { payload: { exp: undefined } },
    { payload: { nbf: NOW + 1 } }, { payload: { nbf: undefined } },
    { payload: { cnf: undefined } }, { payload: { cnf: {} } },
    { payload: { cnf: { jwk: ed.public } } }, { payload: { cnf: { kid: 7 } } },
    { payload: { cnf: { kid: bound } } },
    { payload: { cnf: { kid: bound.replace('#0', '') } } },
    { payload: { cnf: { kid: bound.replace('#0', '#1') } } },
    { payload: { cnf: { kid: 'did:web:mine?versionId=1#k' } } },
    { payload: { cnf: { kid: 'did:web:mine?versionId=0#k' } } },
    { payload: { cnf: { kid: 'did:web:other?versionId=1#k' } } },
    { payload: { cnf: { kid: 'did:web:mine#k' } } },
    { payload: { status: { status_list: { idx: 1, uri: 'https://x/1' } } } },
    { raw: '' }, { raw: 'a.b.c' }, { raw: 'e30.e30' }, { raw: 'e30.e30.' },
    { raw: 'bnVsbA.e30.x' }, { key: ed, bindingHeader: { alg: 'EdDSA' } },
    { bindingHeader: { typ: 'JWT' } }, { bindingHeader: { alg: 'none' } },
    { bindingHeader: { alg: undefined } }, { binding: { nonce: 'm' } },
    { binding: { nonce: undefined } }, { binding: { aud: 'w' } },
    { binding: { aud: ['v'] } }, { binding: { iat: NOW - 300 } },
    { binding: { iat: NOW - 301 } }, { binding: { iat: NOW + 300 } },
    { binding: { iat: NOW + 301 } }, { binding: { iat: String(NOW) } },
    { binding: { iat: 'x' } }, { binding: { iat: undefined } },
    { binding: { iat: 0 } }, { binding: { sd_hash: 'x' } },
    { binding: { sd_hash: undefined } }];
  const asked = [{ requested: ['given_name'] }, { requested: [] },
                 { requested: ['given_name', 'nothing', 'iss'] },
                 { requested: [], aud: 'https://o.test' },
                 { requested: [], signIn: 'w' }];
  const texts = ONES.map(present).concat(['', 'a', '~', 'a~b', 'a.b~',
    'bnVsbA.e30.x~']);
  const verified = [];
  for (let i = 0; i < texts.length; i++) {
    for (const one of i ? asked.slice(0, 1) : asked) {
      const record = { nonce: 'n', clientId: 'v', requested: one.requested,
                       expectedVct: one.signIn || '' };
      const answer = await answered(function () {
        return verifier.verifyPresentation(texts[i], record,
          one.aud ? { aud: one.aud } : {});
      });
      verified.push({ text: texts[i], asked: one, answer: answer });
    }
  }
  return { issued: issued, verified: verified, hosted: ec.public,
           issuerKey: ed.public };
}

async function build(ROOT, under) {
  const keys = [pairOf('ec', { namedCurve: 'P-256' }),
                pairOf('ec', { namedCurve: 'P-384' }), pairOf('ed25519'),
                pairOf('rsa', { modulusLength: 2048 })];
  const clock = Date.now;
  Date.now = function () { return NOW * 1000; };
  try {
    return {
      keys: keys.slice(0, 3).map(function (one) { return one.private; }),
      jose: await under({ 'keys.eddsaSigning': 'true' }, [], function () {
        return joseVectors(ROOT, keys);
      }),
      integrity: await under({ 'keys.eddsaSigning': 'true' }, [],
        function () { return integrityVectors(ROOT, keys); }),
      mdocs: await mdocVectors(ROOT, keys, under),
      sdjwtvc: await under({ 'keys.eddsaSigning': 'true' }, [], function () {
        return sdJwtVectors(ROOT, keys);
      })
    };
  } finally {
    Date.now = clock;
  }
}

module.exports = { build: build };
