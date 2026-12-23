// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/data-integrity-vectors.js
//
// ---------------------------------------------------------------------------
// JSON-LD AND DATA INTEGRITY, AS NODE ANSWERS THEM (#444): the vectors
// `rust/crates/sts-crypto/tests/data_integrity_vectors.rs` and
// `rust/crates/sts-oid4vc/tests/oid4vc_vectors.rs` read, written by
// `crypto-vectors.js` as `data-integrity-node.json`.
//
//   documents   vc_jsonld.ts over real credentials and over documents made
//               at random from every feature a context has: the expansion,
//               the compaction, the statements and the canonical form, or
//               the refusal;
//   selections  vc_ecdsa_sd.ts's JSON pointers;
//   bbs, sd     bbs-2023 and ecdsa-sd-2023: base proofs, derived proofs, and
//               each altered every way a verifier must notice;
//   legacy      bbs2023.js's older format;
//   whole       vc_data_integrity.ts's suites over RDF, sets and chains.
//
// THE OTHER DIRECTION IS `node data-integrity-vectors.js --check <file>`,
// which verifies what the Rust test wrote to `STS_DATA_INTEGRITY_OUT`.
//
// THE SAME DOCUMENTS EVERY RUN, the keys and signatures apart. A builder is
// a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const nodeCrypto = require('crypto');
const fs = require('fs');
const path = require('path');

const VC2 = 'https://www.w3.org/ns/credentials/v2';
const EXAMPLES = 'https://www.w3.org/ns/credentials/examples/v2';
const IDENTITY = 'https://iyasec.io/contexts/identity/v1';

async function attempt(fn) {
  try {
    const value = await fn();
    return { ok: value === undefined ? null : value };
  } catch (e) {
    return { error: String(e.message) };
  }
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

// mulberry32: a fixed sequence, so a disagreement can be found again.
function sequence(seed) {
  let a = seed;
  return function (below) {
    a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) % below;
  };
}

// ---------------------------------------------------------------------------
// Documents
// ---------------------------------------------------------------------------

// Contexts that between them use every feature of one.
const PARTS = [
  { ex: 'https://example.com/ns#', name: 'ex:name', knows: 'ex:knows',
    n: { '@id': 'ex:n' }, id: '@id', type: '@type' },
  { '@vocab': 'https://vocab.example/' },
  { '@vocab': 'https://vocab.example/', '@language': 'EN' },
  { '@vocab': 'https://vocab.example/', '@direction': 'rtl',
    '@language': 'ar' },
  { '@base': 'https://base.example/a/b/c?q=1#f',
    link: { '@id': 'https://vocab.example/link', '@type': '@id' } },
  { list: { '@id': 'https://vocab.example/list', '@container': '@list' },
    set: { '@id': 'https://vocab.example/set', '@container': '@set' } },
  { lang: { '@id': 'https://vocab.example/lang',
            '@container': '@language' },
    index: { '@id': 'https://vocab.example/index',
             '@container': '@index' } },
  { byId: { '@id': 'https://vocab.example/byId', '@container': '@id' },
    byType: { '@id': 'https://vocab.example/byType',
              '@container': '@type' } },
  { graph: { '@id': 'https://vocab.example/graph', '@container': '@graph' },
    graphs: { '@id': 'https://vocab.example/graphs',
              '@container': ['@graph', '@id'] } },
  { ix: 'https://vocab.example/ix',
    pix: { '@id': 'https://vocab.example/pix', '@container': '@index',
           '@index': 'ix' } },
  { json: { '@id': 'https://vocab.example/json', '@type': '@json' },
    dbl: { '@id': 'https://vocab.example/dbl',
           '@type': 'http://www.w3.org/2001/XMLSchema#double' } },
  { back: { '@reverse': 'https://vocab.example/link' } },
  { nest: '@nest', inner: { '@id': 'https://vocab.example/inner',
                            '@nest': 'nest' } },
  { scoped: { '@id': 'https://vocab.example/scoped', '@context': {
      name: 'https://other.example/name',
      deep: { '@id': 'https://other.example/deep', '@context': {
        name: null, n: 'https://deep.example/n' } } } } },
  { Person: { '@id': 'https://vocab.example/Person', '@context': {
      name: 'https://person.example/name',
      list: 'https://person.example/list' } } },
  { Kept: { '@id': 'https://vocab.example/Kept', '@context': {
      '@propagate': true, name: 'https://kept.example/name' } } },
  { voc: { '@id': 'https://vocab.example/voc', '@type': '@vocab' },
    term: 'https://vocab.example/a-term' },
  { '@protected': true, locked: 'https://vocab.example/locked' },
  { locked: 'https://elsewhere.example/locked' },
  { name: null },
  { '@version': 1.1 }, null, {}, VC2, IDENTITY,
  'https://w3id.org/security/v2', 'https://www.w3.org/2018/credentials/v1',
  'https://example.com/not-held', 5, { '@vocab': 5 }, { '@import': VC2 },
  { '@base': 'relative/' }, { '@language': 'not a language' },
  { bad: { '@id': 'https://vocab.example/bad', '@container': '@nope' } },
  { loop: 'loop:x' }, { a: 'b:x', b: 'a:y' }, { 'ex:y': 'https://e.example/' },
  { dir: { '@id': 'https://vocab.example/dir', '@direction': 'ltr',
           '@language': 'he' } }
];

const KEYS = ['name', 'knows', 'n', 'link', 'list', 'set', 'lang', 'index',
  'byId', 'byType', 'graph', 'graphs', 'pix', 'json', 'dbl', 'back', 'nest',
  'inner', 'scoped', 'deep', 'voc', 'locked', 'dir', 'ex:other',
  'https://full.example/p', '@graph', '@included', '@set', '@list',
  '@reverse', '@index', '@language', '@value', '@direction', 'unknown',
  'dates', '_:pred'];

const NUMBERS = [0, -0, 1, -1, 42, 1.5, -2.25, 0.1, 1e-7, -1e-7, 5e-324,
  1e20, 1e21, 1.7976931348623157e308, 123456789012345680000, 1 / 3, 1e100,
  0.30000000000000004, 9007199254740993, 1.0000000000000002, 4.35, 2.5e-5,
  1125899906842624.125, 0.500000000000000111];

const STRINGS = ['', 'plain', 'two words', 'quote " and \\ slash',
  'line\nbreak\ttab\r', '\u0001\u007f\u0008\u000c', 'ünï', '\u{1f600} smile',
  '\ufffe\uffff', 'https://example.com/x', 'ex:curie', 'relative',
  '../up', '#frag', '?q', '//host/p', 'term', '1.25abc', 'NaN', 'did:ex:1',
  '2026-01-01T00:00:00Z', ' lead', 'http://a.example/%20b?c#d', '_:shared'];

// `sound` leaves out what a context or a document may not hold, so that most
// of them reach the canonical form.
function randomDocument(next, sound) {
  const pick = function (list) { return list[next(list.length)]; };
  const context = sound ? [clone(PARTS[0]), clone(PARTS[1 + next(3)])] : [];
  for (let i = 0; i <= next(5); i++) {
    context.push(clone(sound ? PARTS[5 + next(13)]
      : next(6) ? PARTS[next(24)] : pick(PARTS)));
  }
  const ids = ['_:a', '_:b', 'https://example.com/1', 'did:example:2',
               'urn:x:3'].concat(sound ? [] : ['rel', '']);
  const value = function (depth) {
    const kind = next(depth > 3 ? 4 : 11);
    if (kind === 0) { return pick(NUMBERS); }
    if (kind <= 2) { return pick(STRINGS); }
    if (kind === 3) { return pick([true, false, null]); }
    if (kind <= 5) {
      return Array.from({ length: next(4) }, function () {
        return value(depth + 1);
      });
    }
    if (kind === 6) {
      return pick([{ '@value': pick(STRINGS), '@language': 'en-GB' },
        { '@value': pick(NUMBERS),
          '@type': 'http://www.w3.org/2001/XMLSchema#double' },
        { '@value': pick(STRINGS), '@direction': 'ltr' },
        { '@value': pick(STRINGS), '@type': 'https://example.com/T' },
        { '@value': { b: [1, 2.5], a: 'x' }, '@type': '@json' },
        { '@list': [1, 'two', { '@list': [] }, { '@list': ['a'] }] },
        { '@id': pick(ids) }, { en: 'Hello', 'de-AT': ['Servus', null] },
        { 'https://k.example/1': { name: 'one' }, '@none': { n: 1 } },
        { x: 'a', y: { name: 'b' } }]);
    }
    return object(depth + 1);
  };
  const object = function (depth) {
    const out = {};
    if (next(2)) { out[pick(['id', '@id'])] = pick(ids); }
    if (next(2)) {
      out[pick(['type', '@type'])] = pick(['Person', 'Kept', 'ex:T',
        ['Person', 'Kept'], 'https://example.com/T', 'Untyped', '_:t', []]);
    }
    if (!next(8)) {
      out['@context'] = clone(sound ? PARTS[5 + next(13)] : pick(PARTS));
    }
    const count = 1 + next(4);
    for (let i = 0; i < count; i++) {
      out[sound || next(5) ? pick(KEYS.slice(0, 26)) : pick(KEYS)] =
        value(depth);
    }
    return out;
  };
  return Object.assign({ '@context': context.length === 1 && next(2)
    ? context[0] : context }, object(0));
}

function credential() {
  return { '@context': [VC2, IDENTITY],
    id: 'urn:uuid:5a1f6a2e-0000-4000-8000-000000000001',
    type: ['VerifiableCredential', 'IdentityCredential'],
    issuer: 'did:web:issuer.example', validFrom: '2026-01-01T00:00:00.000Z',
    validUntil: '2027-01-01T00:00:00.000Z',
    credentialSubject: { id: 'did:jwk:abc', given_name: 'Pat',
                         family_name: 'Smith', email: 'pat@example.com' },
    credentialStatus: [{ id: 'https://issuer.example/s#1',
      type: 'BitstringStatusListEntry', statusPurpose: 'revocation',
      statusListIndex: '1', statusListCredential: 'https://issuer.example/s'
    }] };
}

function examples() {
  return { '@context': [VC2, EXAMPLES],
    type: ['VerifiableCredential', 'ExampleDegreeCredential'],
    issuer: { id: 'https://university.example/issuers/14', name: 'U' },
    credentialSubject: [{ id: 'did:example:1', degree: {
      type: 'ExampleBachelorDegree', name: 'BSc' }, scores: [3, 1, 2.5] },
      { name: 'No identifier', friend: [{ name: 'A' }, { name: 'B' },
                                        { name: 'A' }] }] };
}

// Blank nodes the first pass cannot tell apart.
function alike(kind) {
  const nodes = [];
  const n = 6;
  for (let i = 0; i < n; i++) {
    const others = kind === 'ring' ? [(i + 1) % n]
      : kind === 'pair' ? [i ^ 1]
        : Array.from({ length: n }, function (x, j) { return j; })
          .filter(function (j) { return j !== i; });
    nodes.push({ '@id': '_:n' + i, 'https://e.example/p':
      others.map(function (j) { return { '@id': '_:n' + j }; }) });
  }
  return { '@graph': nodes };
}

async function documents(jsonld) {
  const list = [credential(), examples(), alike('ring'), alike('pair'),
                alike('clique'), {}, { '@context': VC2 }];
  const next = sequence(444);
  for (let i = 0; i < 6000; i++) {
    list.push(randomDocument(next, i % 4 !== 0));
  }
  const out = [];
  for (const document of list) {
    const text = JSON.stringify(document);
    const row = { document: text };
    row.expand = await attempt(function () {
      return jsonld.expand(JSON.parse(text));
    });
    row.canonical = await attempt(async function () {
      const canonicalIdMap = new Map();
      const nquads = await jsonld.canonize(JSON.parse(text),
                                           { canonicalIdMap });
      return nquads;
    });
    if (row.expand.ok) {
      row.nquads = await attempt(function () {
        return jsonld.toNQuads(JSON.parse(text));
      });
      const expanded = row.expand.ok;
      row.compact = await attempt(function () {
        return jsonld.compact(clone(expanded),
                              JSON.parse(text)['@context'] || {});
      });
      row.expand.ok = JSON.stringify(expanded);
      if (row.compact.ok) {
        row.compact.ok = JSON.stringify(row.compact.ok);
      }
    }
    out.push(row);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Selections
// ---------------------------------------------------------------------------
async function selections(sd) {
  const document = Object.assign(examples(), { id: '_:blank',
    list: [[1, 2], [3, 4]], 'a/b': 1, 'c~d': 2, nothing: null });
  const rows = [[], [''], ['/issuer'], ['/issuer/name', '/issuer'],
    ['/issuer', '/issuer/name'], ['/credentialSubject/1/friend/2'],
    ['/credentialSubject/1/friend/2/name', '/credentialSubject/0/scores/1',
     '/credentialSubject/1/friend/0'], ['/list/1/0', '/list/0/1'],
    ['/a~1b'], ['/c~0d'], ['/nothing'], ['/nothing/x'], ['/missing'],
    ['/list/9'], ['/list/01'], ['/type'], ['/type/1'], ['issuer'], ['/x~2'],
    ['/credentialSubject/0/degree', '/credentialSubject']];
  const out = [];
  for (const pointers of rows) {
    const answer = await attempt(function () {
      return sd.selectJsonLd(clone(document), pointers);
    });
    out.push({ pointers: pointers, answer: answer.error ? answer
      : { ok: JSON.stringify(answer.ok) } });
  }
  return { document: JSON.stringify(document), rows: out };
}

// ---------------------------------------------------------------------------
// Altered proofs
// ---------------------------------------------------------------------------

// Every way a verifier must notice: `parts` alters the five components.
function altered(secured, codec) {
  const out = [];
  const bytes = Buffer.from(secured.proof.proofValue.slice(1), 'base64url');
  const add = function (what, change) {
    const copy = clone(secured);
    change(copy);
    out.push({ what: what, document: copy });
  };
  const value = function (what, next) {
    add(what, function (copy) {
      copy.proof.proofValue = 'u' + next.toString('base64url');
    });
  };
  add('unchanged', function () { return; });
  const subject = function (what, change) {
    add(what, function (c) {
      c.credentialSubject = c.credentialSubject || {};
      change(c.credentialSubject);
    });
  };
  subject('claim', function (s) { s.given_name = 'Alex'; });
  subject('claim removed', function (s) { delete s.given_name; });
  subject('claim added', function (s) { s.nickname = 'P'; });
  add('issuer', function (c) { c.issuer = 'did:web:other.example'; });
  add('purpose', function (c) { c.proof.proofPurpose = 'authentication'; });
  add('method', function (c) { c.proof.verificationMethod += 'x'; });
  add('no value', function (c) { delete c.proof.proofValue; });
  add('value of another base', function (c) {
    c.proof.proofValue = 'z' + c.proof.proofValue.slice(1);
  });
  add('no context', function (c) { delete c['@context']; });
  add('unknown context', function (c) {
    c['@context'] = (c['@context'] || [])
      .concat(['https://example.com/not-held']);
  });
  add('suite', function (c) { c.proof.cryptosuite = 'eddsa-rdfc-2022'; });
  subject('undefined term', function (s) { s.nope = 1; });
  for (const at of [0, 3, 5, 40, Math.floor(bytes.length / 2),
                    bytes.length - 1]) {
    const flipped = Buffer.from(bytes);
    flipped[at] ^= 1;
    value('byte ' + at, flipped);
  }
  for (const length of [0, 2, 3, 4, 60, bytes.length - 1]) {
    value('cut to ' + length, bytes.subarray(0, length));
  }
  value('trailing byte', Buffer.concat([bytes, Buffer.from([0])]));
  const parts = codec.cborDecode(bytes.subarray(3));
  const again = function (what, change) {
    const copy = parts.slice();
    change(copy);
    value(what, Buffer.concat([bytes.subarray(0, 3),
                               codec.cborEncode(copy)]));
  };
  again('re-encoded', function () { return; });
  parts.forEach(function (part, at) {
    again('part ' + at + ' missing', function (c) { c.splice(at, 1); });
    again('part ' + at + ' a number', function (c) { c[at] = 5; });
    if (Array.isArray(part) && part.length > 1) {
      again('part ' + at + ' reversed', function (c) {
        c[at] = part.slice().reverse();
      });
      again('part ' + at + ' first dropped', function (c) {
        c[at] = part.slice(1);
      });
      again('part ' + at + ' first twice', function (c) {
        c[at] = [part[0]].concat(part.slice(0, -1));
      });
    }
    if (part instanceof Map && part.size > 1) {
      again('part ' + at + ' swapped', function (c) {
        const keys = Array.from(part.keys());
        const values = Array.from(part.values()).reverse();
        c[at] = new Map(keys.map(function (k, i) { return [k, values[i]]; }));
      });
      again('part ' + at + ' short', function (c) {
        c[at] = new Map(Array.from(part.entries()).slice(1));
      });
    }
  });
  return out;
}

const CLAIMS = [['/issuer', '/validFrom'], []];
const CHOSEN = [[], ['/credentialSubject/given_name'],
  ['/credentialSubject'], ['/credentialStatus',
                           '/credentialSubject/email', '/validUntil']];

async function bbsRows(vcBbs, stsCrypto, codec) {
  const keys = await stsCrypto.bbs.generateKeyPair();
  const out = { secret: Buffer.from(keys.secretKey).toString('base64url'),
    public: Buffer.from(keys.publicKey).toString('base64url'),
    multikey: stsCrypto.bbs.publicKeyMultibase
      ? stsCrypto.bbs.publicKeyMultibase(keys.publicKey) : '',
    base: [], derived: [] };
  const header = Buffer.from('for this verifier');
  for (const mandatory of CLAIMS) {
    const base = await vcBbs.createBaseProof(credential(), {
      secretKey: keys.secretKey, publicKey: keys.publicKey,
      verificationMethod: 'did:web:issuer.example#bbs',
      mandatoryPointers: mandatory });
    for (const row of altered(base, codec)) {
      const verdict = await vcBbs.verifyBaseProof(clone(row.document),
                                                  keys.publicKey);
      out.base.push({ what: row.what, document: JSON.stringify(row.document),
                      ok: verdict.ok, detail: verdict.detail });
    }
    for (const chosen of CHOSEN) {
      const one = await attempt(function () {
        return vcBbs.deriveProof(clone(base), chosen,
                                 { presentationHeader: header });
      });
      if (one.error) {
        throw new Error(one.error);
      }
      for (const row of altered(one.ok, codec)) {
        const verdict = await vcBbs.verifyDerivedProof(clone(row.document),
                                                       keys.publicKey);
        out.derived.push({ what: row.what,
          document: JSON.stringify(row.document), ok: verdict.ok,
          detail: verdict.detail, statements: verdict.statements });
      }
    }
  }
  return out;
}

function p256() {
  const pair = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return { privateKey: pair.privateKey,
           publicJwk: pair.publicKey.export({ format: 'jwk' }),
           spki: pair.publicKey.export({ format: 'der', type: 'spki' })
             .toString('base64url') };
}

async function sdRows(sd, codec) {
  const key = p256();
  const out = { spki: key.spki, base: [], derived: [] };
  for (const mandatory of CLAIMS) {
    const base = await sd.createBaseProof(credential(), {
      publicJwk: key.publicJwk, privateKey: key.privateKey,
      verificationMethod: 'did:web:issuer.example#p256',
      mandatoryPointers: mandatory });
    out.base.push(JSON.stringify(base));
    for (const chosen of CHOSEN) {
      const derived = await sd.deriveProof(clone(base), chosen);
      for (const row of altered(derived, codec)) {
        const verdict = await sd.verifyDerivedProof(clone(row.document),
                                                    key.publicJwk);
        out.derived.push({ what: row.what,
          document: JSON.stringify(row.document), ok: verdict.ok,
          detail: verdict.detail });
      }
    }
  }
  return out;
}

async function legacyRows(bbs2023) {
  const keys = await bbs2023.generateKeyPair();
  const unsecured = credential();
  const made = await bbs2023.legacyIssue(unsecured,
    { verificationMethod: 'did:web:issuer.example#bbs',
      created: '2026-01-01T00:00:00Z' }, keys.secretKey, keys.publicKey);
  const secured = made.credential;
  const header = await bbs2023.legacyHeaderFor(Object.assign(
    { '@context': secured['@context'] }, secured.proof));
  const te = new TextEncoder();
  const shown = [1, 4];
  const presentation = te.encode('nonce');
  const proof = await bbs2023.deriveProof({ publicKey: keys.publicKey,
    signature: bbs2023.multibaseToBytes(secured.proof.proofValue),
    header: header, messages: made.statements.map(function (s) {
      return te.encode(s);
    }), presentationHeader: presentation, disclosedMessageIndexes: shown });
  const b64 = function (b) { return Buffer.from(b).toString('base64url'); };
  return { secret: b64(keys.secretKey), public: b64(keys.publicKey),
    credential: JSON.stringify(secured), statements: made.statements,
    header: b64(header), proof: b64(proof), shown: shown,
    presentation: b64(presentation),
    refusal: await attempt(function () {
      return bbs2023.legacyCanonicalizedStatements(
        Object.assign(credential(), { '@context': [VC2, EXAMPLES] }));
    }) };
}

// The suites of vc_data_integrity.ts over RDF canonicalization, their checks
// as Node lists them, at a fixed time.
const NOW = Date.UTC(2026, 0, 1);
const CREATED = '2026-01-01T00:00:00Z';

async function wholeRows(di) {
  const out = { signed: [], verified: [], now: NOW };
  const options = { expectedPurpose: 'assertionMethod',
    expectedChallenge: null, expectedDomain: null, now: NOW, clockSkewS: 60,
    allowedCryptosuites: di.ALL_CRYPTOSUITES };
  const add = async function (what, document, all) {
    const answer = all ? await di.verifyAllProofs(clone(document), options)
      : await di.verifyProof(clone(document), options);
    out.verified.push({ what: what, document: JSON.stringify(document),
      all: !!all, ok: answer.ok, checks: all
        ? answer.results.map(function (one) { return one.checks; })
        : answer.checks });
  };
  const plain = { type: 'VerifiableCredential', issuer: 'x' };
  for (const row of [['eddsa-rdfc-2022', 'Ed25519'],
                     ['ecdsa-rdfc-2019', 'P-256'],
                     ['ecdsa-rdfc-2019', 'P-384'],
                     ['ecdsa-sd-2023', 'P-256'],
                     ['ecdsa-sd-2023', 'P-384']]) {
    const pair = row[1] === 'Ed25519'
      ? nodeCrypto.generateKeyPairSync('ed25519')
      : nodeCrypto.generateKeyPairSync('ec', { namedCurve: row[1] });
    const publicJwk = pair.publicKey.export({ format: 'jwk' });
    const make = function (document, extra) {
      return di.signDocument(clone(document), Object.assign({
        cryptosuite: row[0], publicJwk: publicJwk,
        privateKey: pair.privateKey, proofPurpose: 'assertionMethod',
        created: CREATED }, extra));
    };
    const signing = async function (document, extra) {
      const answer = await attempt(function () {
        return make(document, extra);
      });
      out.signed.push({ suite: row[0], document: JSON.stringify(document),
        jwk: pair.privateKey.export({ format: 'jwk' }), options: extra,
        answer: answer.error ? answer : { ok: JSON.stringify(answer.ok) } });
      return answer.ok;
    };
    let signed = await signing(credential(), {});
    await signing(plain, {});
    const named = await signing(credential(), { id: 'urn:1' });
    await signing(Object.assign(credential(), { nope: 1 }), {});
    if (!signed) {
      continue;
    }
    const sd = row[0] === 'ecdsa-sd-2023';
    if (sd) {
      await add('a base proof', signed);
      signed = await di.deriveProof(signed, ['/credentialSubject']);
    }
    const change = async function (what, fn) {
      const copy = clone(signed);
      fn(copy);
      await add(row[0] + ' ' + what, copy);
    };
    await change('unchanged', function () { return; });
    await change('claim', function (c) {
      c.credentialSubject.given_name = 'A';
    });
    await change('undefined term', function (c) {
      c.credentialSubject.no = 1;
    });
    await change('unknown context', function (c) {
      c['@context'].push('https://example.com/not-held');
    });
    await change('no context', function (c) { delete c['@context']; });
    await change('proof context', function (c) {
      c.proof['@context'] = c['@context'];
    });
    await change('shorter proof context', function (c) {
      c.proof['@context'] = [VC2];
    });
    await change('another proof context', function (c) {
      c.proof['@context'] = [IDENTITY];
    });
    await change('jcs suite', function (c) {
      c.proof.cryptosuite = row[0].replace('rdfc', 'jcs');
    });
    await change('types in another order', function (c) { c.type.reverse(); });
    await change('proof value cut', function (c) {
      c.proof.proofValue = c.proof.proofValue.slice(0, -4);
    });
    await change('a member of the proof', function (c) {
      c.proof.nonce = 'x';
    });
    await change('created', function (c) {
      c.proof.created = '2025-12-31T23:59:59Z';
    });
    if (!sd) {
      const chain = await signing(named, { id: 'urn:2',
                                           previousProof: 'urn:1' });
      const set = await signing(named, {});
      await add(row[0] + ' chain', chain, true);
      await add(row[0] + ' set', set, true);
      const broken = clone(chain);
      broken.proof[0].created = '2025-12-31T23:59:59Z';
      await add(row[0] + ' broken chain', broken, true);
    } else {
      await signing(named, {});
    }
  }
  return out;
}

async function build(root) {
  const from = function (file) { return require(path.join(root, file)); };
  const jsonld = from('oid4vc/vc_jsonld');
  const sd = from('oid4vc/vc_ecdsa_sd');
  const codec = from('oid4vc/vc_status_codec');
  const stsCrypto = from('common/crypto');
  return {
    documents: await documents(jsonld),
    selections: await selections(sd),
    bbs: await bbsRows(from('oid4vc/vc_bbs'), stsCrypto, codec),
    sd: await sdRows(sd, codec),
    legacy: await legacyRows(from('common/crypto_impl/bbs2023.js')),
    whole: await wholeRows(from('oid4vc/vc_data_integrity'))
  };
}

// What the Rust test made, verified here: [failures].
async function check(root, file) {
  const from = function (name) { return require(path.join(root, name)); };
  const made = JSON.parse(fs.readFileSync(file, 'utf8'));
  const vcBbs = from('oid4vc/vc_bbs');
  const sd = from('oid4vc/vc_ecdsa_sd');
  const legacy = from('common/crypto_impl/bbs2023.js');
  const bytes = function (text) {
    return new Uint8Array(Buffer.from(text, 'base64url'));
  };
  const bad = [];
  let count = 0;
  const want = function (what, ok, expected, detail) {
    count += 1;
    if (ok !== expected) {
      bad.push(what + ': ' + ok + ' ' + (detail || ''));
    }
  };
  const key = bytes(made.bbs.public);
  for (const row of made.bbs.base) {
    const v = await vcBbs.verifyBaseProof(row.document, key);
    want('bbs base ' + row.what, v.ok, row.ok, v.detail);
  }
  for (const row of made.bbs.derived) {
    const v = await vcBbs.verifyDerivedProof(row.document, key);
    want('bbs derived ' + row.what, v.ok, row.ok, v.detail);
  }
  const jwk = nodeCrypto.createPublicKey({ format: 'der', type: 'spki',
    key: Buffer.from(made.sd.spki, 'base64url') }).export({ format: 'jwk' });
  for (const row of made.sd.derived) {
    const v = await sd.verifyDerivedProof(row.document, jwk);
    want('sd derived ' + row.what, v.ok, row.ok, v.detail);
  }
  // `sts-oid4vc`'s own, whose test writes a file beside this one.
  const whole = file.replace(/\.json$/, '-whole.json');
  if (fs.existsSync(whole)) {
    const di = from('oid4vc/vc_data_integrity');
    for (const row of JSON.parse(fs.readFileSync(whole, 'utf8'))) {
      const v = await di.verifyAllProofs(row.document, {
        expectedPurpose: 'assertionMethod', expectedChallenge: null,
        expectedDomain: null, now: NOW, clockSkewS: 60,
        allowedCryptosuites: di.ALL_CRYPTOSUITES });
      want('whole ' + row.what, v.ok, row.ok, JSON.stringify(v));
    }
  }
  const old = await legacy.legacyVerifyBase(made.legacy.credential,
                                            bytes(made.legacy.public));
  want('legacy', old.ok, true);
  console.log(count + ' checked, ' + bad.length + ' wrong');
  bad.slice(0, 20).forEach(function (line) { console.log(line); });
  return bad.length ? 1 : 0;
}

module.exports = { build: build };

if (require.main === module) {
  const root = path.join(__dirname, '..', '..');
  const done = process.argv[2] === '--check'
    ? check(root, process.argv[3])
    : build(root).then(function (all) {
      fs.writeFileSync(process.argv[2], JSON.stringify(all));
      return 0;
    });
  done.then(function (code) { process.exit(code); }, function (e) {
    console.error(e);
    process.exit(1);
  });
}
