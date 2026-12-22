// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/oid4vc-vectors.js
//
// ---------------------------------------------------------------------------
// OPENID4VC, DID CORE AND THE CREDENTIAL FORMATS, AS NODE ANSWERS THEM (#444,
// the `oid4vc` slice): the vectors `rust/crates/sts-oid4vc/tests/
// oid4vc_vectors.rs` reads, written by `crypto-vectors.js` as
// `oid4vc-node.json`.
//
//   algorithms   vc_algorithms.ts and vc_configs.ts under several settings,
//                with what the signature policy answered under each;
//   cbor         vc_status_codec.ts's CBOR over written, hostile and mutated
//                input: the value, its re-encoding, or the refusal;
//   lists        packing, unpacking and expanding both kinds of list;
//   cose         COSE_Sign1 and CWT status lists, signed here, altered every
//                way a verifier must notice;
//   references   status references and BitstringStatusListEntry members;
//   model        the credential data model over documents that keep and
//                break each rule;
//   dids         Multikeys, did:key, did:jwk, the did:web identifiers and
//                documents of a realm and of an application, the Domain
//                Linkage Credentials and the resolver;
//   formats      `oid4vc-format-vectors.js`'s sections, about a credential's
//                bytes;
//   issuing      `oid4vc-issuing-vectors.js`'s, about OpenID4VCI's rules;
//   presenting   `oid4vc-presenting-vectors.js`'s, about OpenID4VP's and
//                SIOP's.
//
// THE SAME INPUTS EVERY RUN, the keys and signatures apart: the mutations
// come from a fixed sequence. A builder is a tool, not service code, and
// logs nothing.
// ---------------------------------------------------------------------------

const nodeCrypto = require('crypto');
const path = require('path');
const zlib = require('zlib');

const formats = require('./oid4vc-format-vectors');
const issuing = require('./oid4vc-issuing-vectors');
const presenting = require('./oid4vc-presenting-vectors');

const NOW = 1750000000;

// What `fn` answered, or the message and code it threw.
function attempt(fn) {
  try {
    const value = fn();
    return { ok: value === undefined ? null : value };
  } catch (e) {
    return { error: String(e.message), code: e.code || '' };
  }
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

function hex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

// A decoded CBOR value as JSON that keeps its type.
function described(codec, value) {
  const again = function (one) {
    return described(codec, one);
  };
  if (value === undefined) {
    return { u: true };
  }
  if (value === null || typeof value === 'boolean' ||
      typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number') {
    if (Number.isSafeInteger(value) || value === -Math.pow(2, 53)) {
      return { n: String(value) };
    }
    const f = Buffer.alloc(8);
    f.writeDoubleBE(value);
    return { f: isNaN(value) ? 'nan' : hex(f) };
  }
  if (Buffer.isBuffer(value)) {
    return { b: hex(value) };
  }
  if (Array.isArray(value)) {
    return { a: value.map(again) };
  }
  if (value instanceof Map) {
    return { m: Array.from(value.entries()).map(function (entry) {
      return entry.map(again);
    }) };
  }
  if (value instanceof codec.Tagged) {
    return { g: value.tag, v: again(value.value),
             raw: value.raw ? hex(value.raw) : null };
  }
  throw new Error('undescribed value ' + typeof value);
}

function algorithmVectors(ROOT) {
  const config = require(path.join(ROOT, 'common/config'));
  const stsCrypto = require(path.join(ROOT, 'common/crypto'));
  const policy = stsCrypto.signaturePolicy;
  const algorithms = require(path.join(ROOT, 'oid4vc/vc_algorithms'));
  const configs = require(path.join(ROOT, 'oid4vc/vc_configs'));
  const NAMES = stsCrypto.JWS_SIGNING_ALGS.concat(['none', 'Ed25519', 'Ed448',
    'nonsense', '']);
  const KEYS = ['oid4vc.walletCompatibility', 'keys.postQuantumSigning',
    'keys.eddsaSigning', 'keys.pqcOnly', 'keys.signingAlgorithms',
    'oid4vci.credentialSigningAlgorithm', 'oid4vci.mdocSigningAlgorithm',
    'oid4vc.bbs2023LegacyFormat', 'oid4vci.didHolderBinding'];
  const CASES = [
    {},
    { 'oid4vc.walletCompatibility': 'true' },
    { 'oid4vc.walletCompatibility': 'true',
      'oid4vci.credentialSigningAlgorithm': 'ML-DSA-65',
      'oid4vci.mdocSigningAlgorithm': 'ML-DSA-44' },
    { 'oid4vci.credentialSigningAlgorithm': 'ML-DSA-65',
      'oid4vci.mdocSigningAlgorithm': 'ML-DSA-65' },
    { 'keys.postQuantumSigning': 'false',
      'oid4vci.credentialSigningAlgorithm': 'ML-DSA-44',
      'oid4vci.mdocSigningAlgorithm': 'ML-DSA-44' },
    { 'keys.eddsaSigning': 'false' },
    { 'keys.eddsaSigning': 'false',
      'oid4vci.credentialSigningAlgorithm': 'EdDSA' },
    { 'oid4vci.credentialSigningAlgorithm': 'ES384',
      'keys.signingAlgorithms': 'RS256,ES256,ML-DSA-44' },
    { 'keys.signingAlgorithms': 'RS256,ES256',
      'oid4vci.credentialSigningAlgorithm': 'ES256' },
    { 'keys.pqcOnly': 'true' },
    { 'keys.pqcOnly': 'true', 'keys.signingAlgorithms': 'RS256,ML-DSA-87,ES256',
      'oid4vci.credentialSigningAlgorithm': 'ES256' },
    { 'oid4vc.bbs2023LegacyFormat': 'true',
      'oid4vci.didHolderBinding':
        'IdentityCredential,IdentityCredentialMdoc' }
  ];
  const IDS = configs.vciConfigIds().concat(['', 'Nothing']);
  const cases = CASES.map(function (settings) {
    const refused = {};
    Object.keys(settings).forEach(function (key) {
      const answer = config.setOverride(key, settings[key]);
      if (answer && answer.ok === false) {
        refused[key] = answer;
      }
    });
    if (Object.keys(refused).length) {
      throw new Error('a setting was refused: ' + JSON.stringify(refused));
    }
    const read = {};
    KEYS.forEach(function (key) {
      read[key] = config.value(key);
    });
    const causes = {};
    NAMES.forEach(function (alg) {
      const cause = policy.signCause('jose', alg);
      causes[alg] = cause ? { code: cause.code, message: cause.message }
                          : null;
    });
    const refusal = function (e) {
      return e ? { message: e.message, code: e.code,
                   denied: !!e.credentialRequestDenied } : null;
    };
    const out = {
      settings: read,
      policy: { postQuantumOn: stsCrypto.postQuantumSigningOn(),
                eddsaOn: policy.eddsaOn(), causes: causes,
                defaultAlg: policy.defaultJoseAlg() },
      credentialAlg: algorithms.credentialAlg(),
      offered: algorithms.offered(NAMES),
      byAlg: NAMES.map(function (alg) {
        return { alg: alg, turnedOff: algorithms.turnedOff(alg),
                 signing: refusal(algorithms.signingRefusal(alg, 'a.b')),
                 credential: refusal(algorithms.credentialRefusal(alg,
                                                                  'a.b')),
                 acceptance: refusal(algorithms.acceptanceRefusal(alg,
                   'the proof')) };
      }),
      configs: IDS.map(function (id) {
        return { id: id, algs: configs.vciSigningAlgsFor(id),
                 format: configs.vciFormatOf(id),
                 issuerDid: configs.vciUsesIssuerDid(id),
                 binding: configs.vciHolderBindingOf(id) };
      })
    };
    Object.keys(settings).forEach(function (key) {
      config.clearOverride(key);
    });
    return out;
  });
  const segment = function (value) {
    return Buffer.from(typeof value === 'string' ? value
      : JSON.stringify(value)).toString('base64url');
  };
  const TOKENS = ['', '.', 'a.b.c', segment({ alg: 'ES256' }) + '.e30.x',
    segment({ alg: 7 }), segment({ alg: null }) + '.', segment({}),
    segment('null'), segment('[1]'), segment('"alg"'), segment('{'),
    segment({ alg: ['RS256'] }), segment({ alg: { a: 1 } }),
    '!!' + segment({ alg: 'EdDSA' }) + '.'];
  return {
    cases: cases,
    order: configs.vciConfigIds(),
    table: configs.VCI_CONFIGS,
    algOf: TOKENS.map(function (token) {
      return { token: token, alg: algorithms.algOf(token) };
    }),
    identifiers: ['IdentityCredential:1', 'IdentityCredential', '',
      'identitycredential:1', ':IdentityCredential',
      'IdentityCredentialMdoc:a:b'].map(function (id) {
      return { id: id, config: configs.configIdOfIdentifier(id) };
    })
  };
}

function cborVectors(codec) {
  const written = [
    0, 23, 24, 255, 256, 65535, 65536, 4294967295, 4294967296,
    Number.MAX_SAFE_INTEGER, -1, -24, -25, -256, -257, -4294967297,
    -Number.MAX_SAFE_INTEGER, 1.5, -0.1, 1e-300 / 3, NaN, Infinity,
    -Infinity, 'text é \u0000 \ud83d\ude00', '', Buffer.alloc(0),
    Buffer.alloc(300, 7), [], [[[]]], true, false, null, undefined,
    new Map([[1, 2], ['a', Buffer.from('b')], [-7, new Map()]]),
    new codec.Tagged(24, Buffer.from('a0', 'hex')),
    new codec.Tagged(1004, '2026-01-01')
  ].map(function (value) {
    return hex(codec.cborEncode(value));
  });
  const hostile = ['', '00 00', '18', '1817', '1900', '1a000000', '1b00',
    '1b001fffffffffffff', '1b0020000000000000', '3b001fffffffffffff',
    '3b0020000000000000', '45010203', '5f', '5f4101ff', '7f', '9f', 'bf',
    'df', 'ff', '1c', '1d', '1e', 'fc', '9affffffff',
    '9b001fffffffffffff', 'bb001fffffffffffff', 'baffffffff', 'a101',
    'a201020103', 'a2f5 00 f5 00', 'a2f6 00 f6 00', 'a2f7 00 f7 00',
    'a2 6161 00 6161 00', 'a2 6131 00 01 00', 'a2 4101 00 4101 00',
    'a2 80 00 80 00', 'a2 01 00 f93c00 00', 'a2 00 00 f98000 00',
    'a2 f97e00 00 fb7ff8000000000001 00', 'a2 fbfff0000000000000 00 ' +
    'f9fc00 00', 'a2 f93e00 00 fa3fc00000 00', 'f93400', 'f93e00', 'f97bff',
    'f90001', 'f903ff', 'f98001', 'f90400', 'f98000', 'f97c00', 'f9fc00',
    'f97e00', 'fa3f800000', 'fa7f800000', 'fa7fc00000', 'fa00000001',
    'fb3ff0000000000000', 'fb7e37e43c8800759c', 'fbc3e0000000000000',
    'fb4340000000000000', 'fb433fffffffffffff', 'fb3ff8', 'fa3f', 'f9',
    'e0', 'f3', 'f820', 'f818', 'f8', 'f817', 'c0', 'c100', 'd81845',
    'd8185801a0', 'd90018 41a0', 'db001fffffffffffff00',
    'db002000000000000000', '61ff', '62c328', '63e282', '64eda080c0',
    '61', 'efbbbf', '63efbbbf', '1800', '190001', '5800', '780161',
    '980100', 'b8010000'
  ].map(function (text) {
    return text.replace(/ /g, '');
  });
  [63, 64, 65, 200].forEach(function (depth) {
    hostile.push('81'.repeat(depth) + '00', 'c1'.repeat(depth) + '00',
                 'a100'.repeat(depth) + '00');
  });
  const next = sequence(444);
  const mutated = [];
  while (mutated.length < 3000) {
    const from = Buffer.from(written.concat(hostile)[
      next(written.length + hostile.length)], 'hex');
    if (!from.length || from.length > 80) {
      continue;
    }
    const bytes = Buffer.concat([from, Buffer.from(written[next(20)],
                                                   'hex')]);
    for (let i = next(4); i >= 0; i--) {
      bytes[next(bytes.length)] = next(256);
    }
    mutated.push(hex(bytes.subarray(0, 1 + next(bytes.length))));
  }
  return written.concat(hostile, mutated).map(function (input) {
    const read = attempt(function () {
      return codec.cborDecode(Buffer.from(input, 'hex'));
    });
    if (read.error !== undefined) {
      return { input: input, error: read.error };
    }
    const value = codec.cborDecode(Buffer.from(input, 'hex'));
    // As text: it nests deeper than a JSON reader will follow.
    return { input: input, value: JSON.stringify(described(codec, value)),
             encoded: attempt(function () {
               return hex(codec.cborEncode(value));
             }) };
  });
}

function listVectors(codec) {
  const next = sequence(7);
  const packs = [];
  [[1, 16], [2, 12], [4, 9], [8, 5], [3, 4], [0, 4], [1, 0], [2, 1]]
    .forEach(function (shape) {
      for (let round = 0; round < 6; round++) {
        const values = [];
        for (let i = next(shape[1] + 1); i > 0; i--) {
          values.push([next(shape[1] + (round === 5 ? 2 : 0) || 1),
                       next((1 << shape[0]) + (round === 4 ? 1 : 0))]);
        }
        packs.push({ bits: shape[0], size: shape[1], values: values,
          answer: attempt(function () {
            return hex(codec.packTsl(new Map(values), shape[0], shape[1]));
          }) });
      }
    });
  const unpacks = [];
  const sample = Buffer.from('c944f9b9a3', 'hex');
  [1, 2, 3, 4, 8].forEach(function (bits) {
    for (let idx = 0; idx < 42; idx++) {
      unpacks.push({ bits: bits, idx: idx, answer: attempt(function () {
        return codec.unpackTslValue(sample, bits, idx);
      }) });
    }
  });
  const bitstrings = [];
  const SIZE = codec.BITSTRING_MIN_ENTRIES;
  [[SIZE, 1], [SIZE, 2], [SIZE + 3, 3], [SIZE, 8], [SIZE, 9], [SIZE, 0],
   [SIZE - 1, 1], [0, 1]].forEach(function (shape) {
    for (let round = 0; round < 3; round++) {
      const values = [[0, 1], [next(SIZE), next(1 << Math.min(shape[1], 8))],
        [SIZE - 1, 1], [next(SIZE), next(4)],
        [round === 2 ? shape[0] : 5, 1]];
      const at = values.map(function (one) {
        return one[0];
      }).concat([1, SIZE - 2, SIZE, SIZE * 9]);
      const answer = attempt(function () {
        return codec.packBitstring(new Map(values), shape[0], shape[1]);
      });
      bitstrings.push({ size: shape[0], width: shape[1], values: values,
        answer: answer.ok ? { ok: nodeCrypto.createHash('sha256')
          .update(answer.ok).digest('hex') } : answer,
        read: !answer.ok ? [] : at.map(function (idx) {
          return { idx: idx, answer: attempt(function () {
            return codec.bitstringValue(answer.ok, idx, shape[1]);
          }) };
        }) });
    }
  });
  const body = Buffer.alloc(5000, 'status');
  const deflated = zlib.deflateSync(body);
  const zipped = zlib.gzipSync(body);
  const altered = function (bytes, at, value) {
    const out = Buffer.from(bytes);
    out[at < 0 ? out.length + at : at] ^= value;
    return out;
  };
  const cut = function (bytes, less) {
    return bytes.subarray(0, bytes.length - less);
  };
  const join = function () {
    return Buffer.concat(Array.prototype.slice.call(arguments));
  };
  const streams = function (whole) {
    return [whole, cut(whole, 1), cut(whole, 4), cut(whole, 8),
      cut(whole, 12), Buffer.alloc(0), whole.subarray(0, 1),
      whole.subarray(0, 2), whole.subarray(0, 10), altered(whole, 0, 1),
      altered(whole, 1, 1), altered(whole, -1, 1), altered(whole, -5, 1),
      altered(whole, 14, 255), join(whole, Buffer.from('junk')),
      join(whole, Buffer.alloc(5)), join(whole, whole),
      join(whole, Buffer.alloc(3), whole), Buffer.from('not a stream')];
  };
  const expand = function (fn) {
    return function (bytes) {
      return [undefined, 5000, 4999, 100].map(function (limit) {
        const answer = attempt(function () {
          return nodeCrypto.createHash('sha256').update(fn(bytes, limit))
            .digest('hex');
        });
        return { bytes: hex(bytes), limit: limit || null, answer: answer };
      });
    };
  };
  const list = function (value) {
    return { value: value === undefined ? null : value,
             answer: attempt(function () {
      const read = codec.tslFromJson(value);
      return { bits: read.bits, bytes: hex(read.bytes),
               aggregationUri: read.aggregationUri === undefined ? null
                 : read.aggregationUri };
    }) };
  };
  const LST = 'eNrbuRgAAhcBXQ';
  return {
    packs: packs, unpacks: unpacks, bitstrings: bitstrings,
    sample: hex(sample),
    inflate: [].concat.apply([], streams(deflated).map(
      expand(codec.decompress))),
    gunzip: [].concat.apply([], streams(zipped).map(
      expand(function (bytes, limit) {
        return codec.decodeEncodedList('u' + bytes.toString('base64url'),
                                       limit);
      }))),
    encoded: ['', 'u', 'z' + LST, 'u====', 'uAB CD', 'uAB+/', LST,
      codec.encodedList(body), codec.encodedList(body) + '='
    ].map(function (text) {
      return { text: text, answer: attempt(function () {
        return hex(codec.decodeEncodedList(text).subarray(0, 20));
      }) };
    }),
    json: [{ bits: 1, lst: LST }, { bits: 1.0, lst: LST },
      { bits: '1', lst: LST }, { bits: 5, lst: LST }, { bits: null, lst: LST },
      { bits: [1], lst: LST }, { lst: LST }, { bits: 1.5, lst: LST },
      { bits: 8, lst: LST, aggregation_uri: 'https://a.example' },
      { bits: 8, lst: LST, aggregation_uri: 7 },
      { bits: 8, lst: LST, aggregation_uri: null },
      { bits: 8, lst: LST, aggregation_uri: '' }, { bits: 1, lst: '' },
      { bits: 1, lst: LST + '=' }, { bits: 1, lst: 'A' }, { bits: 1 },
      { bits: 1, lst: LST + 'A' }, { bits: 1, lst: 'eNrbuRgAAhcBXR' },
      [], null, 'text', 7, undefined].map(list)
  };
}

function coseVectors(ROOT, codec) {
  const stsCrypto = require(path.join(ROOT, 'common/crypto'));
  const jwk = function (key) {
    return key.export({ format: 'jwk' });
  };
  const pairs = {
    ES256: nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }),
    ES384: nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-384' }),
    ES512: nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-521' }),
    ES256K: nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' }),
    EdDSA: nodeCrypto.generateKeyPairSync('ed25519'),
    RS256: nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
  };
  pairs.PS384 = pairs.RS256;
  void stsCrypto;
  const NAMES = Object.keys(pairs);
  const LISTED = codec.compress(Buffer.from('b9a3', 'hex'));
  const base = { sub: 'https://sts.example/status/1', iat: NOW - 60,
                 exp: NOW + 600, ttl: 300, bits: 1,
                 bytes: Buffer.from('b9a3', 'hex'), compressed: LISTED,
                 kid: 'key-1' };
  const token = function (name, more) {
    return codec.statusListCwt(Object.assign({}, base, { alg: name,
      key: pairs[name].privateKey }, more || {}));
  };
  const cases = [];
  const read = function (what, bytes, name, allowed) {
    cases.push({ what: what, bytes: hex(bytes), key: name, allowed: allowed,
      answer: attempt(function () {
        const out = codec.readStatusListCwt(bytes, pairs[name].publicKey,
          { algorithms: allowed, now: NOW });
        return { sub: out.sub, iat: out.iat,
                 exp: out.exp === undefined ? null : out.exp,
                 ttl: out.ttl === undefined ? null : out.ttl,
                 bits: out.bits, bytes: hex(out.bytes), alg: out.alg,
                 aggregationUri: out.aggregationUri === undefined ? null
                   : out.aggregationUri };
      }) });
  };
  NAMES.forEach(function (name) {
    const good = token(name);
    read(name, good, name, [name]);
    read(name + ' not allowed', good, name, ['ML-DSA-44']);
    read(name + ' allowed among others', good, name, NAMES);
    read(name + ' and nothing allowed', good, name, []);
    const bad = Buffer.from(good);
    bad[bad.length - 1] ^= 1;
    read(name + ' altered signature', bad, name, [name]);
    const other = name === 'ES256' ? 'ES384' : 'ES256';
    read(name + ' under another key', good, other, [name]);
  });
  // Structures signed over exactly what they say, wrong in one way each.
  const signed = function (what, change) {
    const parts = { tag: 18, protectedHeader: new Map([[1, -7],
        [16, codec.CWT_TYPE]]), unprotectedHeader: new Map(),
      claims: new Map([[2, base.sub], [6, base.iat],
        [65533, new Map([['bits', 1], ['lst', LISTED]])]]) };
    change(parts);
    const protectedBytes = parts.protectedBytes ||
      codec.cborEncode(parts.protectedHeader);
    const payload = parts.payload || codec.cborEncode(parts.claims);
    const tbs = codec.cborEncode(['Signature1', protectedBytes,
                                  Buffer.alloc(0), payload]);
    const signature = parts.signature || nodeCrypto.sign('sha256', tbs,
      { key: pairs.ES256.privateKey, dsaEncoding: parts.encoding ||
        'ieee-p1363' });
    const body = parts.body || [protectedBytes, parts.unprotectedHeader,
                                payload, signature];
    read(what, codec.cborEncode(parts.tag === null ? body
      : new codec.Tagged(parts.tag, body)), 'ES256', ['ES256', 'EdDSA']);
  };
  const claim = function (label, value) {
    return function (p) {
      if (value === undefined) {
        p.claims.delete(label);
      } else {
        p.claims.set(label, value);
      }
    };
  };
  signed('as it should be', function () { return undefined; });
  signed('no tag', function (p) { p.tag = null; });
  signed('another tag', function (p) { p.tag = 98; });
  signed('three members', function (p) {
    p.body = [Buffer.alloc(0), new Map(), Buffer.alloc(0)];
  });
  signed('a detached payload', function (p) {
    p.body = [Buffer.alloc(0), new Map(), null, Buffer.alloc(64)];
  });
  signed('a list for the header', function (p) {
    p.body = [Buffer.alloc(0), [], Buffer.alloc(0), Buffer.alloc(64)];
  });
  signed('an empty protected header', function (p) {
    p.protectedBytes = Buffer.alloc(0);
  });
  signed('a protected header that is no map', function (p) {
    p.protectedBytes = Buffer.from('80', 'hex');
  });
  signed('a protected header that is not CBOR', function (p) {
    p.protectedBytes = Buffer.from('ff', 'hex');
  });
  signed('the algorithm in both headers', function (p) {
    p.unprotectedHeader.set(1, -7);
  });
  signed('the algorithm unprotected only', function (p) {
    p.protectedHeader.delete(1);
    p.unprotectedHeader.set(1, -7);
  });
  signed('an unknown algorithm', function (p) {
    p.protectedHeader.set(1, -999);
  });
  signed('ESP256', function (p) { p.protectedHeader.set(1, -9); });
  signed('RS1', function (p) { p.protectedHeader.set(1, -65535); });
  signed('the algorithm by name', function (p) {
    p.protectedHeader.set(1, 'ES256');
  });
  signed('an unknown name', function (p) {
    p.protectedHeader.set(1, 'none');
  });
  signed('another algorithm than it signed with', function (p) {
    p.protectedHeader.set(1, -8);
  });
  signed('a DER signature', function (p) { p.encoding = 'der'; });
  signed('a short signature', function (p) {
    p.signature = Buffer.alloc(63);
  });
  signed('a zero signature', function (p) {
    p.signature = Buffer.alloc(64);
  });
  signed('no type', function (p) { p.protectedHeader.delete(16); });
  signed('another type', function (p) {
    p.protectedHeader.set(16, 'application/cwt');
  });
  signed('tagged claims', function (p) {
    p.payload = codec.cborEncode(new codec.Tagged(61, p.claims));
  });
  signed('claims that are a list', function (p) {
    p.payload = codec.cborEncode([1]);
  });
  signed('claims that are not CBOR', function (p) {
    p.payload = Buffer.from('a1', 'hex');
  });
  signed('no subject', claim(2));
  signed('an empty subject', claim(2, ''));
  signed('a subject in bytes', claim(2, Buffer.from('a')));
  signed('no iat', claim(6));
  signed('an iat in text', claim(6, '1'));
  signed('a fractional iat', claim(6, 1.5));
  signed('expired now', claim(4, NOW));
  signed('expires in a moment', claim(4, NOW + 0.5));
  signed('an exp in text', claim(4, 'never'));
  signed('a null exp', claim(4, null));
  signed('an undefined exp', claim(4, new Map([[0, 0]])));
  signed('a zero ttl', claim(65534, 0));
  signed('a ttl of half', claim(65534, 0.5));
  signed('a ttl in text', claim(65534, '5'));
  signed('no list', claim(65533));
  signed('a list with no bits', claim(65533, new Map([['lst', LISTED]])));
  signed('a list of five bits', claim(65533, new Map([['bits', 5],
    ['lst', LISTED]])));
  signed('a list of 1.5 bits', claim(65533, new Map([['bits', 1.5],
    ['lst', LISTED]])));
  signed('a list in text', claim(65533, new Map([['bits', 1],
    ['lst', 'eNrbuRgAAhcBXQ']])));
  signed('an aggregation URI', claim(65533, new Map([['bits', 1],
    ['lst', LISTED], ['aggregation_uri', 'https://a.example']])));
  signed('an aggregation URI that is a number', claim(65533,
    new Map([['bits', 1], ['lst', LISTED], ['aggregation_uri', 1]])));
  const fuzz = sequence(11);
  const whole = token('ES256');
  for (let i = 0; i < 150; i++) {
    const bytes = Buffer.from(whole);
    bytes[fuzz(bytes.length)] ^= 1 << fuzz(8);
    read('a changed bit ' + i, bytes, 'ES256', ['ES256']);
  }
  const unsigned = [
    {}, { sub: '' }, { exp: undefined }, { ttl: undefined }, { ttl: 0 },
    { ttl: -1 }, { bits: 3 }, { aggregationUri: 'https://a.example/all' },
    { kid: undefined }, { x5chain: Buffer.from('3000', 'hex') }
  ].map(function (more) {
    const all = Object.assign({}, base, more);
    return { input: { sub: all.sub, iat: all.iat, exp: all.exp || null,
                      ttl: all.ttl === undefined ? null : all.ttl,
                      bits: all.bits, bytes: hex(all.bytes),
                      compressed: hex(all.compressed),
                      kid: all.kid || '',
                      x5chain: all.x5chain ? hex(all.x5chain) : null,
                      aggregationUri: all.aggregationUri || null },
             cwt: attempt(function () {
               return hex(token('RS256', more));
             }),
             jwt: attempt(function () {
               return codec.statusListJwtPayload(all);
             }) };
  });
  const LIST = { bits: 1, lst: LISTED.toString('base64url') };
  const goodClaims = { sub: 's', iat: 1, status_list: LIST };
  const jwts = [
    [{ typ: 'statuslist+jwt' }, goodClaims],
    [{ typ: 'JWT' }, goodClaims], [{}, goodClaims], [null, goodClaims],
    [{ typ: 'statuslist+jwt' }, null]
  ].concat([{ sub: '' }, { sub: 7 }, { iat: '1' }, { iat: null },
    { exp: NOW }, { exp: NOW + 1 }, { exp: 'x' }, { exp: null }, { ttl: 0 },
    { ttl: 1 }, { ttl: '1' }, { ttl: null }, { status_list: null },
    { status_list: undefined }, { status_list: [] }
  ].map(function (more) {
    return [{ typ: 'statuslist+jwt' }, Object.assign({}, goodClaims, more)];
  })).map(function (pair) {
    return { header: pair[0], claims: pair[1], answer: attempt(function () {
      const out = codec.readStatusListJwtPayload(pair[0], pair[1],
                                                 { now: NOW });
      return { sub: out.sub, iat: out.iat,
               exp: out.exp === undefined ? null : out.exp,
               ttl: out.ttl === undefined ? null : out.ttl,
               bits: out.bits, bytes: hex(out.bytes) };
    }) };
  });
  return {
    now: NOW,
    names: Object.keys(codec.COSE_ALGS),
    keys: NAMES.reduce(function (out, name) {
      out[name] = jwk(pairs[name].publicKey);
      return out;
    }, {}),
    rsaPrivatePem: pairs.RS256.privateKey.export({ type: 'pkcs8',
                                                   format: 'pem' }),
    cases: cases, unsigned: unsigned, jwts: jwts
  };
}

function referenceVectors(codec) {
  const URI = 'https://sts.example/status/1';
  const refs = [{}, null, [], 'text', { status: null }, { status: [] },
    { status: 'x' }, { status: {} }, { status: { other: 1 } },
    { status: { status_list: null } }, { status: { status_list: 'x' } }
  ].concat([[0, URI], [1.0, URI], [1.5, URI], [-1, URI], ['1', URI],
    [9007199254740991, URI], [9007199254740992, URI], [undefined, URI],
    [1, ''], [1, 'urn:x'], [1, 'x:'], [1, ':x'], [1, '1a:x'], [1, 'a b:x'],
    [1, 'a:b c'], [1, 'a:b\u00a0'], [1, 'a:b\ufeff'], [1, 'a:b\u200b'],
    [1, 7], [1, undefined], [1, 'a:b\n'], [1, 'a+.-1:x']
  ].map(function (pair) {
    return { status: { status_list: { idx: pair[0], uri: pair[1] } } };
  }));
  const good = { type: 'BitstringStatusListEntry',
                 statusPurpose: 'revocation', statusListIndex: '94567',
                 statusListCredential: 'https://a.example/3#list' };
  const entries = [null, [], 'x', {}].concat([{}, { type: 'x' }, { type:
    ['BitstringStatusListEntry'] }, { statusPurpose: 'other' },
    { statusPurpose: undefined }, { statusPurpose: 7 },
    { statusPurpose: { a: 1 } }, { statusPurpose: [null, 1.0, 'a'] },
    { statusListIndex: 94567 }, { statusListIndex: '' },
    { statusListIndex: '01' }, { statusListIndex: '0' },
    { statusListIndex: '-1' }, { statusListIndex: '1.0' },
    { statusListIndex: '9007199254740991' },
    { statusListIndex: '9007199254740992' },
    { statusListIndex: '99999999999999999999999' },
    { statusListCredential: 'nothing' }, { statusListCredential: 7 },
    { statusSize: 1 }, { statusSize: 0 }, { statusSize: 1.5 },
    { statusSize: '1' }, { statusSize: null }, { statusSize: 2 },
    { statusSize: 2, statusMessage: [1, 2, 3, 4] },
    { statusSize: 2, statusMessage: [1, 2, 3] },
    { statusSize: 1, statusMessage: [1, 2] },
    { statusSize: 5000, statusMessage: [] }, { statusMessage: 'x' },
    { statusMessage: null }, { statusMessage: [{}, {}] }
  ].map(function (more) {
    return Object.assign({}, good, more);
  }));
  return {
    refs: refs.map(function (payload) {
      return { payload: payload, answer: attempt(function () {
        return codec.referenceOf(payload);
      }) };
    }),
    cose: refs.filter(function (one) {
      // What the writer refuses to write is not a reference to read.
      return one && one.status && one.status.status_list &&
        one.status.status_list.idx !== Math.pow(2, 53);
    }).map(function (payload) {
      const list = payload.status.status_list;
      const map = new Map([['status_list', typeof list === 'object'
        ? new Map(Object.entries(list)) : list]]);
      const bytes = codec.cborEncode(map);
      return { bytes: hex(bytes), answer: attempt(function () {
        return codec.referenceOfCose(codec.cborDecode(bytes));
      }) };
    }),
    coseStatus: hex(codec.cborEncode(codec.coseStatus({ idx: 7,
                                                        uri: URI }))),
    entries: entries.map(function (entry) {
      return { entry: entry, answer: attempt(function () {
        return codec.readBitstringEntry(entry);
      }) };
    }),
    written: [
      { statusPurpose: 'revocation', statusListIndex: 5,
        statusListCredential: 'https://a.example/3' },
      { id: 'urn:e', statusPurpose: 'message', statusListIndex: 0,
        statusListCredential: 'https://a.example/3', statusSize: 2,
        statusMessage: [{}, {}, {}, {}] },
      { statusPurpose: 'message', statusListIndex: 0,
        statusListCredential: 'https://a.example/3', statusSize: 2 },
      { statusPurpose: 'x', statusListIndex: 0,
        statusListCredential: 'https://a.example/3' }
    ].map(function (input) {
      return { input: input, answer: attempt(function () {
        return codec.bitstringEntry(input);
      }) };
    }),
    subjects: [undefined, 300].map(function (ttl) {
      return { ttl: ttl || null, answer: codec.bitstringStatusListSubject({
        id: 'https://a.example/3#list', statusPurpose: 'revocation',
        encodedList: 'uAAAA', ttl: ttl }) };
    })
  };
}

function modelVectors(ROOT) {
  const model = require(path.join(ROOT, 'oid4vc/vc_data_model'));
  const jsonld = require(path.join(ROOT, 'oid4vc/vc_jsonld'));
  const AT = Date.UTC(2026, 0, 1);
  const V2 = 'https://www.w3.org/ns/credentials/v2';
  const V1 = 'https://www.w3.org/2018/credentials/v1';
  const bytes = jsonld.resourceBytes(V2);
  const digest = function (name, encoding) {
    return nodeCrypto.createHash(name).update(bytes).digest(encoding);
  };
  const vc = { '@context': [V2], type: ['VerifiableCredential'],
               issuer: 'did:example:issuer',
               credentialSubject: { id: 'did:example:subject', a: 1 } };
  const old = { '@context': [V1], type: ['VerifiableCredential'],
                issuer: 'did:example:issuer',
                issuanceDate: '2025-01-01T00:00:00Z',
                credentialSubject: { a: 1 } };
  const VALUES = [undefined, null, '', 'x', 'urn:x', 'https://a.example/b c',
    'https://a.example/', 'http://', 'https://[::1', 'a:b', 7, 1.0, 1e21,
    true, [], {}, [null], ['x'], ['urn:x', 7], [{}], [[]], { id: 'urn:x' },
    { id: 'x' }, { id: null, type: 'A' }, { type: '' }, { type: [] },
    { type: ['A', ''] }, { type: 'A' }, [{ type: 'A' }, { type: 7 }],
    { id: 'urn:x', type: 'A', '10': 1, '9': 2 }, 'data:x,y', 'data:x',
    { '@value': 'a' }, { '@value': 'a', '@language': 'en',
                         '@direction': 'rtl' },
    { '@value': 'a', '@direction': 'up' }, { '@value': 'a', b: 1 },
    { '@value': 1 }, { '@value': 'a', '@language': null }];
  const MEMBERS = ['@context', 'type', 'id', 'issuer', 'credentialSubject',
    'name', 'description', 'credentialStatus', 'credentialSchema',
    'refreshService', 'termsOfUse', 'evidence', 'proof', 'validFrom',
    'relatedResource', 'issuanceDate'];
  const cases = [];
  const credential = function (document, at) {
    cases.push({ document: document === undefined ? null : document,
      at: at === undefined ? null : at,
      answer: model.checkCredential(document, at === undefined ? {}
        : { atTime: at }) });
  };
  const set = function (from, member, value) {
    const out = Object.assign({}, from);
    if (value === undefined) {
      delete out[member];
    } else {
      out[member] = value;
    }
    return out;
  };
  [undefined, null, [], 'x', 7, {}].forEach(function (one) {
    credential(one);
  });
  [vc, old].forEach(function (from) {
    MEMBERS.forEach(function (member) {
      VALUES.forEach(function (value) {
        credential(set(from, member, value));
      });
    });
  });
  [[V1], [V2, V1], [V1, V2], ['x', V2], [V2, 'x'], [V2, {}, 7, null], V2,
   V1, [V2, 'https://a.example/', []]].forEach(function (context) {
    credential(set(vc, '@context', context));
  });
  const DATES = ['2025-01-01T00:00:00Z', '2025-01-01T00:00:00',
    '2025-02-30T00:00:00Z', '2025-01-01T24:00:00Z', '2025-01-01T00:00:60Z',
    '2025-01-01', '2025-01-01T00:00:00.5+14:00', '2025-01-01T00:00:00+14:01',
    '2025-01-01T00:00:00-13:59', '12025-01-01T00:00:00Z',
    '-2025-01-01T00:00:00Z', '-012025-01-01T00:00:00Z',
    '2026-01-01T00:00:00Z', '2026-01-01T00:00:00.001Z',
    '2027-06-01T12:30:00.123456Z', '2025-1-01T00:00:00Z',
    '2025-01-01t00:00:00z', '0000-01-01T00:00:00Z', ' 2025-01-01T00:00:00Z',
    '2025-01-01T00:00:00Z ', '2025-13-01T00:00:00Z', '275760-09-13T00:00:00Z'
  ];
  DATES.forEach(function (from) {
    credential(set(vc, 'validFrom', from), AT);
    credential(set(vc, 'validUntil', from), AT);
    credential(set(old, 'issuanceDate', from), AT);
    credential(set(old, 'expirationDate', from), AT);
    DATES.forEach(function (until) {
      credential(set(set(vc, 'validFrom', from), 'validUntil', until));
    });
  });
  const related = function (more) {
    return Object.assign({ id: V2 }, more);
  };
  const sri = 'sha384-' + digest('sha384', 'base64');
  const multibase = 'u' + digest('sha256', 'base64url');
  [[related({ digestSRI: sri })], related({ digestSRI: sri }),
   [related({ digestSRI: sri }), related({ digestSRI: sri })],
   [related({ digestSRI: 'sha256-' + digest('sha256', 'base64') })],
   [related({ digestSRI: 'sha512-' + digest('sha512', 'base64') })],
   [related({ digestSRI: 'sha1-' + digest('sha1', 'base64') })],
   [related({ digestSRI: 'sha384-' + digest('sha256', 'base64') })],
   [related({ digestSRI: '' })], [related({ digestSRI: null })],
   [related({ digestSRI: [sri] })], [related({ digestMultibase: multibase })],
   [related({ digestMultibase: 'z' + multibase.slice(1) })],
   [related({ digestMultibase: multibase + '=' })],
   [related({ digestMultibase: null })],
   [related({ digestSRI: sri, digestMultibase: 'uAA' })],
   [related({})], [{ digestSRI: sri }], [{ id: 'x', digestSRI: sri }],
   [{ id: 'https://a.example/', digestSRI: sri }]
  ].forEach(function (value) {
    credential(set(vc, 'relatedResource', value));
  });
  const enveloped = { '@context': V2, id: 'data:application/vc+jwt,a.b.c',
                      type: 'EnvelopedVerifiableCredential' };
  const presentations = [undefined, null, [], 'x', {}];
  const vp = { '@context': [V2], type: 'VerifiablePresentation' };
  ['@context', 'type', 'id', 'name', 'holder', 'proof',
   'verifiableCredential'].forEach(function (member) {
    VALUES.forEach(function (value) {
      presentations.push(set(vp, member, value));
    });
  });
  [vc, [vc, old], [vc, 'x'], [enveloped], enveloped,
   [set(enveloped, 'id', 'x')], [set(enveloped, 'id', 'data:x')],
   [set(enveloped, 'type', ['EnvelopedVerifiableCredential', 'B'])],
   [set(vc, 'issuer', undefined)], [set(vc, 'validUntil',
                                        '2020-01-01T00:00:00Z')]
  ].forEach(function (held) {
    presentations.push(set(vp, 'verifiableCredential', held));
  });
  ['data:a,b', 'x', undefined].forEach(function (id) {
    presentations.push(set(set(vp, 'type',
      'EnvelopedVerifiablePresentation'), 'id', id));
  });
  return {
    at: AT, resource: hex(bytes), resourceUrl: V2, credentials: cases,
    presentations: presentations.map(function (document) {
      return { document: document === undefined ? null : document,
               answer: model.checkPresentation(document, { atTime: AT }) };
    }),
    versions: [vc, old, enveloped, {}, null].map(function (document) {
      return { document: document, version: model.versionOf(document) };
    })
  };
}

// `fn` with some of a module's functions answering what a case says.
async function standingIn(module, answers, fn) {
  const kept = {};
  Object.keys(answers).forEach(function (name) {
    kept[name] = module[name];
    module[name] = answers[name];
  });
  try {
    return await fn();
  } finally {
    Object.assign(module, kept);
  }
}

function keyPair(type, options) {
  const pair = nodeCrypto.generateKeyPairSync(type, options);
  return { private: pair.privateKey.export({ format: 'jwk' }),
           public: pair.publicKey.export({ format: 'jwk' }) };
}

function identifierVectors(di, keys) {
  const next = sequence(0x44494421);
  const jwks = keys.map(function (one) {
    return one.public;
  }).concat([1312, 32].map(function (size, i) {
    return { kty: 'AKP', alg: i ? 'SLH-DSA-SHA2-128s' : 'ML-DSA-44',
             pub: nodeCrypto.randomBytes(size).toString('base64url') };
  }), [
    keys[0].private, keyPair('ec', { namedCurve: 'P-521' }).public,
    keyPair('rsa', { modulusLength: 2048 }).public,
    { kty: 'AKP', alg: 'ML-DSA-65', pub: 'AA' }, { kty: 'EC' },
    { kty: 'EC', crv: 'P-256', x: 'AA' }, { kty: 'OKP', crv: 'X25519',
      x: 'AAAA' }, { kty: 'EC', crv: 'Ed25519', x: 'AA', y: 'AA' },
    { kty: 'oct', k: 'AA' }, {}, { kty: 7 },
    { kty: 'EC', crv: '', x: 'AA', y: 'AA' },
    { kty: 'EC', crv: 'P-256', x: 7, y: 'AA' }
  ]);
  const made = jwks.map(function (jwk) {
    return { jwk: jwk,
             public: attempt(function () { return di.publicJwkOf(jwk); }),
             multikey: attempt(function () { return di.multikeyOf(jwk); }),
             didKey: attempt(function () { return di.didKeyOf(jwk); }),
             didJwk: attempt(function () { return di.didJwkOf(jwk); }) };
  });
  const methods = ['', 'did:key:', 'did:jwk:', 'did:web:example.com#1', '#0',
    'did:key:z', 'did:key:zz', 'did:key:u', 'did:key:uAA', 'did:key:m123',
    'did:key:z0OIl', 'did:jwk:!!', 'did:jwk:e30', 'did:jwk:W10',
    'did:jwk:bnVsbA', 'did:jwk:e3', 'did:jwk:eyJrdHkiOiJvY3QifQ#0',
    'DID:JWK:e30', 'did:key:z6Mk#z6Mk', 'did:key:u\u00e9', 'did:jwk:e30#'];
  [Object.assign({}, keys[0].private), { kty: 'AKP', alg: 'ML-DSA-44',
    pub: 'AA', priv: 'AA' }, Object.assign({ d: null }, keys[0].public),
    Object.assign({ use: 'enc', kid: 'a' }, keys[2].public)]
    .forEach(function (jwk) {
      methods.push('did:jwk:' + Buffer.from(JSON.stringify(jwk))
        .toString('base64url') + '#0');
    });
  made.forEach(function (one) {
    const key = one.didKey.ok;
    if (key) {
      const mb = key.slice(8);
      methods.push(key, key + '#' + mb, key + '#0', key + '#',
                   key + '#' + mb + '#x');
      for (let i = 0; i < 12; i++) {
        const at = 1 + next(mb.length - 1);
        methods.push('did:key:' + mb.slice(0, at) +
          '123456789ABCDEFabcdef_-'.charAt(next(23)) + mb.slice(at + 1));
        methods.push('did:key:' + mb.slice(0, at));
      }
    }
    if (one.didJwk.ok) {
      methods.push(one.didJwk.ok, one.didJwk.ok + '#0', one.didJwk.ok + '#1',
                   one.didJwk.ok + '#');
    }
  });
  // An uncompressed point, one past its curve, and a wrong length.
  const x = Buffer.from(keys[0].public.x, 'base64url');
  const y = Buffer.from(keys[0].public.y, 'base64url');
  const prefix = Buffer.from([0x80, 0x24]);
  [Buffer.concat([prefix, Buffer.from([4]), x, y]),
   Buffer.concat([prefix, Buffer.from([4]), x, x]),
   Buffer.concat([prefix, Buffer.from([2]), Buffer.alloc(32, 255)]),
   Buffer.concat([prefix, Buffer.from([5]), x]),
   Buffer.concat([prefix, x]),
   Buffer.concat([Buffer.from([0xed, 1]), x, Buffer.from([1])])
  ].forEach(function (bytes) {
    methods.push('did:key:z' + di.base58Encode(bytes));
    methods.push('did:key:u' + bytes.toString('base64url'));
  });
  const raw = [];
  for (let i = 0; i < 60; i++) {
    const bytes = Buffer.from(Array.from({ length: next(70) }, function () {
      return next(4) ? next(256) : 0;
    }));
    raw.push({ hex: hex(bytes), base58: di.base58Encode(bytes) });
  }
  return { made: made, base58: raw,
           methods: methods.map(function (vm) {
             return { method: vm, answer: attempt(function () {
               return di.resolveVerificationMethod(vm);
             }) };
           }) };
}

const DID_KEYS = ['oid4vc.walletCompatibility', 'keys.postQuantumSigning',
  'oid4vci.credentialSigningAlgorithm', 'oid4vci.domainLinkageLifetimeS',
  'oid4vp.requestObjectSigningAlgorithm', 'oid4vci.sdJwtIssuerDid',
  'oid4vci.ldpVcIssuerDid'];

// `fn` under some settings, with what the settings and the policy answered.
async function under(ROOT, settings, fn, more) {
  const config = require(path.join(ROOT, 'common/config'));
  const stsCrypto = require(path.join(ROOT, 'common/crypto'));
  const policy = stsCrypto.signaturePolicy;
  Object.keys(settings).forEach(function (key) {
    const answer = config.setOverride(key, settings[key]);
    if (answer && answer.ok === false) {
      throw new Error('a setting was refused: ' + JSON.stringify(answer));
    }
  });
  const read = {};
  DID_KEYS.concat(more || []).forEach(function (key) {
    read[key] = config.value(key);
  });
  const causes = {};
  stsCrypto.JWS_SIGNING_ALGS.forEach(function (alg) {
    const cause = policy.signCause('jose', alg);
    causes[alg] = cause ? { code: cause.code, message: cause.message } : null;
  });
  const out = { settings: read,
                policy: { postQuantumOn: stsCrypto.postQuantumSigningOn(),
                          eddsaOn: policy.eddsaOn(), causes: causes,
                          defaultAlg: policy.defaultJoseAlg() } };
  try {
    return Object.assign(out, await fn());
  } finally {
    Object.keys(settings).forEach(function (key) {
      config.clearOverride(key);
    });
  }
}

const BASES = ['https://localhost:8081', 'https://sts.example.com',
  'https://sts.example.com/', 'https://sts.example.com:8443/realm/acme',
  'http://a//b///c:d/', 'HTTPS://Upper.example/realm/x', 'sts.example.com/x',
  '', '://x', '1a://x/y', 'a+b.c-d://h/p', 'https://h/realm/%C3%A9'];

// A request that reached this service at `base`.
function requestAt(base) {
  return { base: base, get: function () { return ''; } };
}

async function applicationVectors(ROOT, vcDid, keys) {
  const applications = require(path.join(ROOT, 'common/applications'));
  const errorCodes = require(path.join(ROOT, 'common/error_codes'));
  const pub = function (i, more) {
    return JSON.stringify(Object.assign({}, keys[i].public, more));
  };
  const priv = function () {
    return JSON.stringify(Array.from(arguments).map(function (one) {
      return Object.assign({}, keys[one[0]].private, one[1]);
    }));
  };
  const L = 'LinkedDomains|https://app.example.com';
  const quantum = { kty: 'AKP', alg: 'ML-DSA-65', kid: 'q',
                    pub: Buffer.alloc(1952, 7).toString('base64url') };
  const VIEWS = [
    null,
    { declared: false, fields: { didPublicKeyJwk: [pub(0)] } },
    { fields: {} },
    { fields: { didPublicKeyJwk: ['{', 'null', '7', '[]', '{}', ' '] } },
    { fields: { didPublicKeyJwk: [pub(0)] } },
    { fields: { didPublicKeyJwk: [pub(0), pub(0), ' ' + pub(1) + ' ',
                                  pub(2, { kid: 'k3' }), pub(1, { kid: 'k3' })],
                didAlsoKnownAs: ['https://app.example.com', 'nonsense',
                                 'urn:a:b', ' did:web:a.example '],
                didService: [L, 'nonsense', 'Made|https://x.example',
                             'LinkedDomains|https://b.example:8443',
                             'DIDCommMessaging | https://m.example/in '],
                didPrivateKeys: priv([2, { kid: 'k3' }]) } },
    { fields: { didPublicKeyJwk: [pub(0)], didService: [L],
                didPrivateKeys: priv([1], [0]) } },
    { fields: { didPublicKeyJwk: [pub(1)], didService: [L],
                didPrivateKeys: priv([0], [1]) } },
    { fields: { didPublicKeyJwk: [pub(2)], didService: [L],
                didPrivateKeys: priv([2]) } },
    { fields: { didPublicKeyJwk: [pub(0)], didService: [L],
                didPrivateKeys: priv([1]) } },
    { fields: { didPublicKeyJwk: [pub(0)], didService: [L],
                didPrivateKeys: '{' } },
    { fields: { didPublicKeyJwk: [pub(0)], didService: [L],
                didPrivateKeys: '[null, 7, {}, {"kty":"EC"}]' } },
    { fields: { didPublicKeyJwk: [pub(0)], didService: [L],
                didPrivateKeys: JSON.stringify([keys[0].public]) } },
    { fields: { didPublicKeyJwk: [JSON.stringify(quantum)], didService: [L],
                didPrivateKeys: JSON.stringify([Object.assign(
                  { priv: 'AAAA' }, quantum)]) } },
    { fields: { didPublicKeyJwk: [pub(0)] } }
  ];
  const ORIGINS = ['https://app.example.com', ' https://app.example.com// ',
    'https://b.example:8443', 'https://other.example', '',
    'https://APP.example.com'];
  const IDS = ['app', 'https://app.example.com/a b', "it's(1)*~!", 'caf\u00e9',
               ''];
  const cases = [];
  for (const settings of [{}, { 'keys.postQuantumSigning': 'false',
      'oid4vci.domainLinkageLifetimeS': '3600' }]) {
    cases.push(await under(ROOT, settings, async function () {
      const views = [];
      for (const view of VIEWS) {
        const fields = (view && view.fields) || {};
        const refused = {};
        Object.keys(fields).forEach(function (name) {
          refused[name] = [].concat(fields[name]).map(function (one) {
            return one.trim();
          }).filter(function (one) {
            return !!applications.didValueProblem(name, one);
          });
        });
        await standingIn(applications, {
          get: function () { return view; },
          declaredFamiliesOf: function () {
            return view.declared === false ? [] : ['did'];
          }
        }, function () {
          views.push({ view: view, refused: refused,
            documents: IDS.map(function (id, i) {
              const base = BASES[i % BASES.length];
              return { id: id, base: base,
                       answer: vcDid.applicationDidDocument(base, id) };
            }),
            linkages: ORIGINS.map(function (origin) {
              const answer = attempt(function () {
                return vcDid.applicationDomainLinkage(
                  'https://sts.example.com', 'app', origin);
              });
              return { origin: origin, answer: answer,
                       code: errorCodes.codeOf(answer.ok) || '' };
            }) });
        });
      }
      return { views: views };
    }));
  }
  return cases;
}

async function documentVectors(ROOT, VcDid, keys) {
  const helpers = require(path.join(ROOT, 'common/helpers'));
  const stsCrypto = require(path.join(ROOT, 'common/crypto'));
  const jwk = function (i, kid, alg) {
    return Object.assign({ kid: kid, use: 'sig', alg: alg }, keys[i].public);
  };
  const HELD = [{ alg: 'ES256', publicJwk: jwk(0, 'es256', 'ES256') },
                { alg: 'ES384', publicJwk: jwk(1, 'es384', 'ES384') },
                { alg: 'ML-DSA-65', publicJwk: { kty: 'AKP', kid: 'pq',
                  alg: 'ML-DSA-65', pub: 'AAAA' } }];
  const standby = function (kid, role, until, more) {
    return Object.assign({ kind: 'ec', alg: 'ES256', crv: 'P-256', kid: kid,
      role: role, retiredUntil: until,
      publicJwk: jwk(0, kid, 'ES256') }, more);
  };
  const STANDBY = [standby('next', 'next', 0), standby('old', 'retired',
    (NOW + 9) * 1000), standby('gone', 'retired', (NOW - 9) * 1000),
    standby('never', 'retired', 0), standby('rsa', 'next', 0,
    { kind: 'rsa' }), standby('other', 'next', 0, { alg: 'ES384',
    crv: 'P-384' }), standby('nocrv', 'next', 0, { crv: '' })];
  const VERIFY = [{ publicJwk: jwk(1, 'v1', 'ES384') },
    { publicJwk: jwk(0, 'es256', 'ES256') },
    { publicJwk: { kty: 'AKP', kid: 'vq', alg: 'ML-DSA-65', pub: 'AAAA' } }];
  const bbs = [{ kid: 'bbs-1', publicKey: Buffer.alloc(96, 3) },
               { kid: 'bbs-2', publicKey: Buffer.alloc(96, 200) }];
  const CASES = [
    { settings: {} },
    { settings: { 'oid4vci.credentialSigningAlgorithm': 'RS256' } },
    { settings: { 'oid4vci.credentialSigningAlgorithm': 'ES256' },
      standby: STANDBY, verify: VERIFY, bbs: bbs },
    { settings: { 'oid4vci.credentialSigningAlgorithm': 'ES384' },
      standby: STANDBY, verify: VERIFY },
    { settings: { 'oid4vci.credentialSigningAlgorithm': 'ES256' }, held: [] },
    { settings: { 'oid4vci.credentialSigningAlgorithm': 'ML-DSA-65' },
      standby: STANDBY, verify: VERIFY, bbs: bbs },
    { settings: { 'oid4vci.credentialSigningAlgorithm': 'ML-DSA-65',
                  'keys.postQuantumSigning': 'false' }, verify: VERIFY },
    { settings: { 'oid4vp.requestObjectSigningAlgorithm': 'ES256',
                  'oid4vci.credentialSigningAlgorithm': 'ES256' } },
    { settings: { 'oid4vp.requestObjectSigningAlgorithm': 'ES384',
                  'oid4vci.credentialSigningAlgorithm': 'ES256' },
      requestFails: true },
    { settings: { 'oid4vci.credentialSigningAlgorithm': 'ES256' },
      bbs: bbs.slice(0, 1).concat([{ kid: 'x',
                                     publicKey: Buffer.alloc(95) }]) }
  ];
  const rsa = helpers.STS;
  const own = stsCrypto.rsaPublicJwkOf(rsa.certPem);
  const cases = [];
  for (const one of CASES) {
    cases.push(await under(ROOT, one.settings, async function () {
      const held = one.held || HELD;
      const kidOf = { ES256: 'es256', ES384: 'es384', 'ML-DSA-65': 'pq' };
      const made = new VcDid(Object.assign(VcDid.defaultDeps(), {
        baseUrlOf: function (req) { return req.base; },
        signingKeyForAsync: async function (alg) {
          return { key: null, kid: kidOf[alg] };
        },
        stsKeysFor: function () {
          return { extraKeys: held.slice(0, 2), pqKeys: held.slice(2) };
        },
        bbsGenerations: async function () { return one.bbs || []; }
      }));
      const documents = [];
      await standingIn(helpers, {
        ownRsaCertificates: function () {
          return [{ role: 'current', kid: rsa.kid, certPem: rsa.certPem },
                  { role: 'next', kid: 'rsa-2', certPem: rsa.certPem }];
        },
        standbyOf: function () { return one.standby || []; },
        credentialVerificationKeys: function () { return one.verify || []; },
        ownPublicJwkForAsync: async function (alg) {
          if (one.requestFails) {
            throw new Error('no such key');
          }
          return { kid: 'vp-' + alg, publicJwk: jwk(0, 'vp-' + alg, alg) };
        }
      }, async function () {
        for (const base of ['https://sts.example.com',
                            'https://localhost:8081/realm/acme']) {
          const answer = await made.stsDidDocument(requestAt(base));
          documents.push({ base: base, answer: answer });
        }
      });
      return { held: held, standby: one.standby || [],
               verify: (one.verify || []).map(function (v) {
                 return v.publicJwk;
               }),
               requestFails: !!one.requestFails,
               requestKey: jwk(0, '', ''),
               bbs: (one.bbs || []).map(function (b) {
                 return { kid: b.kid, hex: hex(b.publicKey) };
               }),
               rsa: { kid: rsa.kid, n: own.n, e: own.e },
               documents: documents };
    }));
  }
  return cases;
}

async function resolverVectors(ROOT, di, keys) {
  const { VcDidResolver } = require(path.join(ROOT, 'oid4vc/vc_did_resolver'));
  const OWN = 'did:web:sts.example.com';
  const person = 'did:web:sts.example.com:people:1';
  const personal = { '@context': ['c'], id: person,
    verificationMethod: [{ id: person + '#k', a: 1 }, null, 7,
                         { id: '#rel', '@context': 'own' }],
    service: { id: '#s', type: 'LinkedDomains' } };
  const HOSTED = {};
  HOSTED[person] = { didDocument: personal,
                     didDocumentMetadata: { versionId: '3' } };
  HOSTED[person + 'gone'] = { didDocument: null,
    didDocumentMetadata: { deactivated: true } };
  HOSTED[person + 'bad'] = { error: 'internalError', message: 'no.' };
  const ownDocument = { id: OWN, verificationMethod: [{ id: OWN + '#a' }] };
  const asks = [];
  const resolver = new VcDidResolver(Object.assign(
    VcDidResolver.defaultDeps(), {
      ownDid: function () { return OWN; },
      ownDocument: async function () { return ownDocument; },
      personDid: function (did, asked) {
        asks.push(asked);
        return HOSTED[did] || null;
      }
    }));
  const jwkDid = function (more) {
    return 'did:jwk:' + Buffer.from(JSON.stringify(Object.assign({},
      keys[0].public, more))).toString('base64url');
  };
  const DIDS = keys.map(function (one) {
    return di.didKeyOf(one.public);
  }).concat([jwkDid({}), jwkDid({ use: 'enc' }), jwkDid({ use: 'sig' }),
    jwkDid({ use: 7 }), jwkDid({ d: 'AA' }), OWN, OWN + ':x', person,
    person + 'gone', person + 'bad', 'did:example:123', 'did:key:zz',
    'did:jwk:e30', '', 'did', 'did:', 'did:key', 'did:key:', 'did:a:b:',
    'did:a::b', 'did:a:%4', 'did:a:%zz', 'did:a:%41', 'did:A:b', 'DID:a:b',
    'did:web:a b', 'did:web:a\n', 'did:a:b:c.d_-', 'did:web:x%3A1:y',
    'did:"q":1']);
  const TAILS = ['', '#', '#0', '#k', '#rel', '#s', '#a', '#x\ny', '/p',
    '?q=1', '?versionId=2', '?versionTime=2026-01-01T00%3A00%3A00Z#k',
    '?versionId=%zz', '?versionId=', '?versionId=1&x=2', '/p?q#f',
    '?versionId=1=2', '?', '/', '?versionid=1', '?versionId=a+b'];
  const resolved = [];
  const TYPES = [undefined, VcDidResolver.JSON_TYPE,
                 VcDidResolver.JSONLD_TYPE, 'text/plain'];
  for (const did of DIDS) {
    for (const accept of TYPES) {
      const options = accept === undefined ? {} : { accept: accept };
      resolved.push({ did: did, accept: accept || null,
        resolve: await resolver.resolve(did, options, {}),
        representation: await resolver.resolveRepresentation(did, options,
                                                             {}) });
    }
  }
  const dereferenced = [];
  for (const did of DIDS) {
    const own = did.indexOf('did:key:') === 0
      ? TAILS.concat(['#' + did.slice(8)]) : TAILS;
    for (const tail of own) {
      for (const accept of TYPES) {
        asks.length = 0;
        const answer = await resolver.dereference(did + tail,
                                                  { accept: accept }, {});
        dereferenced.push({ url: did + tail, accept: accept || null,
                            answer: answer, asked: asks[0] || null });
      }
    }
  }
  return { own: OWN, ownDocument: ownDocument, hosted: HOSTED,
           resolved: resolved, dereferenced: dereferenced };
}

async function didVectors(ROOT) {
  const di = require(path.join(ROOT, 'oid4vc/vc_data_integrity'));
  const vcDid = require(path.join(ROOT, 'oid4vc/vc_did'));
  const configs = require(path.join(ROOT, 'oid4vc/vc_configs'));
  const keys = [keyPair('ec', { namedCurve: 'P-256' }),
                keyPair('ec', { namedCurve: 'P-384' }), keyPair('ed25519')];
  const named = new vcDid.VcDid(Object.assign(vcDid.VcDid.defaultDeps(), {
    baseUrlOf: function (req) { return req.base; } }));
  const clock = Date.now;
  Date.now = function () { return NOW * 1000; };
  try {
    return {
      identifiers: identifierVectors(di, keys),
      names: BASES.map(function (base) {
        return { base: base, did: named.stsDid(requestAt(base)),
                 parts: named.didWebPartsOf(base),
                 path: named.didHasPath(requestAt(base)),
                 application: named.applicationDid(base, "a'b/c") };
      }),
      issuers: configs.vciConfigIds().concat(['', 'x']).map(function (id) {
        return { id: id, did: named.issuerDidFor(id,
                                       requestAt('https://sts.example.com')) };
      }),
      applications: await applicationVectors(ROOT, named, keys),
      documents: await documentVectors(ROOT, vcDid.VcDid, keys),
      resolver: await resolverVectors(ROOT, di, keys)
    };
  } finally {
    Date.now = clock;
  }
}

async function build(ROOT) {
  const codec = require(path.join(ROOT, 'oid4vc/vc_status_codec'));
  return {
    algorithms: algorithmVectors(ROOT),
    cbor: cborVectors(codec),
    lists: listVectors(codec),
    cose: coseVectors(ROOT, codec),
    references: referenceVectors(codec),
    model: modelVectors(ROOT),
    dids: await didVectors(ROOT),
    formats: await formats.build(ROOT, function (settings, keys, fn) {
      return under(ROOT, settings, fn, keys);
    }),
    issuing: await issuing.build(ROOT, function (settings, keys, fn) {
      return under(ROOT, settings, fn, keys);
    }),
    presenting: await presenting.build(ROOT, function (settings, keys, fn) {
      return under(ROOT, settings, fn, keys);
    })
  };
}

module.exports = { build: build };
