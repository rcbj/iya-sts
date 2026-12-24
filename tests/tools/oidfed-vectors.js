// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/oidfed-vectors.js
//
// ---------------------------------------------------------------------------
// OPENID FEDERATION'S DOCUMENTS, AS NODE ANSWERS THEM (#444): the vectors
// `rust/crates/sts-oidfed/tests/oidfed_vectors.rs` reads, run by
// `crypto-vectors.js` (`oidfed-node.json`).
//
//   policy      every operator over every kind of value: its own check, the
//               combinations, two policies merged, and the merged one
//               applied, by hand and drawn by a seeded generator;
//   shapes      Entity Identifiers, URLs, hosts, constraints, metadata, JWK
//               Sets, Trust Mark lists and times;
//   statements  signed JWTs read, verified and their claims validated;
//   chains      Trust Chains presented, and resolved over a network of
//               documents, whole and malformed;
//   marks       Trust Marks and their delegations;
//   keys        the key table's steps;
//   pages       the page pointers.
//
// `oidfed-entity-vectors.js` asks a whole realm. A builder is a tool, not
// service code, and logs nothing.
// ---------------------------------------------------------------------------

const path = require('path');
const nodeCrypto = require('crypto');

const NOW = 1796126400;
const TYP = 'entity-statement+jwt';
const WELL_KNOWN = '/.well-known/openid-federation';

function clone(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

function b64(value) {
  return Buffer.from(typeof value === 'string' ? value
                                               : JSON.stringify(value))
    .toString('base64url');
}

// A seeded generator, so that two runs draw the same cases.
function dice(seed) {
  let state = seed;
  const next = function (n) {
    state = (Math.imul(state, 1103515245) + 12345) & 0x7fffffff;
    return (state >>> 8) % n;
  };
  return { next: next, of: function (list) {
    return list[next(list.length)];
  } };
}

// A Federation Entity Key: Ed25519, whose signatures are the same bytes
// wherever they are made, or ES256.
function entityKey(stsCrypto, alg) {
  const pair = alg === 'ES256'
    ? nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
    : nodeCrypto.generateKeyPairSync('ed25519');
  const jwk = pair.publicKey.export({ format: 'jwk' });
  jwk.kid = stsCrypto.jwkThumbprint(jwk);
  return { alg: alg || 'EdDSA', kid: jwk.kid, key: pair.privateKey, jwk: jwk,
           jwks: { keys: [jwk] },
           pem: pair.privateKey.export({ format: 'pem', type: 'pkcs8' }) };
}

// A compact JWS with whatever header and payload a case needs.
function forged(key, header, payload) {
  const input = b64(Object.assign({ typ: TYP, alg: key.alg, kid: key.kid },
                                  header)) + '.' + b64(payload);
  const signature = key.alg === 'ES256'
    ? nodeCrypto.sign('sha256', Buffer.from(input),
                      { key: key.key, dsaEncoding: 'ieee-p1363' })
    : nodeCrypto.sign(null, Buffer.from(input), key.key);
  return input + '.' + signature.toString('base64url');
}

// ---------------------------------------------------------------------------
// The metadata policy
// ---------------------------------------------------------------------------
const OPS = ['value', 'add', 'default', 'one_of', 'subset_of', 'superset_of',
             'essential'];
const VALUES = [null, true, false, 0, 1, 1.5, '', 'a', 'b', 'a b', [], ['a'],
                ['a', 'b'], ['b', 'c'], ['a', 'a'], [1, 'a'], [null], [['a']],
                [{ x: 1, y: [2] }, 'a'], {}, { x: 1 }, 'a b c', ['c'], '  a '];
const PARAMS = ['scope', 'grant_types', 'client_name', 'contacts'];

function policyVectors(MetadataPolicy) {
  const judged = function (type, metadata, policies, critical) {
    const statements = policies.map(function (one, i) {
      return { iss: 'https://s' + i + '.test', sub: 'https://x' + i + '.test',
               metadata_policy: one,
               metadata_policy_crit: critical };
    });
    const each = policies.map(function (one) {
      return MetadataPolicy.validate(clone(one), critical || []);
    });
    const merged = MetadataPolicy.resolve(clone(statements));
    const applied = merged.ok
      ? MetadataPolicy.apply(clone(metadata), merged.policy) : null;
    return clone({ metadata: metadata, policies: policies,
                   critical: critical || [], statements: statements,
                   each: each, merged: merged, applied: applied });
  };
  const values = [];
  OPS.concat(['regexp']).forEach(function (op) {
    VALUES.forEach(function (v) {
      values.push({ op: op, value: v,
                    problem: MetadataPolicy.operatorValueProblem(op, v) });
    });
  });
  const merges = [];
  OPS.forEach(function (op) {
    VALUES.forEach(function (a) {
      VALUES.forEach(function (b) {
        if (MetadataPolicy.operatorValueProblem(op, a) ||
            MetadataPolicy.operatorValueProblem(op, b)) {
          return;
        }
        merges.push(clone({ op: op, a: a, b: b,
          out: MetadataPolicy.mergeOperator(op, clone(a), clone(b)) }));
      });
    });
  });
  const d = dice(20261222);
  const drawnOps = function () {
    const out = {};
    const n = 1 + d.next(3);
    for (let i = 0; i < n; i++) {
      const op = d.of(OPS);
      let value = d.of(VALUES);
      // Mostly a value the operator takes, so that most cases get further.
      for (let j = 0; j < 12 && d.next(20) > 0 &&
           MetadataPolicy.operatorValueProblem(op, value); j++) {
        value = d.of(VALUES);
      }
      out[op] = value;
    }
    return out;
  };
  const drawn = [];
  for (let i = 0; i < 4000; i++) {
    const metadata = { openid_relying_party: {} };
    PARAMS.forEach(function (name) {
      if (d.next(2)) {
        const value = d.of(VALUES);
        if (value !== null) {
          metadata.openid_relying_party[name] = value;
        }
      }
    });
    const policies = [];
    const n = 1 + d.next(3);
    for (let j = 0; j < n; j++) {
      const params = {};
      params[d.of(PARAMS)] = drawnOps();
      if (d.next(3) === 0) {
        params[d.of(PARAMS)] = drawnOps();
      }
      policies.push(d.next(12) === 0 ? { oauth_client: params }
                                     : { openid_relying_party: params });
    }
    drawn.push(judged('openid_relying_party', metadata, policies));
  }
  const rp = function (params) {
    return { openid_relying_party: params };
  };
  const written = [
    [rp({ scope: 'a b' }), [null]], [rp({ scope: 'a' }), ['x']],
    [rp({ scope: 'a' }), [[]]], [rp({}), [{ openid_relying_party: null }]],
    [rp({}), [{ openid_relying_party: [] }]],
    [rp({}), [rp({ scope: null })]], [rp({}), [rp({ scope: [] })]],
    [rp({}), [rp({ scope: {} })]],
    [rp({ a: 'x' }), [rp({ a: { regexp: 'x' } })]],
    [rp({ a: 'x' }), [rp({ a: { regexp: 'x' } })], ['regexp']],
    [rp({ a: 'x' }), [rp({ a: { regexp: 'x' } })], ['other']],
    [rp({ 'client_name#en': 'x' }),
     [rp({ 'client_name#en': { value: 'y' }, client_name: { default: 'z' } }),
      rp({ client_name: { essential: true } })]],
    [{}, [rp({ scope: { value: 'a' } })]],
    [rp({ scope: 'openid  email' }),
     [rp({ scope: { subset_of: ['openid', 'phone'] } })]],
    [rp({ contacts: 'one' }), [rp({ contacts: { add: ['two'] } })]],
    [rp({ jwks: { keys: [{ kid: 'b', kty: 'EC' }] } }),
     [rp({ jwks: { value: { keys: [{ kty: 'EC', kid: 'b' }] } } }),
      rp({ jwks: { value: { keys: [{ kid: 'b', kty: 'EC' }] } } })]],
    [rp({ 'grüße': 'é', '日本': '本' }),
     [rp({ 'grüße': { one_of: ['é'] }, '日本': { one_of: ['x'] } })]]
  ].map(function (one) {
    return judged('openid_relying_party', one[0], one[1], one[2]);
  });
  const overlaid = [[{ a: { x: 1, y: 2 } }, { a: { x: 3 } }],
                    [{ a: { x: 1 } }, { b: { x: 3 } }],
                    [{ a: { x: 1 } }, { a: { z: { q: 1 } }, b: {} }],
                    [{}, {}]].map(function (one) {
    return { metadata: one[0], superior: one[1],
             out: clone(MetadataPolicy.overlay(clone(one[0]),
                                               clone(one[1]))) };
  });
  return { values: values, merges: merges, drawn: drawn, written: written,
           overlaid: overlaid };
}

// ---------------------------------------------------------------------------
// The shapes
// ---------------------------------------------------------------------------
function shapeVectors(EntityStatement, MetadataPolicy) {
  const names = ['https://a.test', 'https://a.test/', 'https://a.test/x/',
    'http://a.test', 'https://a.test?x=1', 'https://a.test#f',
    'https://u@a.test', 'https://u:p@a.test', 'https://', 'https://a.test:8443',
    'https://[::1]/x', 'https://A.TEST/X', '', ' https://a.test', 'a.test',
    'https://a.test/?', 'https://a.test/#', 'https://a.test/x y',
    'https://例え.test', 'https://1.2.3.4/a', 'HTTPS://a.test',
    'https:/a.test', 'https:a.test', 'https://a.test\\x', 'javascript:x',
    'https://a_b.test/', 'https://a.test/%zz', 'https://a.test:99999/'];
  const jwk = { kty: 'OKP', crv: 'Ed25519', x: 'AA', kid: 'k1' };
  const sets = [undefined, null, {}, { keys: [] }, { keys: 'x' },
    { keys: [jwk] }, { keys: [jwk, jwk] }, { keys: [null] },
    { keys: [{ kid: 'a' }] }, { keys: [{ kty: 'EC' }] },
    { keys: [{ kty: 'EC', kid: '' }] }, { keys: [{ kty: 'EC', kid: 1 }] },
    { keys: [Object.assign({ d: 'x' }, jwk)] },
    { keys: [Object.assign({ p: 'x' }, jwk)] },
    { keys: [Object.assign({ priv: 'x' }, jwk)] },
    { keys: [{ kty: 'oct', k: 'x', kid: 'a' }] },
    { keys: [jwk, Object.assign({}, jwk, { kid: 'k2' })] }, [], 'x', 1];
  const constraints = [{}, null, [], 'x', { max_path_length: 0 },
    { max_path_length: 2 }, { max_path_length: -1 }, { max_path_length: 1.5 },
    { max_path_length: '1' }, { max_path_length: null },
    { naming_constraints: {} }, { naming_constraints: [] },
    { naming_constraints: { permitted: [] } },
    { naming_constraints: { permitted: ['.a.test', 'b.test'] } },
    { naming_constraints: { excluded: 'a' } },
    { naming_constraints: { excluded: [1] } },
    { naming_constraints: { excluded: [''] } },
    { allowed_entity_types: [] }, { allowed_entity_types: 'x' },
    { allowed_entity_types: ['openid_provider'] },
    { allowed_entity_types: ['federation_entity'] },
    { allowed_entity_types: [1] }, { other: 1 }];
  const metadatas = [{}, null, [], 'x', { a: 1 }, { a: null }, { a: [] },
    { a: { b: null } }, { a: { b: 1 } }, { federation_entity: {} },
    { federation_entity: { federation_fetch_endpoint: 'https://a.test/f' } },
    { federation_entity: { federation_fetch_endpoint: 'http://a.test/f' } },
    { federation_entity: { federation_list_endpoint: 'https://a.test/f#x' } },
    { federation_entity: { federation_resolve_endpoint: 1 } },
    { federation_entity: { federation_x_endpoint: 'x' } },
    { federation_entity: { federation_list_endpoint: 'https://a.test/?a=1' } },
    { openid_provider: { a: { b: null } } }];
  const mark = { trust_mark_type: 'https://t', trust_mark: 'a.b.c' };
  const marks = [[], null, {}, 'x', [mark], [mark, mark], [null], [{}],
    [{ trust_mark_type: 'x' }], [{ trust_mark: 'x' }],
    [{ trust_mark_type: 1, trust_mark: 'x' }],
    [{ trust_mark_type: 'https://t', trust_mark: '' }],
    [{ trust_mark_type: 'https://u',
       trust_mark: b64({ typ: 'trust-mark+jwt' }) + '.' +
                   b64({ trust_mark_type: 'https://t' }) + '.AA' }],
    [{ trust_mark_type: 'https://t',
       trust_mark: b64({ typ: 'trust-mark+jwt' }) + '.' +
                   b64({ trust_mark_type: 'https://t' }) + '.AA' }]];
  const times = [];
  [undefined, null, 'x', NOW, NOW + 0.5, NOW - 5, NOW + 5, NOW + 61, -1, 0,
   1e20, 8.64e12, 8.65e12, '1'].forEach(function (iat) {
    [undefined, NOW + 100, NOW, NOW - 5, NOW - 60, NOW - 61, 'x', null, 1e20,
     8.64e12].forEach(function (exp) {
      [0, 60].forEach(function (skew) {
        [false, true].forEach(function (optional) {
          const claims = { iat: iat, exp: exp };
          times.push({ claims: clone(claims), skew: skew, optional: optional,
                       problem: EntityStatement.timeProblem(claims, NOW, skew,
                                                            optional) });
        });
      });
    });
  });
  const hosts = [];
  ['a.test', 'x.a.test', 'A.Test', 'a.test.', '', '::1'].forEach(
    function (host) {
      ['a.test', '.a.test', 'A.TEST', '.test', '', '.', 'x.a.test', '::1']
        .forEach(function (constraint) {
          hosts.push([host, constraint,
                      MetadataPolicy.hostMatches(host, constraint)]);
        });
    });
  const pathed = [];
  const link = function (iss, sub, more) {
    return Object.assign({ iss: iss, sub: sub }, more);
  };
  const L = 'https://leaf.a.test';
  const I = 'https://int.b.test';
  const T = 'https://ta.c.test';
  [{}, { max_path_length: 0 }, { max_path_length: 1 },
   { naming_constraints: { permitted: ['.a.test'] } },
   { naming_constraints: { permitted: ['.a.test', '.b.test'] } },
   { naming_constraints: { excluded: ['leaf.a.test'] } },
   { naming_constraints: { excluded: ['.b.test'], permitted: ['.b.test'] } },
   { naming_constraints: { permitted: [] } },
   { allowed_entity_types: ['openid_relying_party'] },
   { allowed_entity_types: [] }].forEach(function (one) {
    [0, 1, 2].forEach(function (at) {
      const chain = [
        link(L, L, { metadata: { openid_relying_party: { a: 1 },
                                 openid_provider: { b: 2 },
                                 federation_entity: { c: 3 } } }),
        link(I, L, at === 0 ? { constraints: one } : {}),
        link(T, I, at === 1 ? { constraints: one } : {}),
        link(T, T, at === 2 ? { constraints: one } : {})];
      pathed.push(clone({ chain: chain,
        out: MetadataPolicy.checkConstraints(chain),
        resolved: MetadataPolicy.resolvedMetadata(clone(chain)) }));
    });
  });
  return {
    names: names.map(function (one) {
      return { name: one, entity: EntityStatement.isEntityId(one),
               endpoint: EntityStatement.isEndpointUrl(one),
               host: MetadataPolicy.hostOf(one),
               configuration: EntityStatement.isEntityId(one)
                 ? EntityStatement.configurationUrlOf(one) : null };
    }),
    jwks: sets.map(function (one) {
      return { set: one, problem: EntityStatement.jwksProblem(one) };
    }),
    constraints: constraints.map(function (one) {
      return { value: one, problem: MetadataPolicy.constraintsProblem(one) };
    }),
    metadata: metadatas.map(function (one) {
      return { value: one, problem: EntityStatement.metadataProblem(one) };
    }),
    marks: marks.map(function (one) {
      return { value: one, problem: EntityStatement.trustMarksProblem(one) };
    }),
    times: times, hosts: hosts, pathed: pathed
  };
}

// ---------------------------------------------------------------------------
// The statements
// ---------------------------------------------------------------------------
function statementVectors(EntityStatement, stsCrypto) {
  const key = entityKey(stsCrypto);
  const ec = entityKey(stsCrypto, 'ES256');
  const rsa = nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsaJwk = Object.assign(rsa.publicKey.export({ format: 'jwk' }),
                               { kid: 'rsa' });
  const A = 'https://a.test';
  const B = 'https://b.test';
  const base = function (more) {
    return Object.assign({ iss: A, sub: A, iat: NOW - 10, exp: NOW + 600,
                           jwks: key.jwks }, more);
  };
  const about = function (more) {
    return base(Object.assign({ sub: B }, more));
  };
  const good = forged(key, {}, base());
  const read = [];
  const verified = function (jwt, jwks, typ) {
    read.push({ jwt: jwt, jwks: jwks, typ: typ || TYP,
                decoded: clone(EntityStatement.decode(jwt)),
                verified: clone(EntityStatement.verify(jwt, jwks,
                                                       typ || TYP)) });
  };
  verified(good, key.jwks);
  verified(forged(ec, {}, base()), ec.jwks);
  verified(good, ec.jwks);
  verified(good, key.jwks, 'trust-mark+jwt');
  verified(good, undefined);
  verified(good, {});
  verified(good, { keys: 'x' });
  verified(good, { keys: [key.jwk, key.jwk] });
  verified(good, { keys: [null, key.jwk] });
  verified(good, { keys: [Object.assign({}, ec.jwk, { kid: key.kid })] });
  verified(good, { keys: [Object.assign({}, key.jwk, { use: 'enc' })] });
  verified(good, { keys: [Object.assign({}, key.jwk,
                                        { key_ops: ['sign'] })] });
  verified(good, { keys: [Object.assign({}, key.jwk, { alg: 'ES256' })] });
  [{ typ: undefined }, { typ: 'JWT' }, { typ: 1 }, { alg: 'none' },
   { alg: 'HS256' }, { alg: undefined }, { alg: 'ES256' }, { alg: 1 },
   { kid: undefined }, { kid: '' }, { kid: 1 }, { kid: 'other' },
   { crit: ['x'], x: 1 }, { crit: [] }, { b64: false, crit: ['b64'] }
  ].forEach(function (header) {
    verified(forged(key, header, base()), key.jwks);
  });
  const parts = good.split('.');
  ['', 'x', '..', 'a.b', 'a.b.c', 'a.b.c.d', parts[0] + '.' + parts[1] + '.',
   parts[0] + '.' + parts[1], '.' + parts[1] + '.' + parts[2],
   good + '.x', good + 'A', good.slice(0, -4), ' ' + good,
   b64([]) + '.' + b64({}) + '.AA', b64({}) + '.' + b64([]) + '.AA',
   b64({}) + '.' + b64('null') + '.AA', b64('{') + '.' + b64({}) + '.AA',
   b64({}) + '.' + b64('{"a":1}{') + '.AA',
   parts[0] + '.' + b64(base({ iss: B })) + '.' + parts[2]
  ].forEach(function (jwt) {
    verified(jwt, key.jwks);
  });
  const claims = [];
  const checked = function (one, options) {
    const o = Object.assign({ nowSec: NOW, skewSec: 60 }, options);
    claims.push({ claims: clone(one), options: clone(o),
                  out: clone(EntityStatement.validateClaims(clone(one), o)) });
  };
  [base(), about(), base({ iss: undefined }), base({ iss: 'x' }),
   base({ sub: undefined }), base({ sub: 'http://a.test' }),
   base({ iat: undefined }), base({ iat: NOW + 61 }), base({ exp: NOW - 61 }),
   base({ exp: undefined }), base({ jwks: undefined }),
   base({ jwks: { keys: [] } }), about({ jwks: undefined }),
   base({ metadata: {} }), base({ metadata: null }), base({ metadata: [] }),
   base({ metadata: { a: { b: null } } }),
   base({ metadata: { federation_entity: { x: 1 } } }),
   about({ metadata: { a: { b: 1 } } }),
   base({ authority_hints: [B] }), base({ authority_hints: [] }),
   base({ authority_hints: 'x' }), base({ authority_hints: ['x'] }),
   base({ authority_hints: [B, B] }), base({ authority_hints: null }),
   base({ trust_anchor_hints: [B] }), base({ trust_anchor_hints: [] }),
   base({ trust_anchor_hints: [1] }),
   about({ authority_hints: [B] }), about({ trust_anchor_hints: [B] }),
   base({ metadata_policy: {} }), base({ constraints: {} }),
   base({ metadata_policy_crit: ['x'] }), base({ source_endpoint: B }),
   about({ metadata_policy: {} }), about({ metadata_policy: null }),
   about({ metadata_policy: { a: { b: { value: 1 } } } }),
   about({ metadata_policy: { a: { b: { nope: 1 } } } }),
   about({ metadata_policy: { a: { b: { nope: 1 } } },
           metadata_policy_crit: ['nope'] }),
   about({ metadata_policy_crit: [] }), about({ metadata_policy_crit: 'x' }),
   about({ metadata_policy_crit: ['value'] }),
   about({ constraints: { max_path_length: 1 } }),
   about({ constraints: { max_path_length: -1 } }),
   about({ source_endpoint: 'https://a.test/fetch' }),
   about({ source_endpoint: 'x' }), about({ source_endpoint: 1 }),
   base({ trust_marks: [] }), base({ trust_marks: [{}] }),
   base({ trust_marks: [{ trust_mark_type: 'https://t',
                          trust_mark: 'x' }] }),
   about({ trust_marks: [] }),
   base({ trust_mark_issuers: {} }), base({ trust_mark_issuers: [] }),
   base({ trust_mark_issuers: { t: [] } }),
   base({ trust_mark_issuers: { t: [B] } }),
   base({ trust_mark_issuers: { t: 'x' } }),
   base({ trust_mark_issuers: { t: ['x'] } }),
   about({ trust_mark_issuers: {} }),
   base({ trust_mark_owners: { t: { sub: B, jwks: key.jwks } } }),
   base({ trust_mark_owners: { t: { sub: 'x', jwks: key.jwks } } }),
   base({ trust_mark_owners: { t: { sub: B } } }),
   base({ trust_mark_owners: { t: null } }),
   base({ trust_mark_owners: null }), about({ trust_mark_owners: {} }),
   base({ crit: ['x'], x: 1 }), base({ crit: ['y'], y: 1 }),
   base({ crit: ['y'] }), base({ crit: [] }), base({ crit: 'y' }),
   base({ crit: ['iss'] }), base({ crit: [1] }),
   base({ aud: B }), base({ aud: [B] }), base({ aud: [B, A] }),
   base({ trust_anchor: B }), base({ other: null }), base({ jti: 'x' })
  ].forEach(function (one) {
    checked(one);
    checked(one, { audience: B, understood: ['y'] });
  });
  return { rsa: rsaJwk, read: read, claims: claims,
           signed: signedVectors(EntityStatement, key, base()) };
}

function signedVectors(EntityStatement, key, claims) {
  return ['entity-statement+jwt', 'jwk-set+jwt'].map(function (typ) {
    return { claims: claims, typ: typ, pem: key.pem, kid: key.kid,
             jwt: EntityStatement.sign(claims, typ, key) };
  });
}

// ---------------------------------------------------------------------------
// The chains
// ---------------------------------------------------------------------------
// A federation of documents: `ta` over `mid` over `leaf`, with `other` a
// second anchor and `alt` a second superior of the leaf. `twist` changes the
// claims before they are signed; `lies` the answers after.
function network(stsCrypto, keys, twist, lies) {
  const id = {};
  Object.keys(keys).forEach(function (name) {
    id[name] = 'https://' + name + '.test';
  });
  const docs = {};
  const claims = {};
  const own = function (name, hints, more) {
    claims[name] = Object.assign({ iss: id[name], sub: id[name],
      iat: NOW - 10, exp: NOW + 3600, jwks: keys[name].jwks,
      authority_hints: hints, metadata: { federation_entity: {
        federation_fetch_endpoint: id[name] + '/fetch',
        federation_list_endpoint: id[name] + '/list' } } }, more);
    if (!hints) {
      delete claims[name].authority_hints;
    }
  };
  const vouch = function (upper, lower, more) {
    claims[upper + '>' + lower] = Object.assign({ iss: id[upper],
      sub: id[lower], iat: NOW - 10, exp: NOW + 1800,
      jwks: keys[lower].jwks,
      source_endpoint: id[upper] + '/fetch' }, more);
  };
  own('leaf', [id.mid], { metadata: { openid_relying_party: {
    client_name: 'Leaf', redirect_uris: ['https://leaf.test/cb'],
    contacts: ['ops@leaf.test'], scope: 'openid email profile' } } });
  own('mid', [id.ta]);
  own('alt', [id.other]);
  own('ta', null);
  own('other', null);
  vouch('mid', 'leaf', { metadata_policy: { openid_relying_party: {
    contacts: { add: ['ops@mid.test'] } } } });
  vouch('ta', 'mid', { metadata_policy: { openid_relying_party: {
    scope: { subset_of: ['openid', 'email'] } } } });
  vouch('alt', 'leaf');
  vouch('other', 'alt');
  if (twist) {
    twist(claims, id, keys);
  }
  Object.keys(claims).forEach(function (name) {
    const signerName = name.split('>')[0];
    const signer = claims[name].signedBy ? keys[claims[name].signedBy]
                                         : keys[signerName];
    const header = claims[name].header || {};
    const body = Object.assign({}, claims[name]);
    delete body.signedBy;
    delete body.header;
    const jwt = forged(signer, header, body);
    const url = name.indexOf('>') < 0
      ? id[name] + WELL_KNOWN
      : id[signerName] + '/fetch?sub=' +
        encodeURIComponent(id[name.split('>')[1]]);
    docs[url] = { ok: true, status: 200, body: jwt,
                  contentType: 'application/' + TYP, why: '' };
  });
  if (lies) {
    lies(docs, id);
  }
  return { docs: docs, id: id };
}

function resolver(TrustChain, docs, limits, dialled) {
  return new TrustChain({
    log: { debug: function () {}, info: function () {},
           warn: function () {}, error: function () {} },
    nowSec: function () {
      return NOW;
    },
    skewSec: function () {
      return 60;
    },
    limits: function () {
      return limits;
    },
    local: function () {
      return null;
    },
    fetch: async function (url) {
      dialled.push(url);
      return docs[url] || { ok: true, status: 404, body: '',
                            contentType: 'text/plain', why: '' };
    }
  });
}

const LIMITS = { maxHints: 5, maxDepth: 5, maxFetches: 40 };

function twists() {
  const each = {};
  const claim = function (label, name, more) {
    each[label] = function (claims) {
      Object.keys(more).forEach(function (member) {
        if (more[member] === undefined) {
          delete claims[name][member];
        } else {
          claims[name][member] = more[member];
        }
      });
    };
  };
  claim('expired configuration', 'leaf', { exp: NOW - 100 });
  claim('expired inside the leeway', 'leaf', { exp: NOW - 30 });
  claim('expired statement', 'mid>leaf', { exp: NOW - 100 });
  claim('expired anchor', 'ta', { exp: NOW - 100 });
  claim('issued in the future', 'mid', { iat: NOW + 100 });
  claim('no exp', 'mid>leaf', { exp: undefined });
  claim('the least exp is the anchor', 'ta', { exp: NOW + 5 });
  claim('a configuration about another', 'leaf', { sub: 'https://mid.test' });
  claim('a configuration by another', 'leaf', { iss: 'https://mid.test' });
  claim('a statement about another', 'mid>leaf', { sub: 'https://ta.test' });
  claim('a statement by another', 'mid>leaf', { iss: 'https://ta.test' });
  claim('no hints', 'leaf', { authority_hints: undefined });
  claim('a hint nobody answers', 'leaf',
        { authority_hints: ['https://nobody.test'] });
  claim('a hint nobody answers beside a good one', 'leaf',
        { authority_hints: ['https://nobody.test', 'https://mid.test'] });
  claim('itself its superior', 'leaf',
        { authority_hints: ['https://leaf.test'] });
  claim('two superiors', 'leaf',
        { authority_hints: ['https://alt.test', 'https://mid.test'] });
  claim('straight to the anchor too', 'leaf',
        { authority_hints: ['https://mid.test', 'https://ta.test'] });
  claim('too many hints', 'leaf', { authority_hints: [
    'https://n1.test', 'https://n2.test', 'https://n3.test',
    'https://n4.test', 'https://n5.test', 'https://mid.test'] });
  claim('a loop above', 'mid', { authority_hints: ['https://leaf.test'] });
  claim('a loop between superiors', 'mid',
        { authority_hints: ['https://alt.test', 'https://ta.test'] });
  claim('an anchor with superiors', 'ta',
        { authority_hints: ['https://other.test'] });
  claim('no fetch endpoint', 'mid', { metadata: { federation_entity: {} } });
  claim('a fetch endpoint in the clear', 'mid', { metadata: {
    federation_entity: { federation_fetch_endpoint: 'http://mid.test/f' } } });
  claim('a fetch endpoint with a query', 'mid', { metadata: {
    federation_entity: {
      federation_fetch_endpoint: 'https://mid.test/fetch?a=1&b=x%20y' } } });
  claim('signed by another', 'mid>leaf', { signedBy: 'other' });
  claim('a configuration signed by another', 'leaf', { signedBy: 'other' });
  claim('another type', 'mid>leaf', { header: { typ: 'JWT' } });
  claim('no kid', 'mid>leaf', { header: { kid: undefined } });
  claim('a symmetric algorithm', 'mid>leaf', { header: { alg: 'HS256' } });
  claim('other keys vouched for', 'mid>leaf',
        { jwks: { keys: [{ kty: 'OKP', crv: 'Ed25519', kid: 'x',
                           x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo'
        }] } });
  claim('no keys vouched for', 'mid>leaf', { jwks: undefined });
  claim('a policy nobody can meet', 'ta>mid', { metadata_policy: {
    openid_relying_party: { client_name: { one_of: ['Other'] } } } });
  claim('policies that do not merge', 'ta>mid', { metadata_policy: {
    openid_relying_party: { contacts: { subset_of: ['x'] } } } });
  claim('an operator nobody knows', 'ta>mid', { metadata_policy: {
    openid_relying_party: { contacts: { odd: ['x'] } } } });
  claim('an operator nobody knows, critical', 'ta>mid', { metadata_policy: {
    openid_relying_party: { contacts: { odd: ['x'] } } },
    metadata_policy_crit: ['odd'] });
  claim('metadata the superior sets', 'mid>leaf', { metadata: {
    openid_relying_party: { client_name: 'Said by mid', logo_uri: 'l' } } });
  claim('a path too long', 'ta>mid', { constraints: { max_path_length: 0 } });
  claim('a path long enough', 'ta>mid',
        { constraints: { max_path_length: 1 } });
  claim('a name not permitted', 'ta>mid', { constraints: {
    naming_constraints: { permitted: ['.example'] } } });
  claim('a name excluded', 'mid>leaf', { constraints: {
    naming_constraints: { excluded: ['leaf.test'] } } });
  claim('a type not allowed', 'mid>leaf', { constraints: {
    allowed_entity_types: ['openid_provider'] } });
  claim('a claim that must be understood', 'mid>leaf',
        { crit: ['odd'], odd: 1 });
  claim('a policy in a configuration', 'leaf', { metadata_policy: {} });
  claim('hints in a statement', 'mid>leaf',
        { authority_hints: ['https://ta.test'] });
  claim('metadata that is null', 'leaf', { metadata: null });
  claim('an audience', 'leaf', { aud: 'https://op.test' });
  return each;
}

function lies() {
  const at = function (name, change) {
    return function (docs, id) {
      const url = name.indexOf('>') < 0 ? id[name] + WELL_KNOWN
        : id[name.split('>')[0]] + '/fetch?sub=' +
          encodeURIComponent(id[name.split('>')[1]]);
      docs[url] = Object.assign({}, docs[url], change(docs[url]));
    };
  };
  const answer = function (more) {
    return function () {
      return more;
    };
  };
  return {
    'no answer': at('mid', answer({ ok: false, status: 0, body: '',
                                    why: 'it timed out' })),
    'too much': at('mid', answer({ ok: false, status: 200, body: '',
                                   why: 'it is over the size limit' })),
    'an error status': at('mid>leaf', answer({ status: 500 })),
    'another content type': at('mid', answer({
      contentType: 'application/json' })),
    'a parameter on the content type': at('mid', answer({
      contentType: 'Application/Entity-Statement+JWT; charset=utf-8' })),
    'no content type': at('mid', answer({ contentType: '' })),
    'not a JWT': at('mid>leaf', answer({ body: '<html>' })),
    'nothing': at('mid>leaf', answer({ body: '' })),
    'space around it': at('mid>leaf', function (doc) {
      return { body: '\r\n ' + doc.body + '\n' };
    }),
    'a changed byte': at('mid>leaf', function (doc) {
      return { body: doc.body.slice(0, -6) + 'AAAAAA' };
    }),
    'nothing for the anchor': at('ta', answer({ status: 404 })),
    'nothing for the subject': at('leaf', answer({ status: 404 }))
  };
}

async function chainVectors(TrustChain, stsCrypto) {
  const keys = {};
  ['leaf', 'mid', 'alt', 'ta', 'other'].forEach(function (name) {
    keys[name] = entityKey(stsCrypto, name === 'mid' ? 'ES256' : '');
  });
  const anchors = {
    ta: [{ entityId: 'https://ta.test', jwks: keys.ta.jwks }],
    both: [{ entityId: 'https://other.test', jwks: keys.other.jwks },
           { entityId: 'https://ta.test', jwks: keys.ta.jwks }],
    wrongKeys: [{ entityId: 'https://ta.test', jwks: keys.other.jwks }],
    mid: [{ entityId: 'https://mid.test', jwks: keys.mid.jwks }],
    leaf: [{ entityId: 'https://leaf.test', jwks: keys.leaf.jwks }],
    none: []
  };
  const resolved = [];
  const walk = async function (label, net, who, trusted, limits, options) {
    const dialled = [];
    const tc = resolver(TrustChain, net.docs, limits || LIMITS, dialled);
    const out = clone(await tc.resolve(who, anchors[trusted], options || {}));
    resolved.push({ label: label, docs: net.docs, subject: who,
                    anchors: anchors[trusted], limits: limits || LIMITS,
                    options: clone(options || {}), dialled: dialled,
                    out: out });
    return out;
  };
  const plain = network(stsCrypto, keys);
  const leaf = 'https://leaf.test';
  const whole = await walk('whole', plain, leaf, 'ta');
  for (const trusted of ['both', 'wrongKeys', 'mid', 'leaf', 'none']) {
    await walk('whole, anchors ' + trusted, plain, leaf, trusted);
  }
  for (const who of ['https://mid.test', 'https://ta.test',
                     'https://nobody.test', 'http://leaf.test', 'x']) {
    await walk('whole, about ' + who, plain, who, 'ta');
  }
  for (const limits of [
    { maxHints: 5, maxDepth: 2, maxFetches: 40 },
    { maxHints: 5, maxDepth: 3, maxFetches: 40 },
    { maxHints: 5, maxDepth: 4, maxFetches: 40 },
    { maxHints: 5, maxDepth: 5, maxFetches: 1 },
    { maxHints: 5, maxDepth: 5, maxFetches: 3 },
    { maxHints: 5, maxDepth: 5, maxFetches: 5 }]) {
    await walk('limits ' + JSON.stringify(limits), plain, leaf, 'ta', limits);
  }
  const all = twists();
  for (const label of Object.keys(all)) {
    const net = network(stsCrypto, keys, all[label]);
    await walk(label, net, leaf, 'ta');
    await walk(label + ', two anchors', net, leaf, 'both');
  }
  const wrong = lies();
  for (const label of Object.keys(wrong)) {
    await walk(label, network(stsCrypto, keys, null, wrong[label]), leaf,
               'ta');
  }
  const audienced = network(stsCrypto, keys, all['an audience']);
  const configuration = audienced.docs[leaf + WELL_KNOWN].body;
  for (const audience of ['https://op.test', 'https://no.test', undefined]) {
    await walk('given, audience ' + audience, audienced, leaf, 'ta', null,
               { configuration: configuration, audience: audience });
  }
  await walk('given about another', plain, 'https://mid.test', 'ta', null,
             { configuration: configuration, audience: 'https://op.test' });
  await walk('given nonsense', plain, leaf, 'ta', null,
             { configuration: 'x' });

  const presented = [];
  const show = function (label, jwts, trusted, options) {
    const tc = resolver(TrustChain, {}, LIMITS, []);
    presented.push({ label: label, jwts: clone(jwts),
                     anchors: anchors[trusted], options: options || {},
                     out: clone(tc.validate(jwts, anchors[trusted],
                                            options || {})) });
  };
  const j = whole.jwts;
  show('whole', j, 'ta');
  show('whole, both anchors', j, 'both');
  show('whole, no anchors', j, 'none');
  show('whole, other keys', j, 'wrongKeys');
  show('whole, an audience', j, 'ta', { audience: 'https://op.test' });
  show('the anchor left out', j.slice(0, -1), 'ta');
  show('the anchor left out, other keys', j.slice(0, -1), 'wrongKeys');
  show('the subject left out', j.slice(1), 'ta');
  show('a link left out', [j[0], j[2], j[3]], 'ta');
  show('turned round', j.slice().reverse(), 'ta');
  show('the subject alone', j.slice(0, 1), 'leaf');
  show('the subject alone, not an anchor', j.slice(0, 1), 'ta');
  show('the anchor alone', j.slice(3), 'ta');
  show('nothing', [], 'ta');
  show('an anchor in the middle', j, 'mid');
  show('one twice', [j[0], j[1], j[1], j[2], j[3]], 'ta');
  show('nonsense', [j[0], 'x', j[2]], 'ta');
  show('an empty one', [j[0], '', j[2]], 'ta');
  Object.keys(all).forEach(function (label) {
    const net = network(stsCrypto, keys, all[label]);
    const url = function (upper) {
      return 'https://' + upper + '.test/fetch?sub=';
    };
    show(label, [net.docs[leaf + WELL_KNOWN].body,
                 net.docs[url('mid') + encodeURIComponent(leaf)].body,
                 net.docs[url('ta') +
                          encodeURIComponent('https://mid.test')].body,
                 net.docs['https://ta.test' + WELL_KNOWN].body], 'ta');
  });
  return { resolved: resolved, presented: presented };
}

// ---------------------------------------------------------------------------
// The Trust Marks
// ---------------------------------------------------------------------------
function markVectors(TrustChain, stsCrypto) {
  const issuer = entityKey(stsCrypto);
  const owner = entityKey(stsCrypto, 'ES256');
  const T = 'https://marks.test/t';
  const I = 'https://issuer.test';
  const O = 'https://owner.test';
  const S = 'https://leaf.test';
  const tc = resolver(TrustChain, {}, LIMITS, []);
  const mark = function (more, header, key) {
    return forged(key || issuer, Object.assign({ typ: 'trust-mark+jwt' },
                                               header),
                  Object.assign({ iss: I, sub: S, trust_mark_type: T,
                                  iat: NOW - 10, exp: NOW + 600 }, more));
  };
  const delegation = function (more, header, key) {
    return forged(key || owner,
                  Object.assign({ typ: 'trust-mark-delegation+jwt' }, header),
                  Object.assign({ iss: O, sub: I, trust_mark_type: T,
                                  iat: NOW - 10 }, more));
  };
  const listed = { trust_mark_issuers: {} };
  listed.trust_mark_issuers[T] = [I];
  const open = { trust_mark_issuers: {} };
  open.trust_mark_issuers[T] = [];
  const others = { trust_mark_issuers: {} };
  others.trust_mark_issuers[T] = [O];
  const owned = clone(listed);
  owned.trust_mark_owners = {};
  owned.trust_mark_owners[T] = { sub: O, jwks: owner.jwks };
  const out = [];
  const judge = function (label, jwt, anchor, trusted) {
    out.push({ label: label, jwt: jwt, subject: S, anchor: anchor,
               jwks: issuer.jwks, trusted: trusted,
               out: clone(tc.validateTrustMark(jwt, S, anchor, issuer.jwks,
                                               trusted)) });
  };
  [['listed', listed], ['open', open], ['others', others], ['none', {}],
   ['owned', owned]].forEach(function (one) {
    [true, false].forEach(function (trusted) {
      judge('plain, ' + one[0], mark(), one[1], trusted);
      judge('delegated, ' + one[0], mark({ delegation: delegation() }),
            one[1], trusted);
    });
  });
  [{ sub: 'https://x.test' }, { iss: 'x' }, { iss: undefined },
   { trust_mark_type: undefined }, { trust_mark_type: 1 },
   { trust_mark_type: 'https://other' }, { exp: undefined },
   { exp: NOW - 61 }, { exp: NOW - 59 }, { exp: 'x' }, { iat: NOW + 61 },
   { iat: undefined }, { exp: 1e20 }].forEach(function (more) {
    judge(JSON.stringify(more), mark(more), listed, true);
  });
  judge('another type', mark({}, { typ: 'JWT' }), listed, true);
  judge('another key', mark({}, {}, owner), listed, true);
  judge('nonsense', 'x', listed, true);
  [{ sub: O }, { iss: I }, { trust_mark_type: 'x' }, { exp: NOW - 100 },
   { exp: NOW + 100 }, { iat: undefined }].forEach(function (more) {
    judge('a delegation, ' + JSON.stringify(more),
          mark({ delegation: delegation(more) }), owned, true);
  });
  judge('a delegation by another key',
        mark({ delegation: delegation({}, {}, issuer) }), owned, true);
  judge('a delegation of another type',
        mark({ delegation: delegation({}, { typ: 'JWT' }) }), owned, true);
  judge('a delegation that is none', mark({ delegation: 'x' }), owned, true);
  judge('a delegation that is no text', mark({ delegation: 1 }), owned, true);
  return out;
}

// ---------------------------------------------------------------------------
// The key table
// ---------------------------------------------------------------------------
async function keyVectors(ROOT) {
  const at = function (name) {
    return require(path.join(ROOT, name));
  };
  const Keys = at('oidfed/federation_keys').FederationKeys;
  const helpers = at('common/helpers');
  let rows = [];
  let now = NOW * 1000;
  let made = [];
  let told = [];
  const settings = { 'oidfed.signingAlg': 'EdDSA',
                     'oidfed.keyOverlapDays': 7,
                     'oidfed.keyRotationDays': 90 };
  const real = Keys.defaultDeps();
  const keys = new Keys(Object.assign({}, real, {
    config: { value: function (key) {
      return settings[key];
    } },
    keystore: { sealed: function () {
      return false;
    } },
    store: { keyRows: function () {
      return clone(rows);
    }, writeKeyRows: function (next) {
      rows = clone(next);
      return true;
    } },
    makeKey: async function (alg) {
      const key = await helpers.makeFederationKey(alg);
      made.push(key.publicJwk.kid);
      return key;
    },
    claims: function () {
      return { claim: async function () {
        return { ok: true };
      } };
    },
    audit: function () {
      return { record: function (row) {
        told.push(row);
      } };
    },
    events: function () {
      return { realmKeysChanged: function (realm, what) {
        told.push({ event: what });
      } };
    },
    signals: function () {
      return { keyChanged: async function (family, realm, change) {
        told.push(change);
      } };
    },
    now: function () {
      return now;
    }
  }));
  const steps = [];
  const step = async function (label, act) {
    const before = clone(rows);
    made = [];
    told = [];
    const out = await act();
    steps.push({ label: label, now: now, before: before, after: clone(rows),
                 made: made, told: clone(told), out: clone(out),
                 jwks: clone(keys.jwks()),
                 historical: clone(keys.historical()),
                 view: clone(keys.view()) });
  };
  const DAY = 86400000;
  const kidOf = function (state, i) {
    return (rows.filter(function (row) {
      return row.state === state;
    })[i || 0] || {}).kid;
  };
  await step('ensure', async function () {
    await keys.ensure();
    return null;
  });
  await step('scheduled', function () {
    return keys.scheduledStep();
  });
  await step('scheduled', function () {
    return keys.scheduledStep();
  });
  now += 89 * DAY;
  await step('scheduled', function () {
    return keys.scheduledStep();
  });
  now += 2 * DAY;
  await step('scheduled', function () {
    return keys.scheduledStep();
  });
  now += DAY;
  await step('rotate', function () {
    return keys.rotate({ reason: 'by hand' });
  });
  for (const one of [['nobody', 'compromised'], [kidOf('current'), 'x'],
                     [kidOf('next'), 'superseded'],
                     [kidOf('retired'), 'superseded'],
                     [kidOf('retired'), 'compromised'],
                     [kidOf('retired', 1), 'whatever']]) {
    now += 1000;
    await step('revoke ' + one.join(' '), async function () {
      return keys.revoke(one[0], one[1]);
    });
    steps[steps.length - 1].revoke = one;
  }
  now += 1500;
  await step('emergency', function () {
    return keys.rotate({ emergency: true, reason: 'emergency' });
  });
  now += 10 * DAY;
  await step('view', async function () {
    return null;
  });
  rows = [{ v: 2, kid: 'x', state: 'current' }, { v: 1, kid: 1 }, null, 'x',
          { v: '1', kid: 'y', state: 'retired', createdAt: 1000,
            retiredAt: 2000, publicJwk: { kid: 'y' } }];
  await step('strange rows', async function () {
    return null;
  });
  const alone = [];
  for (const alg of helpers.FEDERATION_KEY_ALGS ||
       ['ES256', 'ES384', 'ES512', 'EdDSA', 'ML-DSA-44', 'ML-DSA-65',
        'ML-DSA-87', 'ML-DSA-65-ES256', 'ML-DSA-87-ES384']) {
    let key = null;
    try {
      key = await helpers.makeFederationKey(alg);
    } catch (e) {
      alone.push({ alg: alg, refused: e.message });
      continue;
    }
    alone.push({ alg: alg, publicJwk: key.publicJwk,
                 privateText: keys.sealed(key.privateKey).privateKey });
  }
  return { steps: steps, alone: alone, settings: settings };
}

function pageVectors(PagePointer, clusterSecrets) {
  const items = ['https://a.test', 'https://b.test', 'https://b.test/x',
                 'https://c.test', 'https://é.test'];
  const out = [];
  const page = function (from, limit) {
    const got = clone(PagePointer.page(items, String, 'default', 'x', from,
                                       limit));
    out.push({ from: from === undefined ? null : from, limit: limit,
               out: got });
    return got;
  };
  let from;
  for (let i = 0; i < 6; i++) {
    from = page(from, 2).next;
    if (!from) {
      break;
    }
  }
  page('', 3);
  const p = PagePointer.encode('default', 'x', 'https://bb.test');
  [p, PagePointer.encode('default', 'x', 'https://zz.test'),
   PagePointer.encode('acme', 'x', 'https://b.test'),
   PagePointer.encode('default', 'y', 'https://b.test'), 'nonsense', '.',
   p + 'A', p.slice(0, -1), '.' + p, p.replace('.', '..'),
   'A'.repeat(4096) + p, ' ' + p].forEach(function (one) {
    page(one, 2);
  });
  return { secrets: clusterSecrets.texts('oidfed-page'), items: items,
           pages: out };
}

async function build(ROOT) {
  const at = function (name) {
    return require(path.join(ROOT, name));
  };
  const EntityStatement = at('oidfed/entity_statement');
  const MetadataPolicy = at('oidfed/metadata_policy');
  const TrustChain = at('oidfed/trust_chain');
  const stsCrypto = at('common/crypto');
  return {
    now: NOW,
    policy: policyVectors(MetadataPolicy),
    shapes: shapeVectors(EntityStatement, MetadataPolicy),
    statements: statementVectors(EntityStatement, stsCrypto),
    chains: await chainVectors(TrustChain, stsCrypto),
    marks: markVectors(TrustChain, stsCrypto),
    keys: await keyVectors(ROOT),
    pages: pageVectors(at('oidfed/page_pointer'),
                       at('cluster/cluster_secrets'))
  };
}

// The rest is for `oidfed-entity-vectors.js`, whose federation is made of
// the same keys and documents.
module.exports = { build: build, entityKey: entityKey, forged: forged,
                   clone: clone, WELL_KNOWN: WELL_KNOWN };
