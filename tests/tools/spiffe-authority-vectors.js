// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/spiffe-authority-vectors.js
//
// ---------------------------------------------------------------------------
// THE ISSUING AUTHORITY, AS NODE KEEPS IT: the `authority` part of
// `spiffe-node.json` (`spiffe-vectors.js`), read by
// `rust/crates/sts-spiffe/tests/authority_vectors.rs`.
//
// Node's own `SpiffeCa` establishes the authorities of four realms: `own`
// has a self-signed X.509 authority and has rotated both, `tree` is under
// the certificate authority, `leaving` is being removed, and the default
// realm is under the hierarchy too. Their rows are recorded whole, so Rust
// reads what Node stored and must answer as Node did: what the console
// draws, the bundle, each JWT-SVID validated, each bundle document taken or
// refused, and what a certificate minted from the same ask says.
//
// The file holds test private keys and is never committed.
//
// A builder is a tool, not service code, and logs nothing.
// ---------------------------------------------------------------------------

const path = require('path');
const nodeCrypto = require('crypto');

const FOREIGN = 'partner.example';
const REFUSED_X5C = 'cmVmdXNlZA==';
const REALMS = ['', 'own', 'tree', 'leaving'];

function b64(bytes) {
  return Buffer.from(bytes).toString('base64');
}

function url(value) {
  return Buffer.from(typeof value === 'string' ? value
    : JSON.stringify(value)).toString('base64url');
}

class Bench {
  constructor(ROOT) {
    this.at = function (name) {
      return require(path.join(ROOT, name));
    };
    this.config = this.at('common/config');
    this.realms = this.at('common/realms');
    this.pki = this.at('common/pki');
    this.keystore = this.at('common/keystore');
    this.x509 = this.at('common/crypto_impl/x509');
    this.jwt = require(path.join(ROOT, 'node_modules', 'jsonwebtoken'));
    const spiffe = this.at('spiffe/spiffe_ca');
    this.ca = new spiffe.SpiffeCa(spiffe.SpiffeCa.defaultDeps());
    this.values = {};
    this.stub();
  }

  // What the realms' settings, truststores and removal say, decided here and
  // recorded: they are the runtime's to answer, not the authority's.
  stub() {
    const self = this;
    const value = this.config.value;
    this.config.value = function (key) {
      const own = self.values[self.id(self.realms.currentId())] || {};
      return Object.prototype.hasOwnProperty.call(own, key)
        ? own[key] : value.apply(self.config, arguments);
    };
    this.at('common/truststores').trustsSpiffeDomain =
      function (useCase, domain) {
        return domain !== 'untrusted.example';
      };
    this.at('common/certificate_trust').fields =
      function (id, one) {
        return one === REFUSED_X5C
          ? { ok: false, code: '', why: 'it is refused' }
          : { ok: true, code: '', why: '' };
      };
    const refusal = this.realms.retiringRefusal;
    this.realms.retiringRefusal = function (id) {
      return id === 'leaving' ? { why: 'It is being removed.' }
        : refusal.apply(self.realms, arguments);
    };
  }

  id(realm) {
    return !realm || realm === this.realms.DEFAULT_ID ? '' : realm;
  }

  within(realm, fn) {
    const held = this.realms.get(realm || this.realms.DEFAULT_ID);
    return this.realms.run(held, fn);
  }

  make(id, values) {
    this.values[id] = values || {};
    const made = this.realms.create({ id: id, name: id, overrides:
      { 'spiffe.trustDomain': id + '.example.org' } });
    if (!made.ok) throw new Error(JSON.stringify(made));
  }

  settings(realm) {
    const self = this;
    return this.within(realm, function () {
      const out = {};
      ['enabled', 'trustDomain', 'x509KeyType', 'jwtKeyType', 'caTtl',
       'svidTtl', 'jwtSvidTtl', 'refreshHint', 'svidSubject', 'caSubject',
       'retainedAuthorities', 'maxFederatedBundles'].forEach(function (key) {
        out['spiffe.' + key] = self.config.value('spiffe.' + key);
      });
      return out;
    });
  }

  held(realm) {
    const ca = this.ca;
    // A private key may be a property that is not enumerable: read by name.
    const row = function (one) {
      return Object.assign({}, one, { privateKeyPem: one.privateKeyPem });
    };
    return { trustDomain: ca.builtTrustDomain(realm) || '',
             sequence: ca.sequenceNow(realm),
             x509: ca.x509List(realm).map(function (one) {
               return ca.packX509(row(one));
             }),
             jwt: ca.jwtList(realm).map(row) };
  }

  pkiRow(scope) {
    const row = this.keystore.pkiFor(scope);
    const tier = function (t) {
      return t && Object.assign({}, t, { privateKeyPem: t.privateKeyPem,
        altPrivateKeyPem: t.altPrivateKeyPem || null });
    };
    const out = Object.assign({}, row);
    ['root', 'intermediate'].forEach(function (name) {
      if (out[name]) out[name] = tier(out[name]);
    });
    if (out.issuing) {
      out.issuing = Object.fromEntries(Object.entries(out.issuing)
        .map(function (e) {
          return [e[0], tier(e[1])];
        }));
    }
    return out;
  }

  async outcome(fn) {
    try {
      return await fn();
    } catch (e) {
      return { error: e.message };
    }
  }
}

function keys() {
  const make = function (kind, options) {
    return nodeCrypto.generateKeyPairSync(kind, options);
  };
  return { p256: make('ec', { namedCurve: 'P-256' }),
           p384: make('ec', { namedCurve: 'P-384' }),
           p521: make('ec', { namedCurve: 'P-521' }),
           rsa: make('rsa', { modulusLength: 2048 }),
           weak: make('rsa', { modulusLength: 1024 }),
           ed: make('ed25519') };
}

function jwkOf(pair, more) {
  return Object.assign(pair.publicKey.export({ format: 'jwk' }),
                       { use: 'jwt-svid' }, more);
}

async function certificateOf(bench, pair, cn) {
  const made = await bench.x509.issueCertificate({
    subject: 'CN=' + cn, signatureAlg: 'sha256-ecdsa', profile: 'root-ca',
    subjectPublicKey: pair.publicKey.export({ type: 'spki', format: 'pem' }),
    issuerPrivateKey: pair.privateKey.export({ type: 'pkcs8',
                                               format: 'pem' }) });
  return b64(made.der);
}

function foreignDocument(pairs, x5c) {
  return { keys: [
    jwkOf(pairs.p256, { kid: 'p256' }), jwkOf(pairs.p384, { kid: 'p384' }),
    jwkOf(pairs.p521, { kid: 'p521' }), jwkOf(pairs.rsa, { kid: 'rsa' }),
    jwkOf(pairs.weak, { kid: 'weak' }), jwkOf(pairs.ed, { kid: 'ed' }),
    jwkOf(pairs.rsa, { kid: 'only512', alg: 'RS512' }),
    jwkOf(pairs.p256, { kid: 'hmac', alg: 'HS256' }),
    jwkOf(pairs.p256, { kid: 'x509', use: 'x509-svid', x5c: x5c }),
    jwkOf(pairs.p256, { kid: 'wit', use: 'wit-svid' }),
    { kty: 'oct', kid: 'oct', k: url('a shared secret of 32 octets....'),
      use: 'jwt-svid', alg: 'HS256' },
    { kty: 'EC', kid: 'broken', crv: 'P-256', x: 'AA', y: 'AA',
      use: 'jwt-svid' }
  ], spiffe_sequence: 7, spiffe_refresh_hint: 60 };
}

// Every JWT-SVID `validateJwtSvid()` is asked about, good and hostile.
function tokenCases(bench, pairs) {
  const now = Math.floor(Date.now() / 1000);
  const out = [];
  const add = function (name, realm, token, audience) {
    out.push({ name: name, realm: realm, token: token,
               audience: audience === undefined ? 'aud' : audience });
  };
  const sign = function (claims, key, alg, more) {
    return bench.jwt.sign(Object.assign({ aud: 'aud', exp: now + 600,
                                          iat: now }, claims),
                          key, Object.assign({ algorithm: alg }, more));
  };
  const own = bench.ca.jwtList('own');
  const good = { sub: 'spiffe://own.example.org/a' };
  const mine = function (claims, more) {
    return sign(Object.assign({}, good, claims), own[0].privateKeyPem,
                own[0].alg, Object.assign({ keyid: own[0].id }, more));
  };
  add('of its own', 'own', mine());
  add('with white space', 'own', ' ' + mine() + '\n', ' aud ');
  add('of a retired key', 'own', sign(good, own[1].privateKeyPem, own[1].alg,
                                      { keyid: own[1].id }));
  add('without a kid', 'own', sign(good, own[1].privateKeyPem, own[1].alg));
  add('of an unknown kid', 'own', mine({}, { keyid: 'x' }));
  add('of the other key\'s kid', 'own', mine({}, { keyid: own[1].id }));
  add('for another audience', 'own', mine({ aud: 'other' }));
  add('for several', 'own', mine({ aud: ['other', 'aud'] }));
  add('for a number', 'own', mine({ aud: [1, 'aud'] }));
  add('for nobody', 'own', mine({ aud: [] }));
  add('expired', 'own', mine({ exp: now - 100 }));
  add('not yet', 'own', mine({ nbf: now + 100 }));
  add('typed JOSE', 'own', mine({}, { header: { typ: 'JOSE' } }));
  add('with a critical header', 'own',
      mine({}, { header: { crit: ['exp'], exp: 1 } }));
  add('without a sub', 'own', mine({ sub: undefined }));
  ['', 'alice', 'https://own.example.org/a', 'spiffe://own.example.org/a/',
   'spiffe://OWN.example.org/a', 'spiffe://own.example.org',
   'spiffe://own.example.org/..'].forEach(function (sub) {
    add('of the subject ' + sub, 'own', mine({ sub: sub }));
  });
  add('of nobody known', 'own', mine({ sub: 'spiffe://nobody.example/a' }));
  add('of the tree realm, signed here', 'own',
      mine({ sub: 'spiffe://tree.example.org/a' }));
  add('of the partner, signed here', 'own',
      mine({ sub: 'spiffe://' + FOREIGN + '/a' }));
  const parts = mine().split('.');
  add('of a changed signature', 'own', parts[0] + '.' + parts[1] + '.' +
      parts[2].slice(0, -8) + 'AAAAAAAA');
  add('of a changed payload', 'own', parts[0] + '.' +
      url(Object.assign({ aud: 'aud', exp: now + 600 }, good, { a: 1 })) +
      '.' + parts[2]);
  add('of no signature', 'own', parts[0] + '.' + parts[1] + '.');
  add('of alg none', 'own', url({ alg: 'none', typ: 'JWT' }) + '.' + parts[1] +
      '.');
  const forged = url({ alg: 'HS256', kid: own[0].id }) + '.' + parts[1];
  add('an HMAC with the public key', 'own', forged + '.' +
      nodeCrypto.createHmac('sha256', own[0].publicKeyPem).update(forged)
        .digest('base64url'));
  add('padded', 'own', parts[0] + '=.' + parts[1] + '.' + parts[2]);
  ['', '  ', 'x', 'a.b', 'a.b.c', 'a.b.c.d', '..', url('[]') + '.' +
   url('[]') + '.x', url('{}') + '.' + url('null') + '.x',
   url('{}') + '.' + url('"a"') + '.x'].forEach(function (text) {
    add('the text "' + text + '"', 'own', text);
  });
  add('for no audience named', 'own', mine(), ' ');
  const there = { sub: 'spiffe://' + FOREIGN + '/a' };
  [['p256', 'ES256'], ['p384', 'ES384'], ['p521', 'ES512'], ['rsa', 'RS256'],
   ['rsa', 'RS384'], ['rsa', 'RS512'], ['rsa', 'PS256'], ['rsa', 'PS512']]
    .forEach(function (one) {
      add('the partner\'s ' + one.join(' '), 'own',
          sign(there, pairs[one[0]].privateKey, one[1], { keyid: one[0] }));
    });
  add('the partner\'s without a kid', 'own',
      sign(there, pairs.p384.privateKey, 'ES384'));
  add('the partner\'s RS256 where only RS512 is', 'own',
      sign(there, pairs.rsa.privateKey, 'RS256', { keyid: 'only512' }));
  add('the partner\'s RS512 where only it is', 'own',
      sign(there, pairs.rsa.privateKey, 'RS512', { keyid: 'only512' }));
  add('the partner\'s X.509 key', 'own',
      sign(there, pairs.p256.privateKey, 'ES256', { keyid: 'x509' }));
  add('the partner\'s broken key', 'own',
      sign(there, pairs.p256.privateKey, 'ES256', { keyid: 'broken' }));
  add('the partner\'s, expired', 'own',
      sign(Object.assign({}, there, { exp: now - 5 }),
           pairs.p256.privateKey, 'ES256', { keyid: 'p256' }));
  const claims = url(Object.assign({ aud: 'aud', exp: now + 600 }, there));
  const raw = function (head, signer) {
    const input = url(head) + '.' + claims;
    return input + '.' + signer(Buffer.from(input)).toString('base64url');
  };
  add('the partner\'s weak RSA', 'own', raw({ alg: 'RS256', kid: 'weak' },
    function (input) {
      return nodeCrypto.sign('sha256', input, pairs.weak.privateKey);
    }));
  add('the partner\'s Ed25519', 'own', raw({ alg: 'EdDSA', kid: 'ed' },
    function (input) {
      return nodeCrypto.sign(null, input, pairs.ed.privateKey);
    }));
  add('the partner\'s shared secret', 'own', raw({ alg: 'HS256', kid: 'oct' },
    function (input) {
      return nodeCrypto.createHmac('sha256',
        'a shared secret of 32 octets....').update(input).digest();
    }));
  add('an HMAC with the partner\'s key', 'own',
      raw({ alg: 'HS256', kid: 'hmac' }, function (input) {
        return nodeCrypto.createHmac('sha256', pairs.p256.publicKey
          .export({ type: 'spki', format: 'pem' })).update(input).digest();
      }));
  add('of a domain not trusted here', 'own',
      sign({ sub: 'spiffe://untrusted.example/a' }, pairs.p256.privateKey,
           'ES256', { keyid: 'p256' }));
  add('the partner\'s, in a realm not federated with it', 'tree',
      sign(there, pairs.p256.privateKey, 'ES256', { keyid: 'p256' }));
  add('of its own, in another realm', 'tree', mine());
  return out;
}

function documentCases(pairs, x5c) {
  const good = foreignDocument(pairs, x5c);
  const key = function (more) {
    return { keys: [Object.assign({ kty: 'EC', use: 'jwt-svid' }, more)] };
  };
  return [good, JSON.stringify(good), { keys: [] }, '{"keys":[]}', '{', '',
          'null', '[]', '"a"', '1', null, 1, true, [], {}, { keys: {} },
          { keys: null }, { keys: [null] }, { keys: ['a'] }, { keys: [[]] },
          key({}), key({ kty: '' }), key({ kty: 5 }), key({ use: '' }),
          key({ use: undefined }), key({ use: 'sig' }), key({ use: 5 }),
          key({ use: 'JWT-SVID' }), key({ use: 'wit-svid' }),
          key({ use: 'x509-svid' }), key({ use: 'x509-svid', x5c: [] }),
          key({ use: 'x509-svid', x5c: 'AA' }),
          key({ use: 'x509-svid', x5c: ['AA'] }),
          key({ use: 'x509-svid', x5c: ['AA', REFUSED_X5C] }),
          { keys: [key({}).keys[0], { kty: 'EC' }] }];
}

// Bundles given and taken away, one after another, in one realm.
function federationScript(bench) {
  const ca = bench.ca;
  const empty = { keys: [] };
  const rows = function () {
    return ca.federatedBundles('leaving').map(function (one) {
      return Object.assign({}, one, { createdAt: 0, updatedAt: 0 });
    });
  };
  const steps = [
    ['set', 'B.example', empty, {}],
    ['set', ' a.example ', empty, { bundleEndpointUrl: 'https://a/',
      bundleEndpointProfile: 'https_spiffe',
      endpointSpiffeId: 'spiffe://a.example/s' }],
    ['set', 'a.example', { keys: [], spiffe_sequence: 2 }, {}],
    ['set', 'c.example', empty, {}], ['set', 'b.example', '{"keys":[]}',
                                      { bundleEndpointUrl: 'https://b/' }],
    ['set', 'd.example', { keys: 1 }, {}], ['set', '', empty, {}],
    ['set', 'a b', empty, {}], ['set', 'leaving.example.org', empty, {}],
    ['set', 'own.example.org', empty, {}], ['set', 'EXAMPLE.org', empty, {}],
    ['delete', 'nobody.example'], ['delete', 'a b'], ['delete', 'B.EXAMPLE'],
    ['set', 'c.example', empty, {}], ['delete', 'a.example']
  ];
  return steps.map(function (step) {
    const result = step[0] === 'set'
      ? ca.setFederatedBundle(step[1], step[2],
                              Object.assign({ realm: 'leaving' }, step[3]))
      : { ok: ca.deleteFederatedBundle(step[1], 'leaving') };
    return { act: step[0], name: step[1], document: step[2] || null,
             options: step[3] || {}, result: result, rows: rows(),
             sequence: ca.sequenceNow('leaving') };
  });
}

async function mintCases(bench) {
  const ca = bench.ca;
  const out = [];
  const pair = nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const csr = Buffer.from((await bench.x509.certificationRequest({
    subject: 'CN=I choose', signatureAlg: 'sha256-ecdsa',
    publicKeyPem: pair.publicKey.export({ type: 'spki', format: 'pem' }),
    privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    extensions: { subjectAltName: { present: true, names: [
      { kind: 'uri', value: 'spiffe://own.example.org/chosen' }] } }
  })).der);
  const cut = csr.subarray(0, csr.length - 9);
  const chain = function (made) {
    const ders = made.chainCertificatesDer || made.chainDer;
    return { chain: ders.map(b64), expiresAt: made.expiresAt,
             serialHex: made.serialHex || '',
             keyType: made.keyType || '', hint: made.hint || '',
             spiffeId: made.spiffeId || '',
             certificate: made.certificate || null };
  };
  const add = async function (act, realm, id, ask, bytes) {
    const opts = Object.assign({ realm: realm }, ask);
    const result = await bench.outcome(async function () {
      return bench.within(realm, async function () {
        if (act === 'csr') return chain(await ca.signCsr(bytes, id, opts));
        if (act === 'x509') return chain(await ca.mintX509Svid(id, opts));
        if (act === 'jwt') {
          const made = await ca.mintJwtSvid(id, ask.audiences, opts);
          return { token: made.token, audiences: made.audiences, kid: made.kid,
                   alg: made.alg, hint: made.hint, spiffeId: made.spiffeId,
                   life: made.expiresAt - made.issuedAt };
        }
        return chain(await ca.downstreamCa(opts));
      });
    });
    out.push({ act: act, realm: realm, id: id, ask: ask,
               csr: bytes ? b64(bytes) : '', result: result });
  };
  for (const realm of ['own', 'tree']) {
    const id = 'spiffe://' + realm + '.example.org/w';
    await add('x509', realm, id, {});
    await add('x509', realm, id, { ttl: 90, hint: 'h', dnsNames:
      ['a.example', ' b.example ', '', ' '], subject: 'CN=a,O=b' });
    await add('x509', realm, id, { ttl: 1e9 });
    await add('x509', realm, id, { ttl: -5, keyType: 'ec-p384' });
    await add('x509', realm, id, { keyType: 'ed25519' });
    await add('x509', realm, id, { keyType: 'rsa-2048' });
    await add('x509', realm, id, { keyType: 'rsa-1024' });
    await add('csr', realm, id, { ttl: 60, hint: 'i' }, csr);
    for (const bytes of [cut, Buffer.alloc(0), Buffer.from('x'),
                         csr.subarray(4)]) {
      await add('csr', realm, id, {}, bytes);
    }
    await add('downstream', realm, '', {});
    await add('downstream', realm, '', { ttl: 77 });
    await add('jwt', realm, id, { audiences: ['a'] });
    await add('jwt', realm, id, { audiences: [' a ', '', 'b'], ttl: 9,
                                  hint: 'h' });
    await add('jwt', realm, id, { audiences: ['', ' '] });
    await add('jwt', realm, id, { audiences: [] });
    for (const bad of ['', 'x', 'spiffe://other.example/w',
                       'spiffe://example.org/w', id + '/', id + '/../x']) {
      await add('x509', realm, bad, {});
      await add('csr', realm, bad, {}, csr);
      await add('jwt', realm, bad, { audiences: ['a'] });
    }
  }
  await add('x509', 'leaving', 'spiffe://leaving.example.org/w', {});
  await add('jwt', 'leaving', 'spiffe://leaving.example.org/w',
            { audiences: ['a'] });
  return out;
}

// Whether each authority is rotated at a moment of its life.
async function dueCases(bench) {
  const ca = bench.ca;
  const out = [];
  for (const share of [0, 0.4, 0.49, 0.51, 1, 3]) {
    const before = bench.held('leaving');
    const nowMs = Math.floor(before.jwt[0].createdAt +
      share * bench.settings('leaving')['spiffe.caTtl'] * 1000);
    const done = await bench.within('leaving', function () {
      return ca.rotateDue('leaving', nowMs);
    });
    const after = bench.held('leaving');
    out.push({ before: before, nowMs: nowMs, x509: !!done.x509,
               jwt: !!done.jwt, sequence: after.sequence,
               lengths: [after.x509.length, after.jwt.length] });
  }
  return out;
}

async function build(ROOT) {
  const bench = new Bench(ROOT);
  const ca = bench.ca;
  await bench.keystore.start();
  bench.make('own', { 'spiffe.retainedAuthorities': 2,
                      'spiffe.caSubject': 'CN=SPIFFE {kind} of {trustDomain}',
                      'spiffe.svidSubject': 'C=US,O=Own, Inc' });
  bench.make('tree', { 'spiffe.jwtKeyType': 'rsa-2048' });
  bench.make('leaving', { 'spiffe.maxFederatedBundles': 2,
                          'spiffe.retainedAuthorities': 3 });
  for (const realm of ['own', 'leaving']) {
    await bench.within(realm, function () {
      return ca.ready(realm);
    });
  }
  for (let i = 0; i < 3; i++) {
    await bench.within('own', async function () {
      await ca.rotateX509Authority('own');
      await ca.rotateJwtAuthority('own');
    });
  }
  const due = await dueCases(bench);
  const rooted = await bench.pki.ensureRoot({});
  if (!rooted.ok) throw new Error(JSON.stringify(rooted));
  await bench.pki.ensureScope('tree');
  await bench.pki.ensureScope('default');
  await ca.ready('');
  await bench.within('tree', function () {
    return ca.ready('tree');
  });
  const pairs = keys();
  const x5c = [await certificateOf(bench, pairs.p256, 'partner'), 'AA'];
  ['own'].forEach(function (realm) {
    [FOREIGN, 'untrusted.example'].forEach(function (name) {
      const done = ca.setFederatedBundle(name, foreignDocument(pairs, x5c),
                                         { realm: realm });
      if (!done.ok) throw new Error(done.reason);
    });
    // Under a served name: only a realm made later leaves one behind.
    ca.federatedIn(realm).set('tree.example.org', {
      trustDomain: 'tree.example.org',
      document: foreignDocument(pairs, x5c), bundleEndpointUrl: '',
      bundleEndpointProfile: 'https_web', endpointSpiffeId: '',
      createdAt: 1, updatedAt: 1 });
  });
  const out = { process: ca.configuredTrustDomain(''), realms: {}, due: due };
  for (const realm of REALMS) {
    const one = { settings: bench.settings(realm), held: bench.held(realm),
                  federated: Array.from(ca.federatedIn(realm).values()) };
    await bench.within(realm, async function () {
      const state = ca.state(realm);
      ['ready', 'error', 'startedAt'].forEach(function (name) {
        delete state[name];
      });
      one.state = state;
      one.bundle = await ca.bundle(realm);
      one.x509Der = b64(await ca.x509BundleDer(realm));
      one.foreign = [FOREIGN, 'untrusted.example', 'tree.example.org',
                     'nobody.example', ' ' + FOREIGN.toUpperCase()]
        .map(function (name) {
          const der = ca.federatedX509BundleDer(name, realm);
          return { name: name, held: !!ca.federatedBundle(name, realm),
                   der: der === null ? null : b64(der) };
        });
      one.pems = ca.federatedX509AuthoritiesPem(realm);
    });
    out.realms[realm] = one;
  }
  out.pki = {};
  ['*service', 'default', 'tree'].forEach(function (scope) {
    out.pki[scope] = bench.pkiRow(scope);
  });
  out.now = Math.floor(Date.now() / 1000);
  out.tokens = [];
  for (const one of tokenCases(bench, pairs)) {
    one.result = await bench.within(one.realm, function () {
      return ca.validateJwtSvid(one.token, one.audience,
                                { realm: one.realm });
    });
    out.tokens.push(one);
  }
  out.documents = documentCases(pairs, x5c).map(function (value) {
    // Undefined members leave with the JSON they are recorded as.
    const given = JSON.parse(JSON.stringify(value));
    return { value: given, result: ca.checkBundleDocument(given, 'own') };
  });
  out.minted = await mintCases(bench);
  out.federation = await bench.within('leaving', function () {
    return federationScript(bench);
  });
  return out;
}

module.exports = { build: build };
