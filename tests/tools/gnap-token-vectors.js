// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/tools/gnap-token-vectors.js
//
// ---------------------------------------------------------------------------
// GNAP'S ACCESS TOKENS, AS NODE MINTS AND JUDGES THEM (#444, phase 8): the
// `tokens` part of `gnap-node.json`, for `gnap-vectors.js`.
//
//   macaroon  models minted under one root key, caveats and encodings made by
//             hand, tokens altered, and what a holder may add;
//   biscuit   the Datalog of each model and presentation, what the engine
//             answered, and answers altered one row at a time;
//   zcap      the capability of each model, the answer to a delegated one,
//             and documents altered one place at a time;
//   jwt       tokens signed by this run's realm, whole and altered, and the
//             claims of each model.
//
// The biscuit and capability engines are recorded, because the crate has
// them as traits: the vector is the question, the engine's answer and what
// Node made of it. The realm secret is this file's own and is nobody's.
// ---------------------------------------------------------------------------

const ROOT_KEY = Buffer.alloc(32, 7);
const SECRETS = ['the first secret of a made realm',
                 'a retired secret of a made realm'];

function b64u(value) {
  return Buffer.from(value).toString('base64url');
}

function changed(whole, change) {
  return Object.assign({}, whole, change);
}

// Models that are valid, and different in every part a format writes.
function models(token) {
  const bare = { jti: 'j-2', iss: 'https://as.example/realm/a', sub: null,
                 aud: [], instanceId: 'i-2', access: ['dolphin'], flags: [],
                 cnf: { kid: 'k 1/\u00e9' }, iat: 1000, nbf: null, exp: 2000,
                 label: null, act: null, grant: null };
  const limited = { type: 'pay', actions: ['initiate', 'read'],
    limits: { amount: '10.50', currency: 'EUR', count: 3,
              receiver: ['shop', 'bank'], interval: 'R4/2026-01-01T00:00:00Z' +
                '/P1M', window: { notBefore: '2026-01-01T00:00:00Z',
                                  notAfter: '2026-06-01T00:00:00+02:00' } } };
  return [token, bare, changed(token, { flags: ['bearer', 'durable'],
                                        cnf: null }),
    changed(bare, { cnf: { 'x5t#S256': 'B'.repeat(43) } }),
    changed(bare, { access: [limited] }),
    changed(bare, { access: [{ type: 'pay', limits: { count: 1.5,
                                                      receiver: 'one' } }] }),
    changed(bare, { access: [limited, 'whale', { type: 'photo',
                                                 actions: [] }] }),
    changed(bare, { aud: ['rs 1'] }), changed(bare, { aud: ['rs-1'] }),
    changed(bare, { aud: ['caf\u00e9', 'x:y'] }),
    changed(bare, { aud: ['urn:rs:1', 'rs-2'] }),
    changed(bare, { label: 'a label, with "quotes" & \ud83d\ude00' }),
    changed(bare, { jti: 'a/b c%\u00e9', grant: 'g=1' }),
    changed(bare, { act: { sub: 's' } }),
    changed(bare, { nbf: 1200, exp: 253402300799 }),
    changed(bare, { iat: 0 }), changed(bare, { sub: 'x'.repeat(200) }),
    changed(bare, { jti: '' }), changed(bare, { exp: 900 }),
    changed(bare, { access: [] })];
}

function contexts(token) {
  const key = token.cnf;
  const out = [];
  [1500, 999, 1000, 2000].forEach(function (now) {
    out.push({ now: now, audience: 'rs-2', presentedKey: key });
  });
  [['rs-2', key], ['rs-9', key], [null, key], ['rs-2', null],
   ['rs-2', { jkt: 'B'.repeat(43) }], ['rs-1', { kid: 'k 1/\u00e9' }],
   [null, { 'x5t#S256': 'B'.repeat(43) }]].forEach(function (one) {
    out.push({ now: 1500, audience: one[0], presentedKey: one[1] });
  });
  [['dolphin'], ['whale'], [{ type: 'photo-api', actions: ['read'],
                              identifier: 'a-1' }], [{ type: 3 }, 'dolphin'],
   [{ type: 'photo-api', actions: ['read', 4], locations: 'x' }]]
    .forEach(function (needed) {
      out.push({ now: 1500, audience: 'rs-2', presentedKey: key,
                 requiredAccess: needed });
    });
  return out;
}

// What a mint or a verification answered.
function reader(errorCodes) {
  return function (got, name) {
    const code = got ? errorCodes.codeOf(got) : '';
    if (code || !got || got.ok === false) {
      return { code: code || String(got && got.errorCode),
               why: got && got.why };
    }
    return { value: name === 'value' ? got.value
      : { model: got.model, attenuated: !!got.attenuated } };
  };
}

// ---------------------------------------------------------------------------
// Macaroons.
// ---------------------------------------------------------------------------

const CAVEATS = ['gnap:bearer', 'gnap:bearer ', 'gnap:exp<1400',
  'gnap:exp<01400', 'gnap:exp<0', 'gnap:exp<-1', 'gnap:exp<',
  'gnap:exp<9007199254740991', 'gnap:exp<9007199254740992',
  'gnap:exp<99999999999999999', 'gnap:exp<1400 ', 'gnap:exp=1400',
  'gnap:exp<=1400', 'gnap:nbf>=1200', 'gnap:nbf>=1600', 'gnap:nbf>1200',
  'gnap:aud=rs-2', 'gnap:aud=rs-2 rs-3', 'gnap:aud= rs-2', 'gnap:aud=',
  'gnap:aud=rs-2  rs-3', 'gnap:aud=a\u00a0b', 'gnap:aud=a\ufeffb',
  'gnap:aud=a\u0085b', 'gnap:aud=a\tb', 'gnap:iss=https://as.example',
  'gnap:iss=', 'gnap:iss=a\nb', 'gnap:iss=a\u2028b', 'gnap:sub=a=b',
  'gnap:client=i', 'gnap:label=x y', 'gnap:label=\u007f', 'gnap:grant=g',
  'gnap:iat=1000', 'gnap:iat=1.0', 'gnap:iat=1e3', 'gnap:flags=durable',
  'gnap:flags=durable,split', 'gnap:flags=', 'gnap:flags=Durable',
  'gnap:flags=durable,', 'gnap:cnf=jkt:' + 'A'.repeat(43),
  'gnap:cnf=jkt:' + 'A'.repeat(42), 'gnap:cnf=x5t:' + 'B'.repeat(43),
  'gnap:cnf=kid:a', 'gnap:cnf=bearer', 'gnap:cnf=', 'gnap:act=' +
    b64u('{"sub":"s"}'), 'gnap:act=' + b64u('null'), 'gnap:act=' +
    b64u('{"sub":"s","x":1}'), 'gnap:act=' + b64u('{"sub":"s"}') + '=',
  'gnap:act=e', 'gnap:access=' + b64u('["dolphin"]'),
  'gnap:access=' + b64u('[ "dolphin" , "dolphin" ]'),
  'gnap:access=' + b64u('["whale"]'), 'gnap:access=' + b64u('[]'),
  'gnap:access=' + b64u('{}'), 'gnap:access=' + b64u('nonsense'),
  'gnap:access=WyJkb2xwaGluIl1', 'gnap:access=WyJkb2xwaGlu+l0',
  'gnap:access=', 'gnap:unknown=1', 'gnap:', 'gnap', '', 'exp<1400',
  'GNAP:exp<1400', ' gnap:exp<1400', 'time < 2030-01-01', 'gnap:exp',
  'gnap:access<1', 'gnap:nbf>=\u0661', 'gnap:x\u0000=1'];

function macaroonVectors(at, tools) {
  const crypto = at('common/crypto');
  const macaroon = at('gnap/token_macaroon');
  const read = reader(at('common/error_codes'));
  const key = { rootKey: ROOT_KEY };
  const all = models(tools.token);
  const asked = contexts(tools.token);
  const mints = [];
  const verifies = [];
  const values = [];
  const check = function (value, context, root) {
    const got = macaroon.verify(value, { rootKey: root || ROOT_KEY }, context);
    return Promise.resolve(got).then(function (one) {
      verifies.push({ value: value, context: context,
                      key: (root || ROOT_KEY).toString('base64'),
                      out: read(one) });
    });
  };
  let work = Promise.resolve();
  const then = function (step) {
    work = work.then(step);
  };
  all.concat([null, {}]).forEach(function (model) {
    ['', 'https://elsewhere.example/'].forEach(function (location) {
      then(async function () {
        const got = await macaroon.mint(model, location
          ? { rootKey: ROOT_KEY, location: location } : key);
        mints.push({ model: model, location: location || null,
                     out: read(got, 'value') });
        if (got.value && !location) {
          values.push(got.value);
        }
      });
    });
  });
  then(async function () {
    for (const value of values) {
      for (const context of asked) {
        await check(value, context);
      }
    }
    const plain = asked[0];
    // Another key, a short one, and every octet of one token changed.
    await check(values[0], plain, Buffer.alloc(32, 8));
    await check(values[0], plain, Buffer.alloc(31, 7));
    const bytes = Buffer.from(values[0], 'base64url');
    for (let i = 0; i < bytes.length; i++) {
      const bent = Buffer.from(bytes);
      bent[i] ^= 1 << (i % 8);
      await check(b64u(bent), plain);
      await check(b64u(bytes.subarray(0, i)), plain);
    }
    for (const value of ['', '=', values[0] + '=', values[0] + 'A',
                         values[0] + ' ', values[0] + '.', 'AA', 'Ag', 'A',
                         b64u('{"v":2}'), b64u('0021location '),
                         b64u(Buffer.concat([bytes, Buffer.from([0])])),
                         b64u([2, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 1]),
                         b64u([2, 1, 0xff, 0xff, 0xff, 0xff, 0x0f]),
                         b64u([2, 1, 0x81, 0x00, 0x61, 2, 1, 0x62, 0, 0, 6,
                               0]),
                         b64u([2, 1, 1, 0xff, 2, 1, 0x62, 0, 0, 6, 0]),
                         b64u([2, 2, 1, 0xff, 0, 0, 6, 0]),
                         b64u([2, 2, 1, 0x61, 0, 2, 1, 0x62, 4, 1, 1, 0, 0,
                               6, 0])]) {
      await check(value, plain);
    }
    // Every caveat after a whole authority section, and in one.
    const texts = macaroon.caveatsFor(tools.token).caveats;
    const made = async function (id, caveats) {
      const out = crypto.macaroonMint(ROOT_KEY, id, 'l', caveats);
      await check(b64u(macaroon.encodeBinaryV2(out)), plain);
    };
    for (const caveat of CAVEATS) {
      await made('gnap:v1:j-1', texts.concat([caveat]));
      await made('gnap:v1:j-1', [caveat].concat(texts));
      await made('gnap:v1:j-1', texts.concat([caveat, 'gnap:aud=rs-2']));
    }
    for (let i = 0; i < texts.length; i++) {
      await made('gnap:v1:j-1', texts.filter(function (_one, n) {
        return n !== i;
      }));
      await made('gnap:v1:j-1', texts.slice(0, i));
      await made('gnap:v1:j-1', texts.concat([texts[i]]));
    }
    for (const id of ['gnap:v1:', 'gnap:v2:j', 'j-1', 'gnap:v1:a\nb',
                      'gnap:v1:caf\u00e9']) {
      await made(id, texts);
    }
  });
  const attenuations = [];
  then(async function () {
    const lists = CAVEATS.map(function (one) {
      return [one];
    }).concat([[], [{ exp: 1400 }], [{ exp: '1400' }], [{ exp: 1.5 }],
      [{ nbf: 1200 }], [{ aud: ['rs-2', 'x'] }], [{ aud: 'rs-2' }],
      [{ aud: [] }], [{ aud: ['a b'] }], [{ access: ['dolphin'] }],
      [{ access: 'dolphin' }], [{ access: [] }], [{ exp: 1, nbf: 1 }], [{}],
      [null], [3], [[]], [{ label: 'x' }],
      [{ exp: 1400 }, { nbf: 1200 }, 'gnap:aud=rs-2'],
      [{ exp: 1400 }, 'gnap:label=x']]);
    for (const list of lists) {
      const got = await macaroon.attenuate(values[0], list);
      attenuations.push({ value: values[0], caveats: list,
                          out: typeof got === 'string' ? { value: got }
                            : read(got, 'value') });
      const value = typeof got === 'string' ? got : got.value;
      if (value) {
        for (const context of asked) {
          await check(value, context);
        }
      }
    }
  });
  return work.then(function () {
    return { key: ROOT_KEY.toString('base64'), mints: mints,
             verifies: verifies, attenuations: attenuations,
             caveats: CAVEATS.map(function (text) {
               const found = macaroon.parseCaveat(text);
               return { text: text, kind: found ? found.kind : null,
                        value: found ? found.value : null };
             }) };
  });
}

// ---------------------------------------------------------------------------
// Biscuits.
// ---------------------------------------------------------------------------

function term(value) {
  if (value instanceof Date) {
    return { date: Math.floor(value.getTime() / 1000) };
  }
  if (['string', 'number', 'boolean'].includes(typeof value)) {
    return value;
  }
  return { other: true };
}

function failure(e) {
  if (!e) {
    return null;
  }
  if (e.RunLimit) {
    return { limit: JSON.stringify(e.RunLimit) };
  }
  const checks = e.FailedLogic && e.FailedLogic.Unauthorized &&
                 e.FailedLogic.Unauthorized.checks;
  if (Array.isArray(checks) && checks.length) {
    return { checks: checks.map(function (c) {
      const where = c.Block || c.Authorizer || {};
      return (c.Block ? 'block ' + where.block_id + ': ' : 'authorizer: ') +
             where.rule;
    }) };
  }
  return { other: e instanceof Error ? e.message : JSON.stringify(e) };
}

async function biscuitVectors(at, tools) {
  const crypto = at('common/crypto');
  const biscuit = at('gnap/token_biscuit');
  const errorCodes = at('common/error_codes');
  const read = reader(errorCodes);
  // THE ENGINE IS A NATIVE MODULE an image build compiles
  // (`build-native.sh`). Without it every mint is refused, and the vectors
  // would stop further on over a token that was never made.
  try {
    await crypto.biscuitReady();
  } catch (e) {
    throw new Error('gnap-token-vectors: this tree has no biscuit engine ' +
                    '(common/crypto_impl/biscuit/biscuit.node, which ' +
                    'build-native.sh makes): ' + ((e && e.message) || e));
  }
  const pair = require('crypto').generateKeyPairSync('ed25519');
  const other = require('crypto').generateKeyPairSync('ed25519');
  const seen = {};
  // The answer of the engine, or one made from it.
  let made = null;
  const recorder = new Proxy(crypto, { get: function (target, name) {
    if (name === 'biscuitMint') {
      return function (key, prepare) {
        return target.biscuitMint(key, function () {
          seen.program = prepare();
          return seen.program;
        });
      };
    }
    if (name === 'biscuitAuthorize') {
      return async function (value, key, run) {
        seen.authorizer = run.authorizer();
        seen.queries = run.queries;
        seen.limits = run.limits;
        seen.answer = made || await target.biscuitAuthorize(value, key, run);
        return seen.answer;
      };
    }
    return target[name];
  } });
  const Biscuit = biscuit.TokenBiscuit;
  const own = new Biscuit(changed(Biscuit.defaultDeps(),
                                  { stsCrypto: recorder }));
  const recorded = function () {
    const a = seen.answer;
    return a.ok ? { blocks: a.blocks, denied: failure(a.authorizeError),
                    queryError: failure(a.queryError),
                    rows: a.rows.map(function (rows) {
                      return rows.map(function (row) {
                        return row.map(term);
                      });
                    }) }
      : { stage: a.stage, error: a.error instanceof Error ? a.error.message
          : JSON.stringify(a.error) };
  };
  const mints = [];
  const verifies = [];
  const values = [];
  for (const model of models(tools.token).concat([null])) {
    seen.program = null;
    const got = await own.mint(model, { privateKey: pair.privateKey,
                                        publicKey: pair.publicKey });
    mints.push({ model: model, program: seen.program &&
                   { source: seen.program.source,
                     params: seen.program.params },
                 made: got.value || null, revocations: got.revocationIds ||
                   null, out: read(got, 'value') });
    if (got.value) {
      values.push(got.value);
    }
  }
  const check = async function (value, context, key) {
    seen.answer = null;
    const got = await own.verify(value, { publicKey: key || pair.publicKey },
                                 context);
    verifies.push({ value: value, context: context,
                    authorizer: seen.answer && seen.authorizer,
                    answer: seen.answer ? recorded() : null,
                    out: read(got) });
  };
  const asked = contexts(tools.token);
  for (const value of values) {
    for (const context of asked) {
      await check(value, context);
    }
  }
  await check(values[0], asked[0], other.publicKey);
  for (const value of ['', 'AAAA', values[0] + '===', values[0] + '=',
                       '=', values[0].slice(0, -4), 'a b', 'a.b',
                       values[0].replace(/[A-Z]/, 'a')]) {
    await check(value, asked[0]);
  }
  for (const block of ['check if time($t), $t < 1970-01-01T00:20:00Z;',
                       'check if rs("rs-2");', 'expires(2100-01-01T00:00:00Z);',
                       'access(9, "\\"whale\\"");']) {
    const got = await own.attenuate(values[0], block,
                                    { publicKey: pair.publicKey });
    const value = typeof got === 'string' ? got : got.value;
    if (value) {
      for (const context of asked) {
        await check(value, context);
      }
    }
  }
  // The answer to a good token, one row of it changed at a time.
  await own.verify(values[0], { publicKey: pair.publicKey }, asked[0]);
  const whole = seen.answer;
  const bend = async function (change) {
    made = Object.assign({}, whole, { rows: whole.rows.map(function (rows) {
      return rows.map(function (row) {
        return row.slice();
      });
    }) });
    change(made);
    await check(values[0], asked[0]);
    made = null;
  };
  const terms = ['x', '', 'a\u0000', 0, 1, 2, 9, -1, true, new Date(1500000),
                 Buffer.from('x'), '"whale"', '[]', '{', '{"type":"pay"}'];
  for (let q = 0; q < whole.rows.length; q++) {
    await bend(function (one) {
      one.rows[q] = [];
    });
    await bend(function (one) {
      one.rows = one.rows.slice(0, q);
      one.queryError = { Execution: 'stopped' };
    });
    await bend(function (one) {
      one.rows = one.rows.slice(0, q);
      one.queryError = { RunLimit: 'Timeout' };
    });
    for (let r = 0; r < whole.rows[q].length; r++) {
      await bend(function (one) {
        one.rows[q].push(one.rows[q][r].slice());
      });
      await bend(function (one) {
        one.rows[q].splice(r, 1);
      });
      for (let c = 0; c < whole.rows[q][r].length; c++) {
        for (const value of terms) {
          await bend(function (one) {
            one.rows[q][r][c] = value;
          });
        }
      }
    }
    for (const value of terms) {
      await bend(function (one) {
        one.rows[q].push([value]);
      });
      await bend(function (one) {
        one.rows[q].push([one.rows[q].length, value]);
      });
    }
  }
  for (const denied of [{ RunLimit: 'TooManyFacts' }, { Execution: 'x' },
                        { FailedLogic: { Unauthorized: { checks: [] } } }]) {
    await bend(function (one) {
      one.authorizeError = denied;
    });
  }
  return { mints: mints, verifies: verifies, queries: seen.queries,
           limits: seen.limits };
}

// ---------------------------------------------------------------------------
// Capabilities.
// ---------------------------------------------------------------------------

async function zcapVectors(at, tools) {
  const crypto = at('common/crypto');
  const zcap = at('gnap/token_zcap');
  const helpers = at('common/helpers');
  const read = reader(at('common/error_codes'));
  const seen = {};
  let trusting = false;
  const recorder = new Proxy(crypto, { get: function (target, name) {
    if (name === 'zcapDelegate') {
      return async function (capability, options) {
        seen.capability = JSON.parse(JSON.stringify(capability));
        return target.zcapDelegate(capability, options);
      };
    }
    if (name === 'zcapVerifyDelegation') {
      return async function (doc, options) {
        seen.root = options.expectedRootCapability;
        const got = trusting ? { verified: true }
          : await target.zcapVerifyDelegation(doc, options);
        const errors = got && got.error
          ? (got.error.errors || [got.error]) : [];
        seen.answer = { verified: !!(got && got.verified),
          why: errors.map(function (e) {
            return e && e.message && e.message.replace(/\.$/, '');
          }).filter(Boolean).join('; ') };
        return got;
      };
    }
    return target[name];
  } });
  const Zcap = zcap.TokenZcap;
  const own = new Zcap(changed(Zcap.defaultDeps(), { stsCrypto: recorder }));
  const controller = 'https://as.example/gnap/zcap/controller';
  const pair = require('crypto').generateKeyPairSync('ed25519');
  const jwk = Object.assign({ kid: 'z-1', alg: 'EdDSA' },
                            pair.publicKey.export({ format: 'jwk' }));
  const all = await helpers.allSigningKeysAsync();
  const suites = [['eddsa-jcs-2022', pair.privateKey, jwk, pair.publicKey],
                  ['Ed25519Signature2020', pair.privateKey, jwk,
                   pair.publicKey]];
  [['mldsa44-jcs-2024', 'ML-DSA-44'],
   ['slhdsa128-jcs-2024', 'SLH-DSA-SHA2-128s']].forEach(function (one) {
    const found = all.filter(function (key) {
      return key.alg === one[1];
    })[0];
    if (found) {
      suites.push([one[0], found.privateKey, found.publicJwk]);
    }
  });
  const keysOf = function (suite) {
    return { cryptosuite: suite[0], privateKey: suite[1], publicJwk: suite[2],
             publicKey: suite[3], controller: controller,
             keyId: controller + '#' + suite[2].kid };
  };
  const shown = function (keys) {
    return { cryptosuite: keys.cryptosuite, controller: keys.controller,
             keyId: keys.keyId, publicJwk: keys.publicJwk };
  };
  const mints = [];
  const verifies = [];
  const documents = [];
  const asked = contexts(tools.token);
  const check = async function (value, context, keys) {
    seen.answer = null;
    seen.root = null;
    const got = await own.verify(value, keys, context);
    verifies.push({ value: value, context: context, keys: shown(keys),
                    root: seen.root, answer: seen.answer, out: read(got) });
  };
  for (const suite of suites) {
    const keys = keysOf(suite);
    const values = [];
    const slow = suite[0] === 'slhdsa128-jcs-2024';
    for (const model of slow ? [tools.token] : models(tools.token)) {
      seen.capability = null;
      const got = await own.mint(model, keys);
      mints.push({ model: model, keys: shown(keys),
                   capability: seen.capability, made: got.value || null,
                   out: read(got, 'value') });
      if (got.value) {
        values.push(got.value);
      }
    }
    for (const value of values) {
      for (const context of asked) {
        await check(value, context, keys);
      }
    }
    documents.push({ keys: shown(keys),
                     value: (await own.controllerDocument(keys)) });
    // Every place of the document changed, under its proof and then under
    // an engine that says yes to it.
    const doc = JSON.parse(Buffer.from(values[0], 'base64url')
      .toString('utf8'));
    const bent = tools.variants(doc);
    for (let i = 0; i < bent.length; i++) {
      const value = b64u(JSON.stringify(bent[i]));
      trusting = true;
      await check(value, asked[0], keys);
      trusting = false;
      if (i % (slow ? 97 : 13) === 0) {
        await check(value, asked[0], keys);
      }
    }
    for (const value of ['', '=', values[0] + '=', values[0].slice(0, -3),
                         b64u('null'), b64u('[]'), b64u('3'), 'eyJ', 'a.b']) {
      await check(value, asked[0], keys);
    }
    for (const change of [{ controller: 'nonsense' }, { keyId: controller },
                          { keyId: controller + '#' },
                          { keyId: 'https://x.example/#z-1' },
                          { controller: controller + '#' },
                          { cryptosuite: 'ecdsa-jcs-2019' },
                          { cryptosuite: suites[suite === suites[0]
                              ? 1 : 0][0] }]) {
      await check(values[0], asked[0], changed(keys, change));
    }
  }
  return { mints: mints, verifies: verifies, documents: documents };
}

// ---------------------------------------------------------------------------
// JWTs, and the choice between formats.
// ---------------------------------------------------------------------------

async function jwtVectors(at, tools) {
  const helpers = at('common/helpers');
  const crypto = at('common/crypto');
  const config = at('common/config');
  const read = reader(at('common/error_codes'));
  const Tokens = at('gnap/gnap_tokens').GnapTokens;
  const made = new Proxy(helpers, { get: function (target, name) {
    if (name === 'refreshTokenKeysFor') {
      return function () {
        return { secret: SECRETS[0] };
      };
    }
    if (name === 'retiredRefreshTokenKeysFor') {
      return function () {
        return [{ secret: SECRETS[1] }];
      };
    }
    return target[name];
  } });
  const configured = { team: 'red', uid: 7 };
  const own = new Tokens(changed(Tokens.defaultDeps(), {
    helpers: made,
    stats: { isRevoked: function () {
      return false;
    }, configuredJwtClaims: function () {
      return configured;
    } },
    loadStatusList: function () {
      return { allocate: async function () {
        return { idx: 5, uri: 'https://as.example/status/1' };
      } };
    }
  }));
  const claims = models(tools.token).concat(tools.variants(tools.token)
    .filter(function (_one, i) {
      return i % 7 === 0;
    })).map(function (model) {
    const valid = at('gnap/gnap_access').validateModel(model);
    if (!valid.ok) {
      return null;
    }
    const out = own.claimsOf(valid.model, { idx: 1, uri: 'u' }, {});
    return { model: valid.model, claims: out, back: own.modelOfClaims(out) };
  }).filter(Boolean);
  // The realm's public keys, by the algorithm each signed with here.
  const signers = {};
  const listed = await helpers.allSigningKeysAsync();
  const verifies = [];
  const formats = [];
  const asked = contexts(tools.token);
  const check = async function (format, value, context) {
    verifies.push({ format: format, value: value, context: context,
                    out: read(await own.verify(format, value, context)) });
  };
  for (const alg of ['default', 'RS256', 'PS256', 'ES256', 'EdDSA',
                     'ML-DSA-65']) {
    config.setOverride('gnap.accessTokenSigningAlg', alg);
    for (const format of ['jwt-signed', 'jwt-encrypted']) {
      const got = await own.mint(format, tools.token,
                                 { base: 'https://as.example' });
      const jws = format === 'jwt-signed' ? got.value
        : own.openDir(got.value).plaintext.toString('utf8');
      const header = JSON.parse(Buffer.from(jws.split('.')[0], 'base64url')
        .toString('utf8'));
      const signer = listed.filter(function (one) {
        return one.alg === header.alg && one.publicJwk.kid === header.kid;
      })[0];
      signers[header.alg] = signer ? signer.publicJwk
        : require('crypto').createPublicKey(helpers.STS.certPem)
          .export({ format: 'jwk' });
      formats.push({ value: got.value, format: own.formatOf(got.value) });
      for (const context of asked) {
        await check(format, got.value, context);
      }
      await check(format, got.value + 'A', asked[0]);
      await check(format, got.value.replace('.', '..'), asked[0]);
      await check(format, 'e30' + got.value.slice(got.value.indexOf('.')),
                  asked[0]);
    }
  }
  config.setOverride('gnap.accessTokenSigningAlg', 'RS256');
  // Signed by the realm and not a GNAP access token, or a strange one.
  const whole = own.claimsOf(tools.token, null, {});
  const rsa = helpers.signingKeyFor('RS256', 'gnap-access-token');
  const changes = [{}, { typ: 'Bearer' }, { typ: null }, { exp: 'soon' },
                   { exp: null }, { nbf: 'x' }, { nbf: 1600 }, { exp: 1400 },
                   { aud: 'rs-2' }, { aud: null }, { aud: [] }, { cnf: 0 },
                   { access: 'x' }, { access: [] }, { flags: 'bearer' },
                   { jti: 0 }];
  for (const change of changes) {
    for (const typ of ['gnap-at+jwt', 'application/gnap-at+jwt',
                       ' GNAP-AT+JWT ', 'at+jwt', 'JWT', '']) {
      const input = [{ alg: 'RS256', typ: typ, kid: rsa.kid },
                     changed(whole, change)].map(function (part) {
        return b64u(JSON.stringify(part));
      }).join('.');
      // By hand: a signing library refuses to write some of these.
      const jws = input + '.' + require('crypto').sign('sha256',
        Buffer.from(input), rsa.key).toString('base64url');
      await check('jwt-signed', jws, asked[0]);
    }
  }
  const jws = (await own.mint('jwt-signed', tools.token, {})).value;
  const derived = own.jweSecrets();
  const seal = function (secret, enc) {
    return crypto.encryptJweCompact(jws, { alg: 'dir', enc: enc,
                                           secret: secret, typ: 'JWT' });
  };
  for (const value of [seal(derived[0], 'A256GCM'), seal(derived[1], 'A256GCM'),
                       seal(Buffer.alloc(32, 1), 'A256GCM'),
                       seal(Buffer.alloc(16, 1), 'A128GCM'),
                       b64u('null') + '....', b64u('{}') + '....',
                       b64u('{"alg":"RSA-OAEP-256"}') + '.a.b.c.d', '....']) {
    await check('jwt-encrypted', value, asked[0]);
  }
  await check('nonsense', jws, asked[0]);
  config.clearOverride('gnap.accessTokenSigningAlg');
  for (const identity of ['', 'rs-1', 'https://rs.example/']) {
    for (const key of own.macaroonKeysFor(identity)) {
      const got = await at('gnap/token_macaroon').mint(tools.token,
                                                       { rootKey: key });
      await check('macaroon', got.value, changed(asked[0],
                                                 { rsIdentity: identity }));
      await check('macaroon', got.value, changed(asked[1],
                                                 { rsIdentity: 'rs-2' }));
      formats.push({ value: got.value, format: own.formatOf(got.value) });
    }
  }
  ['', '.', '..', '...', '....', 'eyJ', b64u('{"parentCapability":"x"}'),
   b64u('{"parentCapability":""}'), b64u('{"a":1}'), 'Ag', 'AgA', 'Aw', 'A',
   b64u('[{"parentCapability":"x"}]')].forEach(function (value) {
    formats.push({ value: value, format: own.formatOf(value) });
  });
  return { secrets: SECRETS, signers: signers, claims: claims,
           configured: configured, verifies: verifies, formats: formats,
           keys: ['', 'rs-1'].map(function (identity) {
             return { identity: identity,
                      keys: own.macaroonKeysFor(identity)
                        .map(function (key) {
                          return key.toString('base64');
                        }) };
           }) };
}

async function build(at, tools) {
  return { macaroon: await macaroonVectors(at, tools),
           biscuit: await biscuitVectors(at, tools),
           zcap: await zcapVectors(at, tools),
           jwt: await jwtVectors(at, tools) };
}

module.exports = { build: build };
