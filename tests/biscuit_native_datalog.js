// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/biscuit_native_datalog.js
//
// ---------------------------------------------------------------------------
// THIS SERVICE'S BISCUIT ENGINE: DATALOG AND THE AUTHORIZER (#2413,
// phase 2).
//
//   A. EVERY OFFICIAL SAMPLE VALIDATION gives the sample's expected result:
//      the allow policy's index, or the refusal — the failed checks (block,
//      index and printed rule) of an Unauthorized or NoMatchingPolicy, an
//      InvalidBlockRule, an Execution error by name — and the format errors.
//      One is refused BY DESIGN: test035_ffi calls `extern::test`, a host
//      function only that sample's own harness registers; this service
//      registers none, so the call is an error (UndefinedExtern).
//   B. DIFFERENTIAL: STS_BISCUIT_DIFF_COUNT (default 300) seeded random
//      programs (tools/biscuit_datalog_gen.js), each minted and attenuated by
//      BOTH engines and each token authorized by BOTH, with the same
//      authorizer and queries: the four answers (verdict, policy, the failed
//      checks' ids, every query's rows) are one answer. The reference
//      implementation's spurious first-evaluation Timeout (crypto.js's old
//      biscuitPrime() comment) is retried, never counted as an answer.
//   C. THE SERVICE'S OWN DATALOG: an authority block in gnap/token_biscuit's
//      vocabulary, minted with string, integer, boolean and date
//      parameters; read back by the model's queries with typed terms; its
//      checks of time, key binding and audience passing and failing; a
//      resource server's attenuation (`check if rs(...)`, a `reject if`
//      over the request) by this engine and by the reference, each read by
//      the other.
//   D. LIMITS AND ARITHMETIC: max_facts, max_iterations and max_time_micro
//      each a RunLimit refusal, the time budget holding a combinatorial
//      rule to well under a second; 64-bit overflow, division by zero and
//      INT64_MIN / -1 each an Execution error.
//   E. WHAT THE PARSER REFUSES: an unsafe rule, a variable in a fact, a
//      policy in a block, an unknown parameter, an `extern::` call, chained
//      comparisons, an impossible date.
//   F. `.matches()`: the subset matched as Rust's regex does, refused
//      syntax an Execution error, and `(a|a)*b` over five thousand `a`s
//      answered in linear time.
//   G. FIFTY AUTHORIZATIONS AT ONCE on libuv's pool, each its own answer.
//   H. EXPRESSIONS ARE BOUNDED (#2413's security review): six nested
//      quantifiers and chained intersections of a 1024-element set each
//      meet a 200 ms clock with the operation budget lifted, and the
//      default operation budget without it; 20,000 arithmetic operations
//      refused under max_ops 5000 and answered (with the work reported)
//      under the default; an authorization and a query finished after a
//      one-microsecond deadline answered Timeout, not a result; and a
//      quantified empty group compiled as nothing, one pattern evaluated
//      2000 times compiled once.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const bunyan = require('bunyan');
const oracleKit = require('./tools/biscuit_oracle');
const gen = require('./tools/biscuit_datalog_gen');

const log = bunyan.createLogger({ name: 'biscuit_native_datalog',
  level: process.env.STS_LOG_LEVEL || 'info' });

const ADDON = process.env.STS_BISCUIT_ADDON ||
  path.join(__dirname, '..', 'common', 'crypto_impl', 'biscuit',
            'biscuit.node');
const SAMPLES = process.env.STS_BISCUIT_SAMPLES_DIR || '/opt/biscuit-samples';
const DIFF_COUNT = Number(process.env.STS_BISCUIT_DIFF_COUNT || 300);
const LIMITS = { max_facts: 1000, max_iterations: 100,
                 max_time_micro: 2000000 };

function keyPair() {
  log.debug("Entering keyPair().");
  const pair = nodeCrypto.generateKeyPairSync('ed25519');
  log.debug("Leaving keyPair().");
  return { d: Buffer.from(pair.privateKey.export({ format: 'jwk' }).d,
                          'base64url'),
           x: Buffer.from(pair.publicKey.export({ format: 'jwk' }).x,
                          'base64url') };
}

// A native term as JavaScript, as crypto.js reads it.
function nat(v) {
  log.debug("Entering nat().");
  let out = v;
  if (v && typeof v === 'object') {
    if (v.i !== undefined) {
      out = Number(v.i);
    } else if (v.d !== undefined) {
      out = new Date(v.d * 1000).toISOString();
    } else if (v.set) {
      out = { set: v.set.map(nat) };
    } else if (v.arr) {
      out = v.arr.map(nat);
    }
  }
  log.debug("Leaving nat().");
  return out;
}

function wv(v) {
  log.debug("Entering wv().");
  let out = v;
  if (v instanceof Date) {
    out = v.toISOString();
  } else if (v instanceof Set) {
    out = { set: Array.from(v).map(wv) };
  }
  log.debug("Leaving wv().");
  return out;
}

function rowsKey(rows) {
  log.debug("Entering rowsKey().");
  log.debug("Leaving rowsKey().");
  return JSON.stringify(rows.map(function (r) {
    return JSON.stringify(r);
  }).sort());
}

function errKey(e) {
  log.debug("Entering errKey().");
  if (!e) {
    log.debug("Leaving errKey(). None.");
    return 'null';
  }
  if (e.FailedLogic) {
    const fl = e.FailedLogic;
    const inner = fl.Unauthorized || fl.NoMatchingPolicy;
    if (!inner) {
      log.debug("Leaving errKey().");
      return 'FailedLogic:' + Object.keys(fl)[0];
    }
    const checks = (inner.checks || []).map(function (c) {
      const k = Object.keys(c)[0];
      return k + ':' + (c[k].block_id === undefined ? '' : c[k].block_id) +
             ':' + c[k].check_id;
    });
    log.debug("Leaving errKey().");
    return 'FailedLogic:' + Object.keys(fl)[0] + ':' +
           JSON.stringify(inner.policy || null) + ':' + checks.join('|');
  }
  log.debug("Leaving errKey().");
  return JSON.stringify(e);
}

async function nativeAuth(B, tok, x, p) {
  log.debug("Entering nativeAuth().");
  const r = JSON.parse(await B.authorize(tok, 0, x, p.authorizer, [],
                                         p.queries, LIMITS));
  log.debug("Leaving nativeAuth().");
  if (!r.ok) {
    return { fatal: r.stage + ':' + JSON.stringify(r.error) };
  }
  return { rows: r.rows.map(function (rs) {
    return rs.map(function (row) {
      return row.map(nat);
    });
  }), queryError: r.queryError, authorizeError: r.authorizeError,
  policy: r.policy };
}

function wasmAuthOnce(bg, tok, wpk, p) {
  log.debug("Entering wasmAuthOnce().");
  let t;
  try {
    t = bg.Biscuit.fromBase64(tok, wpk);
  } catch (e) {
    log.debug("Caught in wasmAuthOnce(): " + JSON.stringify(e));
    log.debug("Leaving wasmAuthOnce().");
    return { fatal: 'parse:' + JSON.stringify(e) };
  }
  const ab = new bg.AuthorizerBuilder();
  ab.addCode(p.authorizer);
  const a = ab.buildAuthenticated(t);
  const rows = [];
  let queryError = null;
  for (const q of p.queries) {
    try {
      rows.push(a.queryWithLimits(bg.Rule.fromString(q), LIMITS)
        .map(function (f) {
          return f.terms().map(wv);
        }));
    } catch (e) {
      log.debug("Caught in wasmAuthOnce(): " + JSON.stringify(e));
      queryError = e;
      break;
    }
  }
  let authorizeError;
  let policy;
  if (!queryError) {
    try {
      policy = a.authorizeWithLimits(LIMITS);
      authorizeError = null;
    } catch (e) {
      log.debug("Caught in wasmAuthOnce(): " + JSON.stringify(e));
      authorizeError = e;
    }
  }
  a.free();
  t.free();
  log.debug("Leaving wasmAuthOnce().");
  return { rows: rows, queryError: queryError,
           authorizeError: authorizeError, policy: policy };
}

// The reference's spurious Timeout is retried; `retries` counts them.
function wasmAuth(bg, tok, wpk, p, stats) {
  log.debug("Entering wasmAuth().");
  let r;
  for (let i = 0; i < 20; i++) {
    r = wasmAuthOnce(bg, tok, wpk, p);
    const e = JSON.stringify(r.queryError || r.authorizeError || null);
    if (!/"Timeout"/.test(e)) {
      break;
    }
    stats.oracleTimeouts++;
  }
  log.debug("Leaving wasmAuth().");
  return r;
}

function verdict(r) {
  log.debug("Entering verdict().");
  let out;
  if (r.fatal) {
    out = 'fatal:' + r.fatal;
  } else if (r.queryError) {
    out = 'query:' + errKey(r.queryError);
  } else {
    out = (r.authorizeError === null ? 'ok:' + r.policy :
      'err:' + errKey(r.authorizeError)) + ' rows:' +
      r.rows.map(rowsKey).join(';');
  }
  log.debug("Leaving verdict().");
  return out;
}

async function sectionA(t, B) {
  log.debug("Entering sectionA().");
  const S = JSON.parse(fs.readFileSync(path.join(SAMPLES, 'samples.json')));
  const root = Buffer.from(S.root_public_key, 'hex');
  let pass = 0;
  let total = 0;
  for (const tc of S.testcases) {
    const tok = fs.readFileSync(path.join(SAMPLES, tc.filename))
      .toString('base64url');
    for (const name of Object.keys(tc.validations)) {
      const v = tc.validations[name];
      total++;
      const r = JSON.parse(await B.authorize(tok, 0, root,
                                             v.authorizer_code || '', [], [],
                                             LIMITS));
      let got;
      if (!r.ok) {
        got = { Err: r.error };
      } else if (r.authorizeError === null) {
        got = { Ok: r.policy };
      } else {
        got = { Err: r.authorizeError };
      }
      const exp = v.result;
      const label = 'A ' + tc.filename + (name ? ' (' + name + ')' : '');
      if (tc.filename === 'test035_ffi.bc') {
        t.equal(JSON.stringify(got), '{"Err":{"Execution":' +
                '"UndefinedExtern"}}', label + ' is refused by design: ' +
                'no external function is registered');
        continue;
      }
      let same;
      if (exp.Ok !== undefined) {
        same = got.Ok === exp.Ok;
      } else if (exp.Err.FailedLogic || exp.Err.Execution) {
        same = JSON.stringify(got.Err) === JSON.stringify(exp.Err);
      } else {
        same = !!got.Err && Object.keys(got.Err)[0] ===
               Object.keys(exp.Err)[0];
      }
      t.check(same, label + ' gives ' + JSON.stringify(exp).slice(0, 80),
              'got ' + JSON.stringify(got).slice(0, 600));
      if (same) {
        pass++;
      }
    }
  }
  t.check(pass === total - 1, 'A ' + pass + ' of ' + total + ' sample ' +
          'validations give their expected result, the one left refused ' +
          'by design');
  log.info({ samples: S.testcases.length, validations: total, pass: pass },
           'biscuit samples');
  log.debug("Leaving sectionA().");
}

async function sectionB(t, B, bg) {
  log.debug("Entering sectionB().");
  const k = keyPair();
  const wsk = bg.PrivateKey.fromBytes(new Uint8Array(k.d),
                                      bg.SignatureAlgorithm.Ed25519);
  const wpk = bg.PublicKey.fromBytes(new Uint8Array(k.x),
                                     bg.SignatureAlgorithm.Ed25519);
  const stats = { agree: 0, disagree: 0, oracleTimeouts: 0,
                  oracleUnavailable: 0 };
  const start = Number(process.env.STS_BISCUIT_DIFF_SEED ||
                       (Date.now() % 100000));
  for (let seed = start; seed < start + DIFF_COUNT; seed++) {
    const p = gen.generator(seed).program();
    const m = JSON.parse(await B.mint(0, k.d, p.authority, []));
    let ntok = m.ok && m.value;
    if (ntok && p.block) {
      const a = JSON.parse(await B.attenuate(ntok, 0, k.x, p.block, []));
      ntok = a.ok && a.value;
    }
    let wtok = null;
    try {
      const b = bg.Biscuit.builder();
      b.addCode(p.authority);
      let tok = b.build(wsk);
      if (p.block) {
        const bb = bg.Biscuit.block_builder();
        bb.addCode(p.block);
        tok = tok.appendBlock(bb);
      }
      wtok = tok.toBase64();
    } catch (e) {
      log.debug("Caught in sectionB(): " + JSON.stringify(e));
    }
    if (!ntok || !wtok) {
      stats.disagree++;
      t.bad('B seed ' + seed + ' both engines mint and attenuate it',
            JSON.stringify(m) + ' / ' + (wtok ? 'ok' : 'reference refused'));
      continue;
    }
    let answers = [await nativeAuth(B, ntok, k.x, p),
                   await nativeAuth(B, wtok, k.x, p),
                   wasmAuth(bg, ntok, wpk, p, stats),
                   wasmAuth(bg, wtok, wpk, p, stats)].map(verdict);
    // A reference answer that is still its spurious Timeout after twenty
    // tries is no answer: that half is left out, and counted.
    const kept = answers.filter(function (a, i) {
      return i < 2 || !/"Timeout"/.test(a);
    });
    if (kept.length < answers.length) {
      stats.oracleUnavailable++;
      answers = kept;
    }
    if (answers.every(function (a) {
      return a === answers[0];
    })) {
      stats.agree++;
    } else {
      stats.disagree++;
      t.bad('B seed ' + seed + ': native(native), native(reference), ' +
            'reference(native), reference(reference) agree',
            answers.join('\n') + '\n' + JSON.stringify(p));
    }
  }
  t.check(stats.disagree === 0, 'B ' + stats.agree + ' of ' + DIFF_COUNT +
          ' random programs (seeds from ' + start + ') get one answer from ' +
          'both engines on both engines\' tokens (' + stats.oracleTimeouts +
          ' spurious reference timeouts retried; the reference gave no ' +
          'answer for ' + stats.oracleUnavailable + ')');
  t.check(stats.oracleUnavailable <= DIFF_COUNT / 50, 'B the reference ' +
          'answered for all but at most 2% of the programs');
  log.info({ programs: DIFF_COUNT, seed: start, agree: stats.agree,
             disagree: stats.disagree,
             oracleTimeouts: stats.oracleTimeouts,
             oracleUnavailable: stats.oracleUnavailable },
           'biscuit differential');
  log.debug("Leaving sectionB().");
}

// THE SERVICE'S AUTHORITY BLOCK IS gnap/token_biscuit.ts's OWN (#2413's
// integration review, S6): the module mints a token for this model with
// this key, through crypto.js and this engine, and section C reads it. It
// was a hand copy of the module's program until then, which would have
// gone on passing while the module changed.
// A key thumbprint of the RFC 7638 shape (43 base64url characters), which
// the token model requires.
const SERVICE_JKT = nodeCrypto.createHash('sha256').update('service key')
  .digest('base64url');

async function serviceToken(now) {
  log.debug("Entering serviceToken().");
  const biscuit = require('../gnap/token_biscuit');
  const pair = nodeCrypto.generateKeyPairSync('ed25519');
  const model = {
    jti: 'jti-1', iss: 'https://as.example', sub: 'urn:uuid:1',
    aud: ['rs-a'], instanceId: 'inst-1',
    access: [{ type: 'photo-api', actions: ['read'],
               limits: { count: 10 } }],
    flags: ['durable'], cnf: { jkt: SERVICE_JKT },
    iat: now, nbf: null, exp: now + 600, label: null,
    act: { sub: 'rs-0' }, grant: null
  };
  const minted = await biscuit.mint(model, { privateKey: pair.privateKey });
  log.debug("Leaving serviceToken().");
  return {
    k: { d: Buffer.from(pair.privateKey.export({ format: 'jwk' }).d,
                        'base64url'),
         x: Buffer.from(pair.publicKey.export({ format: 'jwk' }).x,
                        'base64url') },
    m: minted && minted.value ? { ok: true, value: minted.value,
                                  revocationIds: minted.revocationIds } :
      { ok: false, refusal: minted }
  };
}

function serviceAuthorizer(nowIso, jkt, rs, action) {
  log.debug("Entering serviceAuthorizer().");
  const lines = ['time(' + nowIso + ');'];
  lines.push(rs ? 'rs("' + rs + '");' : 'rs($a) <- audience($a);');
  if (jkt) {
    lines.push('presented_key("jkt", "' + jkt + '");');
  }
  if (action) {
    lines.push('request_action(0, "' + action + '");');
  }
  lines.push('allow if true;');
  log.debug("Leaving serviceAuthorizer().");
  return lines.join('\n');
}

const QUERIES = ['data($v) <- gnap_token($v)', 'data($v) <- issued_at($v)',
                 'data($v) <- subject($v)', 'data($i, $v) <- audience_at(' +
                 '$i, $v)', 'data($i, $j) <- access($i, $j)',
                 'data($i, $n) <- access_limit_count($i, $n)',
                 'data($v) <- cnf_jkt($v)', 'data($v) <- bearer($v)'];

async function sectionC(t, B, bg) {
  log.debug("Entering sectionC().");
  const now = 1893456000;   /* 2030-01-01T00:00:00Z */
  const nowIso = '2030-01-01T00:05:00Z';
  const service = await serviceToken(now);
  const k = service.k;
  const m = service.m;
  t.check(m.ok && /^[A-Za-z0-9_-]+={0,2}$/.test(m.value) &&
          m.revocationIds.length === 1 &&
          /^[0-9a-f]{128}$/.test(m.revocationIds[0]),
          'C the service\'s authority block mints: token68 text, one ' +
          'hex revocation identifier', JSON.stringify(m).slice(0, 300));
  const ok = JSON.parse(await B.authorize(m.value, 0, k.x,
    serviceAuthorizer(nowIso, SERVICE_JKT, 'rs-a'), [], QUERIES, LIMITS));
  t.check(ok.ok && ok.authorizeError === null && ok.queryError === null,
          'C it authorizes with the right key, audience and time',
          JSON.stringify(ok).slice(0, 400));
  // The operation budget's argument: the service's own token, its checks
  // and the model's queries cost a few dozen units, against a default of
  // 1,000,000 (BSC_DEFAULT_MAX_OPS).
  log.info({ work: ok.work }, 'biscuit service-token work');
  t.check(ok.work > 0 && ok.work < 1000,
          'C the service\'s own token costs ' + ok.work + ' operation ' +
          'units, under a thousandth of the default budget');
  const rows = ok.ok ? ok.rows : [];
  t.equal(JSON.stringify(rows[0]), '[["jti-1"]]', 'C gnap_token is a string');
  t.equal(JSON.stringify(rows[1]), '[[{"d":' + now + '}]]',
          'C issued_at is a date of the given seconds');
  t.equal(JSON.stringify(rows[3]), '[[{"i":"0"},"rs-a"]]',
          'C audience_at is (integer, string)');
  t.equal(JSON.stringify(rows[5]), '[[{"i":"0"},{"i":"10"}]]',
          'C access_limit_count is (integer, integer)');
  t.equal(JSON.stringify(rows[7]), '[]', 'C a query with no facts is empty');
  const refusals = [
    ['another key', serviceAuthorizer(nowIso, 'thumb-2', 'rs-a'), 0],
    ['another audience', serviceAuthorizer(nowIso, SERVICE_JKT, 'rs-b'), 2],
    ['after expiry', serviceAuthorizer('2030-01-01T00:20:00Z', SERVICE_JKT,
                                       'rs-a'), 1]
  ];
  for (const c of refusals) {
    const r = JSON.parse(await B.authorize(m.value, 0, k.x, c[1], [], [],
                                           LIMITS));
    const checks = r.ok && r.authorizeError && r.authorizeError.FailedLogic &&
      r.authorizeError.FailedLogic.Unauthorized.checks;
    t.check(Array.isArray(checks) && checks.length === 1 &&
            checks[0].Block.block_id === 0 &&
            checks[0].Block.check_id === c[2],
            'C ' + c[0] + ' fails authority check ' + c[2],
            JSON.stringify(r).slice(0, 400));
  }
  // The reference reads the native token, and attenuates it; this engine
  // reads the reference's attenuation, and attenuates again.
  const wpk = bg.PublicKey.fromBytes(new Uint8Array(k.x),
                                     bg.SignatureAlgorithm.Ed25519);
  const wtoken = bg.Biscuit.fromBase64(m.value, wpk);
  const mine = JSON.parse(await B.inspect(m.value, 0, k.x));
  const lines = function (text) {
    log.debug("Entering lines().");
    log.debug("Leaving lines().");
    return String(text).split('\n').filter(Boolean).length;
  };
  t.check(mine.ok && lines(wtoken.getBlockSource(0)) > 10 &&
          lines(wtoken.getBlockSource(0)) ===
            lines(mine.blockInfo[0].source),
          'C the reference reads the native authority block, statement ' +
          'for statement as this engine prints it');
  const wb = bg.Biscuit.block_builder();
  wb.addCode('check if rs($r), $r == "rs-a";');
  const wAtt = wtoken.appendBlock(wb).toBase64();
  const nAtt = JSON.parse(await B.attenuate(wAtt, 0, k.x,
    'reject if request_action($i, $a), $a != "read";', []));
  t.check(nAtt.ok, 'C this engine attenuates the reference\'s attenuation',
          JSON.stringify(nAtt));
  const read = JSON.parse(await B.authorize(nAtt.value, 0, k.x,
    serviceAuthorizer(nowIso, SERVICE_JKT, 'rs-a', 'read'), [], [], LIMITS));
  const write = JSON.parse(await B.authorize(nAtt.value, 0, k.x,
    serviceAuthorizer(nowIso, SERVICE_JKT, 'rs-a', 'write'), [], [], LIMITS));
  t.check(read.ok && read.authorizeError === null && read.blocks === 3,
          'C the three-block token allows a read', JSON.stringify(read));
  t.check(write.ok && write.authorizeError &&
          JSON.stringify(write.authorizeError).indexOf('"block_id":2') > 0,
          'C and refuses a write at block 2', JSON.stringify(write));
  const back = bg.Biscuit.fromBase64(nAtt.value, wpk);
  const ab = new bg.AuthorizerBuilder();
  ab.addCode(serviceAuthorizer(nowIso, SERVICE_JKT, 'rs-a', 'write'));
  let refused = false;
  try {
    ab.buildAuthenticated(back).authorizeWithLimits(LIMITS);
  } catch (e) {
    log.debug("Caught in sectionC(): " + JSON.stringify(e));
    refused = !!(e && e.FailedLogic);
  }
  t.check(refused, 'C the reference refuses the same write on that token');
  const sealedTry = JSON.parse(await B.attenuate(
    bg.Biscuit.fromBase64(m.value, wpk).sealToken().toBase64(), 0, k.x,
    'check if true;', []));
  t.check(!sealedTry.ok && sealedTry.error.Format &&
          sealedTry.error.Format.Sealed, 'C a sealed token is not attenuated',
          JSON.stringify(sealedTry));
  const policy = JSON.parse(await B.attenuate(m.value, 0, k.x,
                                              'allow if true;', []));
  t.check(!policy.ok && policy.error.Language,
          'C an attenuation block may not hold a policy');
  log.debug("Leaving sectionC().");
}

async function expectRun(B, k, block, authorizer, limits) {
  log.debug("Entering expectRun().");
  const m = JSON.parse(await B.mint(0, k.d, block, []));
  const started = Date.now();
  const r = JSON.parse(await B.authorize(m.value, 0, k.x, authorizer, [],
                                         [], limits));
  log.debug("Leaving expectRun().");
  return { r: r, ms: Date.now() - started };
}

async function sectionD(t, B) {
  log.debug("Entering sectionD().");
  const k = keyPair();
  const many = 'n(0); n(1); n(2); n(3); n(4); n(5); n(6); n(7); n(8); ' +
               'n(9); p($a, $b, $c) <- n($a), n($b), n($c);';
  const facts = await expectRun(B, k, many, 'allow if true;',
                                { max_facts: 100, max_iterations: 100,
                                  max_time_micro: 2000000 });
  t.equal(JSON.stringify(facts.r.authorizeError),
          '{"RunLimit":"TooManyFacts"}', 'D max_facts is a RunLimit refusal');
  const counter = 'step(0); next($a, $b) <- step($a), num($b), $b === ' +
                  '$a + 1; step($b) <- next($a, $b);';
  const nums = [];
  for (let i = 1; i <= 60; i++) {
    nums.push('num(' + i + ');');
  }
  const it = await expectRun(B, k, counter + nums.join(''),
                             'allow if true;',
                             { max_facts: 10000, max_iterations: 10,
                               max_time_micro: 2000000 });
  t.equal(JSON.stringify(it.r.authorizeError),
          '{"RunLimit":"TooManyIterations"}',
          'D max_iterations is a RunLimit refusal');
  const slowGrowth = await expectRun(B, k, counter + nums.join(''),
                                     'allow if true;',
                                     { max_facts: 80, max_iterations: 100,
                                       max_time_micro: 2000000 });
  t.equal(JSON.stringify(slowGrowth.r.authorizeError),
          '{"RunLimit":"TooManyFacts"}', 'D a world that passes max_facts ' +
          'two facts an iteration is refused too');
  const big = [];
  for (let i = 0; i < 60; i++) {
    big.push('m(' + i + ');');
  }
  const slow = await expectRun(B, k, big.join('') +
    'check if m($a), m($b), m($c), m($d), $a + $b + $c + $d < -1;',
    'allow if true;', { max_facts: 10000, max_iterations: 100,
                        max_time_micro: 20000, max_ops: 1e12 });
  t.equal(JSON.stringify(slow.r.authorizeError), '{"RunLimit":"Timeout"}',
          'D a 13-million-combination check meets a 20 ms budget');
  t.check(slow.ms < 1000, 'D and answers in under a second (' + slow.ms +
          ' ms)');
  const arithmetic = [
    ['9223372036854775807 + 1', 'Overflow'],
    ['-9223372036854775808 - 1', 'Overflow'],
    ['4611686018427387904 * 2', 'Overflow'],
    ['-9223372036854775808 / -1', 'Overflow'],
    ['1 / 0', 'DivideByZero'],
    ['("a" < 1)', 'InvalidType'],
    ['(1 === "a")', 'InvalidType']
  ];
  for (const c of arithmetic) {
    const r = await expectRun(B, k, 'check if ' + c[0] + ' !== 0;',
                              'allow if true;', LIMITS);
    t.equal(JSON.stringify(r.r.authorizeError),
            '{"Execution":"' + c[1] + '"}', 'D ' + c[0] + ' is ' + c[1]);
  }
  const stated = [];
  for (let i = 0; i < 150; i++) {
    stated.push('f(' + i + ');');
  }
  const capped = await expectRun(B, k, stated.join(''), 'allow if true;',
                                 { max_facts: 100, max_iterations: 100,
                                   max_time_micro: 2000000 });
  t.check(capped.r.authorizeError === null, 'D max_facts bounds what rules ' +
          'make, not what a block states (150 stated, cap 100: allowed, as ' +
          'the reference allows it)', JSON.stringify(capped.r));
  const shadow = await expectRun(B, k, 'n(1); check if n($p), ' +
                                 '{1}.any($p -> $p > 0);', 'allow if true;',
                                 LIMITS);
  t.equal(JSON.stringify(shadow.r.authorizeError),
          '{"Execution":"ShadowedVariable"}',
          'D a closure parameter named as a rule variable is ' +
          'ShadowedVariable, as the reference says');
  // `trusting previous` reads an earlier block's facts; without it a
  // block sees only the authority, the authorizer and itself.
  const m = JSON.parse(await B.mint(0, k.d, 'a(0);', []));
  const b1 = JSON.parse(await B.attenuate(m.value, 0, k.x, 'b(1);', []));
  for (const c of [['check if b(1) trusting previous;', true],
                   ['check if b(1);', false],
                   ['check if a(0);', true]]) {
    const b2 = JSON.parse(await B.attenuate(b1.value, 0, k.x, c[0], []));
    const r = JSON.parse(await B.authorize(b2.value, 0, k.x,
                                           'allow if true;', [], [], LIMITS));
    t.check((r.authorizeError === null) === c[1], 'D block 2\'s `' + c[0] +
            '` ' + (c[1] ? 'passes' : 'fails'), JSON.stringify(r));
  }
  log.debug("Leaving sectionD().");
}

async function sectionE(t, B) {
  log.debug("Entering sectionE().");
  const k = keyPair();
  const cases = [
    ['an unbound variable in a rule\'s head', 'a($x) <- b($y);'],
    ['a variable in a fact', 'a($x);'],
    ['a policy in a block', 'allow if true;'],
    ['a parameter nobody gave', 'a({missing});'],
    ['an extern:: call', 'check if "a".extern::f();'],
    ['chained comparisons', 'check if 1 < 2 < 3;'],
    ['an impossible date', 'a(2026-02-30T00:00:00Z);'],
    ['an unclosed string', 'a("x);'],
    ['an unknown method', 'check if "a".frobnicate();']
  ];
  for (const c of cases) {
    const r = JSON.parse(await B.mint(0, k.d, c[1], []));
    t.check(!r.ok && r.stage === 'library' && !!r.error.Language,
            'E ' + c[0] + ' is a Language error', JSON.stringify(r));
  }
  const deep = 'check if ' + '('.repeat(40) + 'true' + ')'.repeat(40) + ';';
  const r = JSON.parse(await B.mint(0, k.d, deep, []));
  t.check(!r.ok && !!r.error.Language, 'E parentheses 40 deep are refused ' +
          '(the depth limit)', JSON.stringify(r));
  log.debug("Leaving sectionE().");
}

async function sectionF(t, B) {
  log.debug("Entering sectionF().");
  const k = keyPair();
  const yes = [['file123.txt', 'file[0-9]+.txt'], ['aaabde', 'a*c?.e'],
               ['x-1', '^x\\-\\d$'], ['ab', 'a|b'], ['abc', '(?:ab){1}c'],
               ['éa', '^.a$'], ['a b', 'a\\sb']];
  const no = [['file1', 'file[0-9]+.txt'], ['abc', '^b'], ['ab', 'a{2}'],
              ['a\nb', 'a.b']];
  for (const c of yes.concat(no)) {
    const expected = yes.indexOf(c) >= 0;
    const src = 'check if ' + JSON.stringify(c[0]) + '.matches(' +
                JSON.stringify(c[1]) + ');';
    const r = await expectRun(B, k, src, 'allow if true;', LIMITS);
    t.check(expected ? r.r.authorizeError === null :
            !!(r.r.authorizeError && r.r.authorizeError.FailedLogic),
            'F ' + JSON.stringify(c[0]) + ' ' + (expected ? 'matches' :
            'does not match') + ' ' + JSON.stringify(c[1]),
            JSON.stringify(r.r));
  }
  for (const pat of ['(a)\\1', '(?=a)', '\\bword', '(?i)a', '[[:alpha:]]']) {
    const r = await expectRun(B, k, 'check if "a".matches(' +
                              JSON.stringify(pat) + ');', 'allow if true;',
                              LIMITS);
    t.equal(JSON.stringify(r.r.authorizeError),
            '{"Execution":"InvalidRegex"}', 'F ' + pat + ' is refused');
  }
  const hostile = await expectRun(B, k, 'check if "' + 'a'.repeat(5000) +
                                  '".matches("(a|a)*b");', 'allow if true;',
                                  LIMITS);
  t.check(hostile.r.ok && hostile.r.authorizeError &&
          hostile.r.authorizeError.FailedLogic && hostile.ms < 1000,
          'F (a|a)*b over 5000 a is answered (no match) in ' + hostile.ms +
          ' ms', JSON.stringify(hostile.r).slice(0, 200));
  log.debug("Leaving sectionF().");
}

async function sectionG(t, B) {
  log.debug("Entering sectionG().");
  const k = keyPair();
  const tokens = [];
  for (let i = 0; i < 50; i++) {
    const m = JSON.parse(await B.mint(0, k.d, 'n(' + i + '); check if ' +
                                      'want($w), n($w);', []));
    tokens.push(m.value);
  }
  const answers = await Promise.all(tokens.map(function (tok, i) {
    return B.authorize(tok, 0, k.x, 'want(' + (i % 2 ? i : i + 1) +
                       '); allow if true;', [], ['data($n) <- n($n)'],
                       LIMITS);
  }));
  let right = 0;
  answers.forEach(function (a, i) {
    const r = JSON.parse(a);
    const allowed = r.authorizeError === null;
    if (allowed === (i % 2 === 1) &&
        JSON.stringify(r.rows[0]) === '[[{"i":"' + i + '"}]]') {
      right++;
    }
  });
  t.equal(right, 50, 'G fifty concurrent authorizations each answer for ' +
          'their own token');
  log.debug("Leaving sectionG().");
}

// #2413's security review: expression evaluation is bounded by the clock
// AND by a budget of operations that does not depend on it, and nothing is
// answered after the deadline.
const LIST32 = '[' + Array.from({ length: 32 }, function (v, i) {
  return i + 1;
}).join(',') + ']';

function nestedQuantifiers(levels) {
  log.debug("Entering nestedQuantifiers().");
  const vars = 'abcdefgh';
  let body = 'true';
  for (let i = levels - 1; i >= 0; i--) {
    body = LIST32 + '.all($' + vars[i] + ' -> ' + body + ')';
  }
  log.debug("Leaving nestedQuantifiers().");
  return 'check if ' + body + ';';
}

function chainedIntersections(chain, checks) {
  log.debug("Entering chainedIntersections().");
  const set = '{' + Array.from({ length: 1024 }, function (v, i) {
    return i;
  }).join(',') + '}';
  let e = '$s';
  for (let i = 0; i < chain; i++) {
    e += '.intersection($s)';
  }
  let out = 's(' + set + ');';
  for (let k = 0; k < checks; k++) {
    out += 'check if s($s), ' + e + '.length() == 1024;';
  }
  log.debug("Leaving chainedIntersections().");
  return out;
}

async function sectionH(t, B) {
  log.debug("Entering sectionH().");
  const k = keyPair();
  const unlimitedOps = 1e12;
  // 1. Six nested quantifiers over 32 elements: 32^6 closure calls. With
  // the operation budget lifted, the CLOCK stops it, within the budget.
  const nested = await expectRun(B, k, nestedQuantifiers(6), 'allow if true;',
                                 { max_facts: 10000, max_iterations: 100,
                                   max_time_micro: 200000,
                                   max_ops: unlimitedOps });
  t.equal(JSON.stringify(nested.r.authorizeError), '{"RunLimit":"Timeout"}',
          'H six nested quantifiers meet a 200 ms budget');
  t.check(nested.ms < 700, 'H ... and answer within the budget and its ' +
          'slack (' + nested.ms + ' ms, 200 ms budget)');
  // 2. A 1024-element set intersected with itself seventy times in each of
  // 32 checks.
  const sets = await expectRun(B, k, chainedIntersections(70, 32),
                               'allow if true;',
                               { max_facts: 10000, max_iterations: 100,
                                 max_time_micro: 200000,
                                 max_ops: unlimitedOps });
  t.equal(JSON.stringify(sets.r.authorizeError), '{"RunLimit":"Timeout"}',
          'H chained intersections of a 1024-element set meet a 200 ms ' +
          'budget');
  t.check(sets.ms < 700, 'H ... and answer within the budget and its slack ' +
          '(' + sets.ms + ' ms)');
  // 3. Under the default operation budget, both are refused by it, long
  // before a five-second clock.
  for (const c of [['nested quantifiers', nestedQuantifiers(6)],
                   ['chained intersections', chainedIntersections(70, 32)]]) {
    const r = await expectRun(B, k, c[1], 'allow if true;',
                              { max_facts: 10000, max_iterations: 100,
                                max_time_micro: 5000000 });
    t.equal(JSON.stringify(r.r.authorizeError),
            '{"RunLimit":"TooManyOperations"}',
            'H ' + c[0] + ' are refused by the default operation budget');
    t.check(r.ms < 1000, 'H ... in ' + r.ms + ' ms, not the five-second ' +
            'clock');
  }
  // 4. The budget counts every operation: a hundred bindings each adding
  // one a hundred times is about 20,000 operations, refused under 5,000 and
  // answered under the default, which reports the work it did.
  const facts = [];
  for (let i = 0; i < 100; i++) {
    facts.push('n(' + i + ');');
  }
  const sum = 'check all n($x), $x' + ' + 1'.repeat(100) + ' > -1;';
  const small = await expectRun(B, k, facts.join('') + sum, 'allow if true;',
                                { max_facts: 10000, max_iterations: 100,
                                  max_time_micro: 5000000, max_ops: 5000 });
  t.equal(JSON.stringify(small.r.authorizeError),
          '{"RunLimit":"TooManyOperations"}',
          'H 20,000 arithmetic operations are refused under max_ops 5000');
  const enough = await expectRun(B, k, facts.join('') + sum, 'allow if true;',
                                 { max_facts: 10000, max_iterations: 100,
                                   max_time_micro: 5000000 });
  t.check(enough.r.authorizeError === null && enough.r.work > 5000 &&
          enough.r.work < 100000,
          'H ... and answered under the default budget, reporting the work ' +
          '(' + enough.r.work + ' units)', JSON.stringify(enough.r));
  // 5. Nothing is answered after the deadline: a budget of one microsecond
  // has passed before an authorization of two hundred facts and no
  // expression has read the clock even once.
  const authorizerFacts = [];
  for (let i = 0; i < 200; i++) {
    authorizerFacts.push('b(' + i + ');');
  }
  const late = await expectRun(B, k, 'a(1);', authorizerFacts.join('') +
                               'allow if a(1);',
                               { max_facts: 10000, max_iterations: 100,
                                 max_time_micro: 1 });
  t.equal(JSON.stringify(late.r.authorizeError), '{"RunLimit":"Timeout"}',
          'H an authorization finished after its deadline is a Timeout, ' +
          'not an answer');
  const lateQuery = JSON.parse(await B.authorize(
    JSON.parse(await B.mint(0, k.d, 'a(1);', [])).value, 0, k.x,
    authorizerFacts.join('') + 'allow if true;', [], ['data($x) <- a($x)'],
    { max_facts: 10000, max_iterations: 100, max_time_micro: 1 }));
  t.check(lateQuery.ok && lateQuery.rows.length === 0 &&
          JSON.stringify(lateQuery.queryError) === '{"RunLimit":"Timeout"}',
          'H ... and a query finished after it answers no rows',
          JSON.stringify(lateQuery));
  // 6. The regular expressions: a quantified empty group is compiled as
  // nothing, at once; and one pattern evaluated two thousand times is
  // compiled once, so the call's arena holds.
  const empties = await expectRun(B, k,
    'check if "x".matches("((((){1000}){1000}){1000}){1000}");',
    'allow if true;', { max_facts: 10000, max_iterations: 100,
                        max_time_micro: 5000000 });
  t.check(empties.r.authorizeError === null && empties.ms < 500,
          'H ((((){1000}){1000}){1000}){1000} compiles to nothing, in ' +
          empties.ms + ' ms', JSON.stringify(empties.r).slice(0, 200));
  const many = [];
  for (let i = 0; i < 2000; i++) {
    many.push('w("word' + i + '");');
  }
  const cached = await expectRun(B, k, many.join('') +
    'check all w($w), $w.matches("^[a-z]+[0-9]{1,4}$");', 'allow if true;',
    { max_facts: 10000, max_iterations: 100, max_time_micro: 5000000 });
  t.check(cached.r.ok && cached.r.authorizeError === null,
          'H one pattern evaluated 2000 times is compiled once and the ' +
          'authorization answers', JSON.stringify(cached.r).slice(0, 300));
  log.debug("Leaving sectionH().");
}

async function run(t) {
  log.debug("Entering run().");
  if (!fs.existsSync(ADDON) ||
      !fs.existsSync(path.join(SAMPLES, 'samples.json'))) {
    t.bad('the biscuit addon and the samples are in this image',
          ADDON + ', ' + SAMPLES);
    log.debug("Leaving run(). Missing.");
    return;
  }
  const B = require(ADDON);
  const bg = await oracleKit.oracle();
  await sectionA(t, B);
  await sectionB(t, B, bg);
  await sectionC(t, B, bg);
  await sectionD(t, B);
  await sectionE(t, B);
  await sectionF(t, B);
  await sectionG(t, B);
  await sectionH(t, B);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'biscuit_native_datalog',
  describe: 'The native Biscuit engine\'s Datalog and authorizer, against ' +
            'the samples and differentially against the reference (#2413)',
  run: run
};
