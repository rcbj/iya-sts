// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/biscuit_native_format.js
//
// ---------------------------------------------------------------------------
// THIS SERVICE'S BISCUIT ENGINE: THE WIRE FORMAT AND THE SIGNATURES (#2413,
// phase 1).
//
// `common/crypto_impl/biscuit/biscuit.node`, built by build-native.sh in
// this image, against the official samples (biscuit-auth/biscuit
// samples/current, fetched into STS_BISCUIT_SAMPLES_DIR at a pinned commit)
// and against the reference implementation (`tools/biscuit_oracle.js`):
//
//   A. EVERY SAMPLE DECODES AND VERIFIES AS THE SAMPLES SAY: the five whose
//      expected result is a format error (another root key, a signature of
//      the wrong size, a random block, a wrong signature, reordered blocks)
//      are refused with that error; the other 33 verify, v0 and v1 payloads,
//      third-party blocks' external signatures, secp256r1 keys and a sealed
//      token among them, and each one's revocation identifiers are the
//      sample's.
//   B. THE ENCODER AND THE SIGNER: every sample without a third-party block
//      is rebuilt — its Datalog re-encoded by this engine, signed in a new
//      chain (payload v1) — and the rebuilt token verifies here, under the
//      new root only, AND in the reference implementation, whose printed
//      source of each block is the sample's own Datalog.
//   C. A TOKEN THE REFERENCE IMPLEMENTATION MINTED verifies here with the
//      same revocation identifiers, and one it attenuated too.
//   D. TAMPERING: a byte of a signature, of a block, of the proof or of a
//      key changed; a block dropped; a truncated token; the proof swapped
//      for another token's; text that is not base64url; a token longer than
//      the engine accepts; a root key of the wrong size — each refused, at
//      the stage its own sentence names, and none of them crashes.
//   E. WHAT THE DECODER REFUSES, on tokens written HERE, byte by byte, and
//      signed with node's own Ed25519 (payload v0), so each differs from a
//      good token in one thing: a block declaring a default symbol, or one
//      an earlier block declared; an expression leaving two values on the
//      stack; Datalog versions 2 and 7, and none; a variable in a fact; a
//      symbol index past the table. The good token beside them (the
//      control) verifies, and so does a `reject if` in a block declaring
//      3.0, which the reference implementation writes and reads too.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const bunyan = require('bunyan');
const oracleKit = require('./tools/biscuit_oracle');

const log = bunyan.createLogger({ name: 'biscuit_native_format',
  level: process.env.STS_LOG_LEVEL || 'info' });

// STS_BISCUIT_ADDON names another build of it (a developer's, outside the
// tree); the image's is the default.
const ADDON = process.env.STS_BISCUIT_ADDON ||
  path.join(__dirname, '..', 'common', 'crypto_impl', 'biscuit',
            'biscuit.node');
const SAMPLES = process.env.STS_BISCUIT_SAMPLES_DIR || '/opt/biscuit-samples';

function samples() {
  log.debug("Entering samples().");
  const doc = JSON.parse(fs.readFileSync(path.join(SAMPLES,
                                                   'samples.json')));
  log.debug("Leaving samples().");
  return doc;
}

function tokenText(file) {
  log.debug("Entering tokenText().");
  log.debug("Leaving tokenText().");
  return fs.readFileSync(path.join(SAMPLES, file)).toString('base64url');
}

function ed25519() {
  log.debug("Entering ed25519().");
  const pair = nodeCrypto.generateKeyPairSync('ed25519');
  const d = Buffer.from(pair.privateKey.export({ format: 'jwk' }).d,
                        'base64url');
  const x = Buffer.from(pair.publicKey.export({ format: 'jwk' }).x,
                        'base64url');
  log.debug("Leaving ed25519().");
  return { d: d, x: x };
}

// The protobuf fields of one message, enough to take a token apart for D.
function fields(buf) {
  log.debug("Entering fields().");
  let i = 0;
  const out = [];
  // A hot path: one call per field of every message this file takes apart,
  // so no Entering/Leaving pair, which would drown the log.
  function varint() {
    let r = 0n;
    let s = 0n;
    for (;;) {
      const b = buf[i++];
      r |= BigInt(b & 0x7f) << s;
      s += 7n;
      if (!(b & 0x80)) {
        return r;
      }
    }
  }
  while (i < buf.length) {
    const start = i;
    const key = Number(varint());
    if ((key & 7) === 0) {
      out.push({ field: key >> 3, value: varint(), start: start, end: i });
    } else {
      const len = Number(varint());
      out.push({ field: key >> 3, bytes: buf.slice(i, i + len),
                 start: start, end: i + len, dataStart: i });
      i += len;
    }
  }
  log.debug("Leaving fields().");
  return out;
}

async function sectionA(t, B, S, root) {
  log.debug("Entering sectionA().");
  const formatFailures = [];
  for (const tc of S.testcases) {
    const validation = Object.values(tc.validations)[0];
    const expected = validation.result;
    const r = JSON.parse(await B.inspect(tokenText(tc.filename), 0, root));
    if (expected.Err && expected.Err.Format) {
      formatFailures.push(tc.filename);
      const want = Object.keys(expected.Err.Format)[0];
      t.check(!r.ok && r.stage === 'parse' && r.error.Format &&
              Object.keys(r.error.Format)[0] === want,
              'A ' + tc.filename + ' is refused as ' + want,
              JSON.stringify(r).slice(0, 300));
    } else {
      t.check(r.ok, 'A ' + tc.filename + ' decodes and verifies',
              JSON.stringify(r).slice(0, 300));
      t.equal(r.ok && JSON.stringify(r.revocationIds),
              JSON.stringify(validation.revocation_ids),
              'A ' + tc.filename + ' has the sample\'s revocation ids');
      t.equal(r.ok && r.blocks, tc.token.length,
              'A ' + tc.filename + ' has ' + tc.token.length + ' block(s)');
    }
  }
  t.equal(formatFailures.length, 5, 'A five samples expect a format error');
  log.debug("Leaving sectionA().");
}

async function sectionB(t, B, S, root, bg) {
  log.debug("Entering sectionB().");
  const fresh = ed25519();
  const other = ed25519();
  let rebuilt = 0;
  for (const tc of S.testcases) {
    const validation = Object.values(tc.validations)[0];
    if (validation.result.Err && validation.result.Err.Format) {
      continue;
    }
    const thirdParty = tc.token.some(function (b) {
      return b.external_key;
    });
    const r = JSON.parse(await B.rebuild(tokenText(tc.filename), 0, root,
                                         fresh.d));
    if (thirdParty) {
      t.check(!r.ok, 'B ' + tc.filename + ' (third-party) is not re-signed',
              JSON.stringify(r));
      continue;
    }
    rebuilt++;
    t.check(r.ok, 'B ' + tc.filename + ' rebuilds', JSON.stringify(r));
    if (!r.ok) {
      continue;
    }
    const mine = JSON.parse(await B.inspect(r.value, 0, fresh.x));
    t.check(mine.ok && mine.blockInfo.every(function (b) {
      return b.signatureVersion === 1;
    }), 'B ' + tc.filename + ' rebuilt verifies here, payload v1',
    JSON.stringify(mine).slice(0, 300));
    const wrong = JSON.parse(await B.inspect(r.value, 0, other.x));
    t.check(!wrong.ok, 'B ' + tc.filename + ' rebuilt refuses another root');
    try {
      const token = bg.Biscuit.fromBase64(r.value, bg.PublicKey.fromBytes(
        new Uint8Array(fresh.x), bg.SignatureAlgorithm.Ed25519));
      let same = true;
      for (let i = 0; i < tc.token.length; i++) {
        if (token.getBlockSource(i).trim() !== tc.token[i].code.trim()) {
          same = false;
        }
      }
      t.check(same, 'B ' + tc.filename + ' the reference prints the ' +
              'sample\'s Datalog from the rebuilt token');
      token.free();
    } catch (e) {
      log.debug("Caught in sectionB(): " + JSON.stringify(e));
      t.bad('B ' + tc.filename + ' the reference verifies the rebuilt token',
            JSON.stringify(e));
    }
  }
  t.check(rebuilt >= 28, 'B at least 28 samples were rebuilt (' + rebuilt +
          ')');

  // #2413's security review: a P-256 signature this engine writes has a low
  // s, so the revocation identifier it writes is the canonical one of the
  // two the signature has. test036's second block is signed after a P-256
  // next key; thirty-two rebuilds (a fresh random k each) leave a signer
  // that does not normalise a 2^-32 chance of passing. The verifier still
  // accepts a high s, which the sample itself carries (A above).
  const P256_HALF_N = BigInt('0x7fffffff800000007fffffffffffffffde737d56' +
                             'd38bcf4279dce5617e3192a8');
  let p256Signatures = 0;
  let highS = 0;
  for (let i = 0; i < 32; i++) {
    const r = JSON.parse(await B.rebuild(tokenText('test036_secp256r1.bc'), 0,
                                         root, fresh.d));
    const mine = r.ok ? JSON.parse(await B.inspect(r.value, 0, fresh.x)) :
      { ok: false };
    if (!mine.ok) {
      highS++;
      continue;
    }
    mine.revocationIds.forEach(function (hex) {
      const der = Buffer.from(hex, 'hex');
      // An Ed25519 signature is 64 bytes and may begin with 0x30 too.
      if (der.length === 64 || der[0] !== 0x30) {
        return;
      }
      p256Signatures++;
      const rlen = der[3];
      const slen = der[5 + rlen];
      const s = BigInt('0x' + der.slice(6 + rlen, 6 + rlen + slen)
        .toString('hex'));
      if (s > P256_HALF_N) {
        highS++;
      }
    });
  }
  t.check(p256Signatures === 32 && highS === 0,
          'B every P-256 signature this engine writes has a low s (32 ' +
          'rebuilds of test036)',
          p256Signatures + ' P-256 signature(s), ' + highS + ' high or ' +
          'unreadable');
  log.debug("Leaving sectionB().");
}

async function sectionC(t, B, bg) {
  log.debug("Entering sectionC().");
  const kp = new bg.KeyPair(bg.SignatureAlgorithm.Ed25519);
  const x = Buffer.alloc(32);
  kp.getPublicKey().toBytes(x);
  const builder = bg.Biscuit.builder();
  builder.addCodeWithParameters(
    'gnap_token({p0}); issuer("https://as.example"); ' +
    'expires({p1}); check if time($t), $t < {p1};',
    { p0: 'jti-1', p1: { date: '2030-01-01T00:00:00Z' } }, {});
  const token = builder.build(kp.getPrivateKey());
  const ids = token.getRevocationIdentifiers().map(String);
  const r = JSON.parse(await B.inspect(token.toBase64(), 0, x));
  t.check(r.ok, 'C a token the reference minted verifies here',
          JSON.stringify(r));
  t.equal(r.ok && JSON.stringify(r.revocationIds), JSON.stringify(ids),
          'C with the reference\'s revocation identifiers');
  const block = bg.Biscuit.block_builder();
  block.addCode('check if rs($r), $r == "rs-a";');
  const attenuated = token.appendBlock(block);
  const a = JSON.parse(await B.inspect(attenuated.toBase64(), 0, x));
  t.check(a.ok && a.blocks === 2 && a.blockInfo[1].version === 6,
          'C one it attenuated verifies here (block 1 is Datalog v3.3)',
          JSON.stringify(a));
  token.free();
  attenuated.free();
  log.debug("Leaving sectionC().");
}

async function refused(B, text, key) {
  log.debug("Entering refused().");
  const r = JSON.parse(await B.inspect(text, 0, key));
  log.debug("Leaving refused().");
  return r;
}

async function sectionD(t, B, S, root) {
  log.debug("Entering sectionD().");
  const raw = fs.readFileSync(path.join(SAMPLES, 'test001_basic.bc'));
  const top = fields(raw);
  const authority = top.find(function (f) {
    return f.field === 2;
  });
  const inner = fields(authority.bytes);
  const sig = inner.find(function (f) {
    return f.field === 3;
  });
  const data = inner.find(function (f) {
    return f.field === 1;
  });
  const proof = top.find(function (f) {
    return f.field === 4;
  });
  function flipped(offset) {
    log.debug("Entering flipped().");
    const copy = Buffer.from(raw);
    copy[offset] ^= 0x01;
    log.debug("Leaving flipped().");
    return copy.toString('base64url');
  }
  const base = authority.dataStart;
  const cases = [
    ['a signature byte', flipped(base + sig.dataStart + 10), 'Signature'],
    ['a block byte', flipped(base + data.dataStart + 3), null],
    ['a proof byte', flipped(proof.dataStart + 5), null],
    ['the second block dropped',
     Buffer.concat(top.filter(function (f) {
       return f.field !== 3;
     }).map(function (f) {
       return raw.slice(f.start, f.end);
     })).toString('base64url'), null],
    ['a truncated token', raw.slice(0, raw.length - 7).toString('base64url'),
     null],
    ['text that is not base64url', 'not*base64', 'DeserializationError'],
    ['a token longer than the engine accepts', 'A'.repeat(70000),
     'DeserializationError']
  ];
  const other = fs.readFileSync(path.join(SAMPLES, 'test012_authority_' +
                                          'caveats.bc'));
  const otherProof = fields(other).find(function (f) {
    return f.field === 4;
  });
  cases.push(['the proof swapped for another token\'s',
              Buffer.concat([raw.slice(0, proof.start),
                             other.slice(otherProof.start,
                                         otherProof.end)])
                .toString('base64url'), null]);
  for (const c of cases) {
    const r = await refused(B, c[1], root);
    t.check(!r.ok && r.stage === 'parse' && !!r.error.Format,
            'D ' + c[0] + ' is refused as a format error',
            JSON.stringify(r).slice(0, 300));
    if (c[2]) {
      t.check(!r.ok && Object.keys(r.error.Format)[0] === c[2],
              'D ' + c[0] + ': ' + c[2]);
    }
  }
  const shortKey = await refused(B, tokenText('test001_basic.bc'),
                                 root.slice(0, 31));
  t.check(!shortKey.ok && shortKey.stage === 'key',
          'D a 31-byte root key is refused at the key stage');
  const p256 = await refused(B, tokenText('test001_basic.bc'), root);
  t.check(p256.ok, 'D the unaltered token still verifies');
  log.debug("Leaving sectionD().");
}

// ---- E: a protobuf writer and a signer of our own ----------------------
function pbVarint(n) {
  log.debug("Entering pbVarint().");
  let v = BigInt(n);
  if (v < 0n) {
    v += 1n << 64n;
  }
  const out = [];
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v) {
      b |= 0x80;
    }
    out.push(b);
  } while (v);
  log.debug("Leaving pbVarint().");
  return Buffer.from(out);
}

function pbUint(field, n) {
  log.debug("Entering pbUint().");
  log.debug("Leaving pbUint().");
  return Buffer.concat([pbVarint(field * 8), pbVarint(n)]);
}

function pbBytes(field, bytes) {
  log.debug("Entering pbBytes().");
  const b = Buffer.from(bytes);
  log.debug("Leaving pbBytes().");
  return Buffer.concat([pbVarint(field * 8 + 2), pbVarint(b.length), b]);
}

// A Block: symbols, version, then raw fact/check bytes already encoded.
function block(symbols, version, rest) {
  log.debug("Entering block().");
  const parts = symbols.map(function (s) {
    return pbBytes(1, Buffer.from(s));
  });
  if (version !== null) {
    parts.push(pbUint(3, version));
  }
  log.debug("Leaving block().");
  return Buffer.concat(parts.concat(rest || []));
}

function termString(sym) {
  log.debug("Entering termString().");
  log.debug("Leaving termString().");
  return pbUint(3, sym);
}

function pred(name, terms) {
  log.debug("Entering pred().");
  log.debug("Leaving pred().");
  return Buffer.concat([pbUint(1, name)].concat(terms.map(function (t) {
    return pbBytes(2, t);
  })));
}

function fact(name, terms) {
  log.debug("Entering fact().");
  log.debug("Leaving fact().");
  return pbBytes(4, pbBytes(1, pred(name, terms)));
}

// A check whose one query has head `query` and the given expression ops.
function check(kind, ops) {
  log.debug("Entering check().");
  const expr = Buffer.concat(ops.map(function (op) {
    return pbBytes(1, op);
  }));
  const rule = Buffer.concat([pbBytes(1, pred(27, [])), pbBytes(3, expr)]);
  const parts = [pbBytes(1, rule)];
  if (kind) {
    parts.push(pbUint(2, kind));
  }
  log.debug("Leaving check().");
  return pbBytes(6, Buffer.concat(parts));
}

function opBool(b) {
  log.debug("Entering opBool().");
  log.debug("Leaving opBool().");
  return pbBytes(1, pbUint(6, b ? 1 : 0));
}

function keyPair() {
  log.debug("Entering keyPair().");
  const pair = nodeCrypto.generateKeyPairSync('ed25519');
  log.debug("Leaving keyPair().");
  return { pair: pair, raw: Buffer.from(pair.publicKey.export(
    { format: 'jwk' }).x, 'base64url'), d: Buffer.from(
    pair.privateKey.export({ format: 'jwk' }).d, 'base64url') };
}

// A token of these blocks' data, signed in a v0 chain from `root`.
function token(root, datas) {
  log.debug("Entering token().");
  let signer = root;
  const blocks = [];
  let next = null;
  for (const data of datas) {
    next = keyPair();
    const alg = Buffer.alloc(4);
    const payload = Buffer.concat([data, alg, next.raw]);
    const sig = nodeCrypto.sign(null, payload, signer.pair.privateKey);
    blocks.push(Buffer.concat([pbBytes(1, data),
      pbBytes(2, Buffer.concat([pbUint(1, 0), pbBytes(2, next.raw)])),
      pbBytes(3, sig)]));
    signer = next;
  }
  const out = Buffer.concat([pbBytes(2, blocks[0])].concat(
    blocks.slice(1).map(function (b) {
      return pbBytes(3, b);
    }), [pbBytes(4, pbBytes(1, next.d))]));
  log.debug("Leaving token().");
  return out.toString('base64url');
}

async function sectionE(t, B) {
  log.debug("Entering sectionE().");
  const root = keyPair();
  const good = block(['hello'], 3, [fact(1024, [termString(1024)]),
                                    check(0, [opBool(true)])]);
  const cases = [
    ['the control', [good], null],
    ['a block declaring a default symbol',
     [block(['read'], 3, [fact(0, [])])], 'SymbolTableOverlap'],
    ['a block declaring a symbol an earlier block declared',
     [good, block(['hello'], 3, [])], 'SymbolTableOverlap'],
    ['an expression leaving two values',
     [block([], 3, [check(0, [opBool(true), opBool(false)])])],
     'DeserializationError'],
    ['Datalog version 2', [block([], 2, [])], 'Version'],
    ['Datalog version 7', [block([], 7, [])], 'Version'],
    ['no Datalog version', [block([], null, [])], 'Version'],
    // Accepted, not refused: the reference implementation declares 3.0
    // for blocks holding 3.3's arrays, maps and get(), and its tokens
    // verify here (bsc_format.c, decode_block_bytes()).
    ['a reject if in a block declaring 3.0',
     [block([], 3, [check(2, [opBool(true)])])], null],
    ['a variable in a fact',
     [block(['v'], 3, [fact(1024, [pbUint(1, 1024)])])],
     'DeserializationError'],
    ['a symbol index past the table',
     [block([], 3, [fact(1030, [])])], 'DeserializationError']
  ];
  for (const c of cases) {
    const r = JSON.parse(await B.inspect(token(root, c[1]), 0, root.raw));
    if (!c[2]) {
      t.check(r.ok, 'E ' + c[0] + ' verifies', JSON.stringify(r));
      continue;
    }
    t.check(!r.ok && r.error.Format &&
            Object.keys(r.error.Format)[0] === c[2],
            'E ' + c[0] + ' is refused: ' + c[2],
            JSON.stringify(r).slice(0, 300));
  }
  log.debug("Leaving sectionE().");
}

async function run(t) {
  log.debug("Entering run().");
  if (!fs.existsSync(ADDON)) {
    t.bad('the biscuit addon is built in this image', ADDON + ' is missing');
    log.debug("Leaving run(). No addon.");
    return;
  }
  if (!fs.existsSync(path.join(SAMPLES, 'samples.json'))) {
    t.bad('the Biscuit samples are in this image',
          SAMPLES + ' has no samples.json');
    log.debug("Leaving run(). No samples.");
    return;
  }
  const B = require(ADDON);
  const S = samples();
  const root = Buffer.from(S.root_public_key, 'hex');
  const bg = await oracleKit.oracle();
  await sectionA(t, B, S, root);
  await sectionB(t, B, S, root, bg);
  await sectionC(t, B, bg);
  await sectionD(t, B, S, root);
  await sectionE(t, B);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'biscuit_native_format',
  describe: 'The native Biscuit engine decodes, verifies, re-encodes and ' +
            're-signs as the samples and the reference say (#2413)',
  run: run
};
