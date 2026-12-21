// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: macaroon_openssl.js
//
// ===========================================================================
// THE MACAROON CHAIN ON NODE'S OPENSSL IS THE npm PACKAGE'S, BYTE FOR BYTE,
// IN BOTH DIRECTIONS (ASVS 5.0.0 11.2.1, rcbj's decision of 2026-12-01).
//
// `common/crypto.js` computed GNAP's macaroon chain in the npm `macaroon`
// package (sjcl's JavaScript HMAC-SHA256) until that day, and computes it
// with node's HMAC now. Every macaroon a resource server holds was minted by
// the package, and a resource server may verify with the package (or any
// libmacaroons implementation), so the change is only correct if nothing
// moved. The package stays as a TEST-ONLY ORACLE (`tests/package.json`),
// and this file holds the two to each other:
//
//   A. the package's own published V2 vectors ("this is the key", "keyid"),
//      reproduced by `crypto.macaroonChainSignature()` and read by
//      `crypto.macaroonImport()`, and `encodeBinaryV2()` writing their bytes
//      again; the V1 signature vectors, whose chain is the same;
//   B. minted by the package, verified and read here — every caveat count
//      from 0 to 12 (the authority section's ceiling), text and bytes;
//   C. minted here, verified and read by the package, signatures equal;
//   D. attenuated across the two in both directions;
//   E. refused by both: a tampered caveat, a tampered identifier, a wrong
//      key, a truncated, extended or zeroed signature, a removed or
//      reordered caveat, a third-party caveat, a caveat that is not UTF-8,
//      a short root key;
//   F. the reader against the package's importer on every truncation of a
//      real encoding and on three flips of every byte: the same accept or
//      refuse, and the same data when both accept;
//   G. as source: no service file requires the package, the root manifest
//      does not declare it and the tests' pins it exactly, the derivation
//      constant is libmacaroons', and `macaroonVerify()` compares through
//      the constant-time helper and nothing else;
//   H. the format's description names OpenSSL and its version.
//
// In process, because every claim is a comparison of two implementations
// in one address space; nothing here is reachable over HTTP.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const oracle = require('macaroon');
const stsCrypto = require('../common/crypto');
const tokenMacaroon = require('../gnap/token_macaroon');

const log = require('bunyan').createLogger({ name: 'macaroon_openssl',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// The package's test suite's V2 binary vectors (macaroon 3.0.4,
// test/serialize-binary.js), with the root key they were made under.
const V2_KEY = 'this is the key';
const V2_VECTORS = [
  { caveats: [],
    b64: 'AgETaHR0cDovL2V4YW1wbGUub3JnLwIFa2V5aWQAAAYgfN7nklEcW8b1KEhYBd_' +
         'psk54XijiqZMB-dcRxgnjjvc' },
  { caveats: ['account = 3735928559'],
    b64: 'AgETaHR0cDovL2V4YW1wbGUub3JnLwIFa2V5aWQAAhRhY2NvdW50ID0gMzczNTky' +
         'ODU1OQAABiD1SAf23G7fiL8PcwazgiVio2JTPb9zObphdl2kvSWdhw' },
  { caveats: ['account = 3735928559', 'user = alice'],
    b64: 'AgETaHR0cDovL2V4YW1wbGUub3JnLwIFa2V5aWQAAhRhY2NvdW50ID0gMzczNTky' +
         'ODU1OQACDHVzZXIgPSBhbGljZQAABiBL6WfNHqDGsmuvakqU7psFsViG2guoXoxC' +
         'qTyNDhJe_A' }
];
// And its V1 signature vectors (test/macaroon.js): the chain does not
// depend on the version.
const V1_VECTORS = [
  { key: 'secret', id: 'some id', caveats: [],
    hex: 'd916ce6f9b62dc4a080ce5d4a660956471f19b860da4242b0852727331c1033d' },
  { key: 'secret', id: 'some id', caveats: ['a caveat', 'another caveat'],
    hex: 'c934e6af642ee55a4e4cfc56e07706cf1c6c94dc2192e5582943cddd88dc99d8' }
];

function hex(bytes) {
  log.debug("Entering hex().");
  log.debug("Leaving hex().");
  return Buffer.from(bytes).toString('hex');
}

// A view as plain JSON, so two implementations' answers compare as text.
function viewJson(view) {
  log.debug("Entering viewJson().");
  const out = JSON.stringify({
    location: view.location,
    identifier: hex(view.identifier),
    caveats: view.caveats.map(function (c) {
      return c.vid !== undefined ?
        { identifier: hex(c.identifier), location: c.location,
          vid: hex(c.vid) } :
        { identifier: hex(c.identifier) };
    }),
    signature: hex(view.signature)
  });
  log.debug("Leaving viewJson().");
  return out;
}

// What the package reads, or the refusal as `{ error }`.
function oracleRead(bytes) {
  log.debug("Entering oracleRead().");
  try {
    const m = oracle.importMacaroon(new Uint8Array(bytes));
    log.debug("Leaving oracleRead().");
    return { json: viewJson(m), mac: m };
  } catch (e) {
    log.debug("Caught in oracleRead(): " + ((e && e.message) || e));
    log.debug("Leaving oracleRead(). Refused.");
    return { error: String((e && e.message) || e) };
  }
}

// What this service reads, or the refusal as `{ error }`.
function ownRead(bytes) {
  log.debug("Entering ownRead().");
  try {
    const v = stsCrypto.macaroonImport(new Uint8Array(bytes));
    log.debug("Leaving ownRead().");
    return { json: viewJson(v), view: v };
  } catch (e) {
    log.debug("Caught in ownRead(): " + ((e && e.message) || e));
    log.debug("Leaving ownRead(). Refused.");
    return { error: String((e && e.message) || e) };
  }
}

// Whether the package verifies the bytes under the key, accepting every
// first-party caveat.
function oracleVerifies(bytes, rootKey) {
  log.debug("Entering oracleVerifies().");
  try {
    oracle.importMacaroon(new Uint8Array(bytes)).verify(rootKey,
      function () {
        return null;
      }, []);
  } catch (e) {
    log.debug("Caught in oracleVerifies(): " + ((e && e.message) || e));
    log.debug("Leaving oracleVerifies(). No.");
    return false;
  }
  log.debug("Leaving oracleVerifies(). Yes.");
  return true;
}

function encode(mac) {
  log.debug("Entering encode().");
  const out = tokenMacaroon.encodeBinaryV2(mac);
  log.debug("Leaving encode().");
  return out;
}

// A caveat text of a given index: ASCII, the GNAP grammar's shapes, and
// text outside the Basic Multilingual Plane, so UTF-8 is exercised.
function caveatText(i, salt) {
  log.debug("Entering caveatText().");
  const shapes = ['gnap:exp<' + (2000000000 + i),
                  'gnap:aud=https://rs' + i + '.example/api',
                  'gnap:sub=Ærøskøbing-' + salt,
                  'gnap:label=\u{1F512} ' + i,
                  'x'.repeat(130 + i)];
  log.debug("Leaving caveatText().");
  return shapes[i % shapes.length];
}

function rootKey() {
  log.debug("Entering rootKey().");
  log.debug("Leaving rootKey().");
  return new Uint8Array(nodeCrypto.randomBytes(32));
}

function vectorsSection(t) {
  log.debug("Entering vectorsSection().");
  t.log.info('=== A. the package\'s published vectors ===');
  V2_VECTORS.forEach(function (v) {
    const bytes = Buffer.from(v.b64, 'base64url');
    const own = ownRead(bytes);
    t.check(!own.error && own.view.location === 'http://example.org/' &&
            Buffer.from(own.view.identifier).toString() === 'keyid' &&
            own.view.caveats.length === v.caveats.length,
            'A: the V2 vector with ' + v.caveats.length + ' caveat(s) is read',
            own.error || own.json);
    if (own.error) {
      return;
    }
    t.equal(hex(stsCrypto.macaroonChainSignature(V2_KEY, 'keyid',
                                                 v.caveats)),
            hex(own.view.signature),
            'A: the chain reproduces that vector\'s signature');
    t.equal(encode(own.view).toString('base64url'), v.b64,
            'A: encodeBinaryV2() writes the vector\'s bytes again');
  });
  V1_VECTORS.forEach(function (v) {
    t.equal(hex(stsCrypto.macaroonChainSignature(v.key, v.id, v.caveats)),
            v.hex, 'A: the chain reproduces the V1 signature vector with ' +
                   v.caveats.length + ' caveat(s)');
  });
  log.debug("Leaving vectorsSection().");
}

function oldToNewSection(t) {
  log.debug("Entering oldToNewSection().");
  t.log.info('=== B. minted by the package, verified here ===');
  let verified = 0;
  let read = 0;
  let total = 0;
  for (let n = 0; n <= 12; n++) {
    const key = rootKey();
    const m = oracle.newMacaroon({ identifier: 'gnap:v1:jti-' + n,
                                   location: 'https://as.example/gnap',
                                   rootKey: key, version: 2 });
    for (let i = 0; i < n; i++) {
      m.addFirstPartyCaveat(caveatText(i, n));
    }
    const bytes = encode(m);
    total += 1;
    if (stsCrypto.macaroonVerify(new Uint8Array(bytes), key)) {
      verified += 1;
    }
    if (ownRead(bytes).json === viewJson(m)) {
      read += 1;
    }
  }
  t.equal(verified, total, 'B: every package macaroon of 0 to 12 caveats ' +
                           'verifies here');
  t.equal(read, total, 'B: and reads here as the package reads it');
  const byteKey = rootKey();
  const byteMac = oracle.newMacaroon({
    identifier: new Uint8Array([0, 1, 2, 0xff]), rootKey: byteKey });
  byteMac.addFirstPartyCaveat('gnap:iat=1');
  t.check(stsCrypto.macaroonVerify(new Uint8Array(encode(byteMac)), byteKey),
          'B: an identifier that is not text, with no location, verifies');
  log.debug("Leaving oldToNewSection().");
}

function newToOldSection(t) {
  log.debug("Entering newToOldSection().");
  t.log.info('=== C. minted here, verified by the package ===');
  let verified = 0;
  let same = 0;
  let total = 0;
  for (let n = 0; n <= 12; n++) {
    const key = rootKey();
    const caveats = [];
    for (let i = 0; i < n; i++) {
      caveats.push(caveatText(i, n));
    }
    const mine = stsCrypto.macaroonMint(key, 'gnap:v1:jti-' + n,
                                        'https://as.example/gnap', caveats);
    const theirs = oracle.newMacaroon({ identifier: 'gnap:v1:jti-' + n,
                                        location: 'https://as.example/gnap',
                                        rootKey: key, version: 2 });
    caveats.forEach(function (c) {
      theirs.addFirstPartyCaveat(c);
    });
    total += 1;
    if (oracleVerifies(encode(mine), key)) {
      verified += 1;
    }
    if (viewJson(mine) === viewJson(theirs)) {
      same += 1;
    }
  }
  t.equal(verified, total, 'C: every macaroon of 0 to 12 caveats minted ' +
                           'here verifies under the package');
  t.equal(same, total, 'C: and is the package\'s macaroon, signature ' +
                       'included');
  log.debug("Leaving newToOldSection().");
}

function attenuationSection(t) {
  log.debug("Entering attenuationSection().");
  t.log.info('=== D. attenuation across the two ===');
  const key = rootKey();
  const base = stsCrypto.macaroonMint(key, 'gnap:v1:att', 'loc',
                                      ['gnap:iat=1', 'gnap:exp<9']);
  const narrowed = stsCrypto.macaroonAttenuate(
    new Uint8Array(encode(base)), ['gnap:aud=https://rs.example',
                                   'gnap:exp<5']);
  t.check(oracleVerifies(encode(narrowed), key),
          'D: a macaroon minted and attenuated here verifies under the ' +
          'package');
  const theirs = oracle.importMacaroon(new Uint8Array(encode(base)));
  theirs.addFirstPartyCaveat('gnap:aud=https://rs.example');
  theirs.addFirstPartyCaveat('gnap:exp<5');
  t.equal(viewJson(narrowed), viewJson(theirs),
          'D: and is the package\'s attenuation, signature included');
  const pkg = oracle.newMacaroon({ identifier: 'gnap:v1:att2',
                                   rootKey: key, version: 2 });
  pkg.addFirstPartyCaveat('gnap:iat=1');
  const pkgNarrowed = stsCrypto.macaroonAttenuate(
    new Uint8Array(encode(pkg)), ['gnap:nbf>=3']);
  t.check(oracleVerifies(encode(pkgNarrowed), key) &&
          stsCrypto.macaroonVerify(new Uint8Array(encode(pkgNarrowed)), key),
          'D: a package macaroon attenuated here verifies under both');
  const mineThenPkg = oracle.importMacaroon(new Uint8Array(encode(base)));
  mineThenPkg.addFirstPartyCaveat('gnap:access=e30');
  t.check(stsCrypto.macaroonVerify(new Uint8Array(encode(mineThenPkg)), key),
          'D: a macaroon minted here and attenuated by the package ' +
          'verifies here');
  log.debug("Leaving attenuationSection().");
}

// A changed copy of the bytes.
function altered(bytes, edit) {
  log.debug("Entering altered().");
  const out = Buffer.from(bytes);
  edit(out);
  log.debug("Leaving altered().");
  return out;
}

function refusalSection(t) {
  log.debug("Entering refusalSection().");
  t.log.info('=== E. refused by both ===');
  const key = rootKey();
  const caveats = ['gnap:iat=1', 'gnap:client=c1', 'gnap:exp<9'];
  const good = encode(stsCrypto.macaroonMint(key, 'gnap:v1:ref', 'loc',
                                             caveats));
  t.check(stsCrypto.macaroonVerify(new Uint8Array(good), key) &&
          oracleVerifies(good, key), 'E: the untouched macaroon verifies ' +
                                     'under both (the control)');
  const view = stsCrypto.macaroonImport(new Uint8Array(good));
  function rebuilt(change) {
    log.debug("Entering rebuilt().");
    const v = {
      location: view.location,
      identifier: view.identifier,
      caveats: view.caveats.slice(),
      signature: view.signature
    };
    change(v);
    log.debug("Leaving rebuilt().");
    return encode(v);
  }
  const otherKey = rootKey();
  const cases = [
    ['a tampered caveat', rebuilt(function (v) {
      v.caveats[1] = { identifier: Buffer.from('gnap:client=c2') };
    }), key],
    ['a tampered identifier', rebuilt(function (v) {
      v.identifier = Buffer.from('gnap:v1:reg');
    }), key],
    ['another root key', good, otherKey],
    ['a signature truncated to 31 bytes', rebuilt(function (v) {
      v.signature = view.signature.slice(0, 31);
    }), key],
    ['an empty signature', rebuilt(function (v) {
      v.signature = new Uint8Array(0);
    }), key],
    ['a signature with a byte appended', rebuilt(function (v) {
      v.signature = Buffer.concat([Buffer.from(view.signature),
                                   Buffer.from([0])]);
    }), key],
    ['a signature with its last bit flipped', altered(good, function (b) {
      b[b.length - 1] ^= 1;
    }), key],
    ['the last caveat removed', rebuilt(function (v) {
      v.caveats.pop();
    }), key],
    ['two caveats swapped', rebuilt(function (v) {
      const c = v.caveats[0];
      v.caveats[0] = v.caveats[2];
      v.caveats[2] = c;
    }), key],
    ['a caveat that is not UTF-8', rebuilt(function (v) {
      v.caveats[1] = { identifier: Buffer.from([0x67, 0xc3, 0x28]) };
    }), key]
  ];
  cases.forEach(function (c) {
    const mine = stsCrypto.macaroonVerify(new Uint8Array(c[1]), c[2]);
    const theirs = oracleVerifies(c[1], c[2]);
    t.check(!mine && !theirs, 'E: ' + c[0] + ' is refused here and by ' +
                              'the package', 'here ' + mine + ', package ' +
                              theirs);
  });
  // A non-UTF-8 caveat the chain still covers: refused here as the package
  // refused it when it handed the caveat to its checker.
  const latin = oracle.newMacaroon({ identifier: 'gnap:v1:l', rootKey: key });
  latin.addFirstPartyCaveat(new Uint8Array([0xff, 0xfe]));
  t.check(!stsCrypto.macaroonVerify(new Uint8Array(encode(latin)), key) &&
          !oracleVerifies(encode(latin), key),
          'E: a correctly chained caveat that is not UTF-8 is refused by ' +
          'both');
  const third = oracle.importMacaroon(new Uint8Array(good));
  third.addThirdPartyCaveat(nodeCrypto.randomBytes(32), 'discharge-me',
                            'https://third.example');
  const thirdBytes = encode(third);
  t.check(!stsCrypto.macaroonVerify(new Uint8Array(thirdBytes), key),
          'E: a third-party caveat is refused here (no discharges)');
  const thirdView = ownRead(thirdBytes);
  t.check(!thirdView.error && thirdView.json === viewJson(third) &&
          thirdView.view.caveats[3].vid instanceof Uint8Array,
          'E: and read with its vid, so token_macaroon.ts refuses it by ' +
          'name (STS-GNAP-0313)', thirdView.error || '');
  // A holder can append `cid` as a first-party caveat (the chain is then
  // right for a first-party one) and add a vid field to it in the
  // encoding. Only the refusal of a vid stops that verifying: no discharge
  // was ever checked for it.
  const chained = stsCrypto.macaroonAttenuate(new Uint8Array(good), ['cid']);
  const last = chained.caveats.length - 1;
  chained.caveats[last] = { identifier: chained.caveats[last].identifier,
                            location: 'https://third.example',
                            vid: new Uint8Array(40) };
  t.check(!stsCrypto.macaroonVerify(new Uint8Array(encode(chained)), key),
          'E: a vid added to a caveat chained as first-party is refused ' +
          '(a third-party caveat is never walked as a first-party one)');
  t.check(!stsCrypto.macaroonVerify(new Uint8Array(good), key.slice(0, 31)),
          'E: a root key shorter than 32 bytes verifies nothing');
  let threw = '';
  try {
    stsCrypto.macaroonMint(key.slice(0, 31), 'gnap:v1:x', 'loc', []);
  } catch (e) {
    log.debug("Caught in refusalSection(): " + ((e && e.message) || e));
    threw = String(e.message);
  }
  t.check(/at least 32 bytes/.test(threw),
          'E: and mints nothing', threw);
  log.debug("Leaving refusalSection().");
}

function readerSection(t) {
  log.debug("Entering readerSection().");
  t.log.info('=== F. the reader against the package\'s importer ===');
  const key = rootKey();
  const sample = encode(stsCrypto.macaroonMint(key, 'gnap:v1:rd', 'loc',
    ['gnap:iat=1', 'x'.repeat(200), 'gnap:sub=Ærø']));
  const third = oracle.importMacaroon(new Uint8Array(sample));
  third.addThirdPartyCaveat(nodeCrypto.randomBytes(32), 'cid', 'tloc');
  const samples = [sample, encode(third)];
  let cases = 0;
  const disagreements = [];
  samples.forEach(function (bytes, s) {
    for (let n = 0; n < bytes.length; n++) {
      cases += 1;
      const cut = bytes.subarray(0, n);
      const own = ownRead(cut);
      const theirs = oracleRead(cut);
      if (!own.error || !theirs.error) {
        disagreements.push('sample ' + s + ' cut at ' + n);
      }
    }
    for (let i = 0; i < bytes.length; i++) {
      [0x01, 0x80, 0xff].forEach(function (x) {
        cases += 1;
        const flipped = altered(bytes, function (b) {
          b[i] ^= x;
        });
        const own = ownRead(flipped);
        const theirs = oracleRead(flipped);
        if (Boolean(own.error) !== Boolean(theirs.error) ||
            (!own.error && own.json !== theirs.json)) {
          disagreements.push('sample ' + s + ' byte ' + i + ' ^ ' + x +
                             ': here ' + (own.error || 'read') +
                             ', package ' + (theirs.error || 'read'));
        }
      });
    }
  });
  t.equal(disagreements.slice(0, 5).join('; '), '',
          'F: every truncation is refused by both, and each of ' + cases +
          ' altered encodings is read or refused alike, with the same data');
  const extra = Buffer.concat([sample, Buffer.from([0])]);
  t.check(ownRead(extra).error === 'unexpected extra data at end of ' +
          'macaroon' && Boolean(oracleRead(extra).error),
          'F: trailing data is refused by both');
  const v1 = ownRead(Buffer.from('0024location x')).error || '';
  t.check(/Version 1/.test(v1) &&
          /Empty/.test(ownRead(Buffer.alloc(0)).error || ''),
          'F: the V1 text format and empty data are refused by name');
  // Five continuation bytes and a value over 2^32 - 1: the package's
  // arithmetic wrapped it; refused here.
  const wide = Buffer.from([2, 2, 0xff, 0xff, 0xff, 0xff, 0x7f]);
  t.check(/Overflow/.test(ownRead(wide).error || ''),
          'F: a field length over 2^32 - 1 is refused, not wrapped');
  log.debug("Leaving readerSection().");
}

// The body of a named function in a source text, to its closing brace at
// the start of a line.
function functionBody(source, name) {
  log.debug("Entering functionBody().");
  const start = source.indexOf('\nfunction ' + name + '(');
  const end = start < 0 ? -1 : source.indexOf('\n}\n', start);
  log.debug("Leaving functionBody().");
  return start < 0 || end < 0 ? '' : source.slice(start, end + 2);
}

// Source text without its comments, so a comment quoting a call is not
// read as one.
function code(source) {
  log.debug("Entering code().");
  const out = source.replace(/\/\*[\s\S]*?\*\//g, '')
    .split('\n').map(function (line) {
      return line.replace(/^\s*\/\/.*$/, '');
    }).join('\n');
  log.debug("Leaving code().");
  return out;
}

// Every .js and .ts file the service runs: everything but tests/, the
// dependency trees, the debugger's build output and the other projects.
function serviceFiles() {
  log.debug("Entering serviceFiles().");
  const skip = ['node_modules', 'tests', 'node-ldapjs', 'rust', 'docs',
                'deploy', 'sdk', '.git', 'embedded', 'apidocs', 'coverage'];
  const out = [];
  function walk(dir) {
    log.debug("Entering walk().");
    fs.readdirSync(dir, { withFileTypes: true }).forEach(function (d) {
      if (d.isDirectory()) {
        if (skip.indexOf(d.name) < 0) {
          walk(path.join(dir, d.name));
        }
      } else if (/\.(js|ts)$/.test(d.name)) {
        out.push(path.join(dir, d.name));
      }
    });
    log.debug("Leaving walk().");
  }
  walk(ROOT);
  log.debug("Leaving serviceFiles().");
  return out;
}

function sourceSection(t) {
  log.debug("Entering sourceSection().");
  t.log.info('=== G. as source ===');
  const requirer = /(?:require|import)\s*\(\s*['"](?:macaroon|sjcl|tweetnacl|tweetnacl-util)['"]\s*\)/;
  const holders = serviceFiles().filter(function (file) {
    return requirer.test(code(fs.readFileSync(file, 'utf8')));
  }).map(function (file) {
    return path.relative(ROOT, file);
  });
  t.equal(holders.join(', '), '',
          'G: no service file requires macaroon, sjcl or tweetnacl');
  const rootManifest = JSON.parse(fs.readFileSync(
    path.join(ROOT, 'package.json'), 'utf8'));
  const testsManifest = JSON.parse(fs.readFileSync(
    path.join(ROOT, 'tests', 'package.json'), 'utf8'));
  t.check(!(rootManifest.dependencies || {}).macaroon &&
          !(rootManifest.optionalDependencies || {}).macaroon &&
          !(rootManifest.peerDependencies || {}).macaroon,
          'G: the service\'s package.json does not declare macaroon');
  t.equal((testsManifest.dependencies || {}).macaroon, '3.0.4',
          'G: tests/package.json pins it exactly, as the oracle');
  const source = fs.readFileSync(path.join(ROOT, 'common', 'crypto.js'),
                                 'utf8');
  t.check(code(source).indexOf(
    "Buffer.from('macaroons-key-generator', 'utf8')") >= 0,
          'G: the key-derivation constant is libmacaroons\' ' +
          '"macaroons-key-generator"');
  const start = code(functionBody(source, 'macaroonChainStart'));
  t.check(/hmac\('sha256', MACAROON_KEY_GENERATOR, rootKey\)/.test(start),
          'G: and it is the HMAC key, the root key the data');
  const verify = code(functionBody(source, 'macaroonVerify'));
  t.check(/bytesEqualConstantTime\(sig, view\.signature\)/.test(verify),
          'G: macaroonVerify() compares the signature through ' +
          'bytesEqualConstantTime()');
  t.check(!/\.equals\(|===\s*view\.signature|view\.signature\s*===|timingSafeEqual|compare\(/.test(verify),
          'G: and through nothing else (no equals(), ===, compare() or ' +
          'an unpadded timingSafeEqual)');
  log.debug("Leaving sourceSection().");
}

function describeSection(t) {
  log.debug("Entering describeSection().");
  t.log.info('=== H. the description ===');
  const libs = tokenMacaroon.describe().libraries || [];
  t.check(libs.length === 1 && /^OpenSSL/.test(libs[0].name) &&
          libs[0].version === process.versions.openssl &&
          libs[0].license === 'Apache-2.0',
          'H: the format names OpenSSL, at this process\'s version, as ' +
          'what computes it', JSON.stringify(libs));
  log.debug("Leaving describeSection().");
}

function run(t) {
  log.debug("Entering run().");
  vectorsSection(t);
  oldToNewSection(t);
  newToOldSection(t);
  attenuationSection(t);
  refusalSection(t);
  readerSection(t);
  sourceSection(t);
  describeSection(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'macaroon_openssl',
  describe: 'the macaroon chain on node\'s OpenSSL is the npm package\'s, ' +
            'byte for byte, both ways (ASVS 5.0.0 11.2.1)',
  run: run
};
