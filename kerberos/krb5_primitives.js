// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
// File: krb5_primitives.js
//
// ---------------------------------------------------------------------------
// The pieces of Kerberos v5's cryptography that no runtime gives you.
//
// Everything else this codec needs — AES-CBC, HMAC-SHA-1/256/384, PBKDF2 — is
// in Web Crypto, in the browser and in node alike, and lives in krb5_crypto.js.
// What is here is what Web Crypto does NOT have and what node's `crypto` will
// not hand over either. Measured on node 22.13, which is what this repository
// runs:
//
//     cts ciphers: []            <- no CBC ciphertext-stealing mode
//     rc4:         []            <- OpenSSL 3 moved it to the legacy provider
//     md4:         unsupported   <- likewise
//     md5:         OK in node's crypto, ABSENT from Web Crypto
//
// The last line is the one that surprises people. `crypto.subtle` supports
// exactly SHA-1, SHA-256, SHA-384 and SHA-512, so MD5 has to be written out
// even though node has it. Until #1280 this module was copied into the
// parent debugger's browser bundle, where node's crypto does not exist, and
// a module that behaved differently in the two places was worse than one
// that is slower in both. That copy ended; MD5 stays written out so the one
// path remains.
//
// **This file must not `require("crypto")`.** MD4, MD5 and RC4 are written
// here, and `krb5_crypto.js` uses `globalThis.crypto.subtle`, so the two
// share one path. Until #1280 the parent debugger browserified this file,
// and a `require("crypto")` pulled crypto-browserify and `elliptic`
// (GHSA-848j-6mx2-7j84). That copy ended; the require stays out.
//
// MD4 and RC4 are here because etype 23 (arcfour-hmac-md5) needs them, and
// etype 23 is here because it is what the estates that actually need debugging
// are still running. Microsoft is retiring it — the Windows Server 2025
// security baseline disables it — so it is implemented, exercised and clearly
// labelled as legacy rather than left out.
//
// Nothing in this file is a general-purpose cryptographic offering. MD4, MD5
// and RC4 are all broken and are present only because a wire protocol this
// tool has to speak still uses them.
// ---------------------------------------------------------------------------

var bunyan = require("bunyan");
// The log level comes from the same configuration the pages use. A consumer
// outside the browser bundles (a node-based test loading this module directly,
// or the mock KDC) may not have one, so fall back to info rather than failing
// to load.
var logLevelProblem = null;
var log = bunyan.createLogger({
  name: "krb5_primitives",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch (e) {
      // No CONFIG_FILE resolvable here — a node caller rather than a bundle.
      // A missing log level must not stop the module loading. No logger
      // exists yet; reported on the line after it does.
      logLevelProblem = (e && e.message) || String(e);
      return "info";
    }
  })()
});
if (logLevelProblem) {
  log.debug("Caught in krb5_primitives log level: " + logLevelProblem);
}


// ---------------------------------------------------------------------------
// The byte plumbing (toBytes, utf8, utf16le, concat, xor, hex) moved to
// krb5_bytes.js on 2026-12-11 (#2647 P2): it is not cryptography, and this
// file now is nothing else. It is an ENGINE, required by krb5_crypto.js and
// by nothing else in the service: a module that wants MD4, RC4, n-fold or a
// constant-time compare asks common/crypto.js.
// ---------------------------------------------------------------------------
var bytes = require("./krb5_bytes.js");
var toBytes = bytes.toBytes;
var concat = bytes.concat;

// Constant-time comparison. Every checksum verification in this codec goes
// through it: a Kerberos integrity check that leaks its answer through timing
// is exactly the thing an attacker with a forged ticket would measure. The
// loop always runs for the longer input. A length mismatch is the XOR of the
// two lengths, folded into the accumulator, so it cannot skip the compare
// (ASVS 11.2.4). The time still follows the longer length.
function equalConstantTime(a, b) {
  log.debug("Entering equalConstantTime().");
  var x = toBytes(a), y = toBytes(b);
  var n = x.length > y.length ? x.length : y.length;
  var xb = new Uint8Array(n);
  var yb = new Uint8Array(n);
  xb.set(x);
  yb.set(y);
  var diff = x.length ^ y.length;
  var i;
  for (i = 0; i < n; i++) {
    diff |= xb[i] ^ yb[i];
  }
  log.debug("Leaving equalConstantTime().");
  return diff === 0;
}

// ---------------------------------------------------------------------------
// n-fold (RFC 3961 section 5.1).
//
// A length-changing fold: replicate the input until it is a whole number of
// output-sized chunks, rotating right by 13 bits on each repetition, then add
// the chunks together with end-around carry. It is used to stretch a constant
// to a cipher block ("kerberos" to 16 bytes) and to compress a key-usage
// constant, so getting it wrong makes every derived key wrong and nothing else
// says so.
//
// This is a port of the reference implementation, kept in its original shape
// on purpose: the index arithmetic below is not obvious, and a version
// rewritten to read better is a version whose disagreement with the RFC's
// published vectors nobody can localise. Those vectors are in
// tests/kerberos_rfc_vectors.js.
//
// No logging inside: it is called for every key derivation.
// ---------------------------------------------------------------------------
function nfold(input, outBits) {
  log.debug("Entering nfold().");
  var inBytes = toBytes(input);
  var inLen = inBytes.length;
  var outLen = outBits >> 3;
  if (outLen <= 0) {
    log.debug("Leaving nfold().");
    throw new Error("krb5: nfold output size must be positive");
  }
  if (inLen === 0) {
    log.debug("Leaving nfold().");
    throw new Error("krb5: nfold input must not be empty");
  }

  // lcm(outLen, inLen)
  var a = outLen, b = inLen, c;
  while (b !== 0) { c = b; b = a % b; a = c; }
  var lcm = (outLen * inLen) / a;

  var out = new Uint8Array(outLen);
  var byte = 0;
  for (var i = lcm - 1; i >= 0; i--) {
    // The most significant bit of the input that lands in this output byte.
    var msbit = (((inLen << 3) - 1) +
                 (((inLen << 3) + 13) * Math.floor(i / inLen)) +
                 ((inLen - (i % inLen)) << 3)) % (inLen << 3);
    byte += (((inBytes[(((inLen - 1) - (msbit >> 3)) % inLen +
        inLen) % inLen] << 8) |
              (inBytes[((inLen - (msbit >> 3)) % inLen +
                  inLen) % inLen])) >>> ((msbit & 7) + 1)) & 0xff;
    byte += out[i % outLen];
    out[i % outLen] = byte & 0xff;
    byte >>= 8;                       // carry
  }
  if (byte) {                         // end-around carry
    for (var j = outLen - 1; j >= 0; j--) {
      byte += out[j];
      out[j] = byte & 0xff;
      byte >>= 8;
    }
  }
  log.debug("Leaving nfold().");
  return out;
}

// ---------------------------------------------------------------------------
// MD4 (RFC 1320) and MD5 (RFC 1321).
//
// Both are here for etype 23 alone: MD4 is the NT hash (the string-to-key for
// arcfour-hmac-md5 is MD4 of the UTF-16LE password, unsalted), and MD5 is
// underneath its HMAC. Neither is used anywhere else in this codec, and
// neither should be.
//
// The two share their padding and their little-endian word order, so the
// message schedule below is common to both.
// ---------------------------------------------------------------------------

// A hot path: called once per step of every MD4 and MD5 round, so no
// Entering/Leaving pair here — it would drown the log.
function rotl(x, n) { return ((x << n) | (x >>> (32 - n))) >>> 0; }

// Length-pad to a multiple of 64 bytes with the bit length appended as a
// little-endian 64-bit value: identical for MD4 and MD5.
function padMdInput(bytes) {
  log.debug("Entering padMdInput().");
  var len = bytes.length;
  var withOne = len + 1;
  var padded = new Uint8Array(withOne + ((56 - (withOne % 64)) + 64) % 64 + 8);
  padded.set(bytes);
  padded[len] = 0x80;
  var bitsLo = (len << 3) >>> 0;
  var bitsHi = Math.floor(len / 0x20000000) >>> 0;
  var at = padded.length - 8;
  padded[at] = bitsLo & 0xff;
  padded[at + 1] = (bitsLo >>> 8) & 0xff;
  padded[at + 2] = (bitsLo >>> 16) & 0xff;
  padded[at + 3] = (bitsLo >>> 24) & 0xff;
  padded[at + 4] = bitsHi & 0xff;
  padded[at + 5] = (bitsHi >>> 8) & 0xff;
  padded[at + 6] = (bitsHi >>> 16) & 0xff;
  padded[at + 7] = (bitsHi >>> 24) & 0xff;
  log.debug("Leaving padMdInput().");
  return padded;
}

// A hot path: called once per 64-byte block of every MD4 and MD5 input, so
// no Entering/Leaving pair here — it would drown the log.
function wordsOfBlock(padded, offset) {
  var X = new Array(16);
  for (var i = 0; i < 16; i++) {
    var j = offset + i * 4;
    X[i] = (padded[j] | (padded[j + 1] << 8) | (padded[j +
        2] << 16) | (padded[j + 3] << 24)) >>> 0;
  }
  return X;
}

function digestToBytes(state) {
  log.debug("Entering digestToBytes().");
  var out = new Uint8Array(state.length * 4);
  for (var i = 0; i < state.length; i++) {
    out[i * 4] = state[i] & 0xff;
    out[i * 4 + 1] = (state[i] >>> 8) & 0xff;
    out[i * 4 + 2] = (state[i] >>> 16) & 0xff;
    out[i * 4 + 3] = (state[i] >>> 24) & 0xff;
  }
  log.debug("Leaving digestToBytes().");
  return out;
}

// Round 3 visits the message words out of order; rounds 1 and 2 are expressible
// as arithmetic on the loop index, so only this one needs a table.
var MD4_R3_ORDER = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];

function md4(input) {
  log.debug("Entering md4().");
  var padded = padMdInput(toBytes(input));
  var h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
  // F, G and H are a hot path: each is called once per step of its round, so
  // no Entering/Leaving pair on any of them — it would drown the log.
  var F = function (x, y, z) { return ((x & y) | (~x & z)) >>> 0; };
  var G = function (x, y, z) { return ((x & y) | (x & z) | (y & z)) >>> 0; };
  var H = function (x, y, z) { return (x ^ y ^ z) >>> 0; };
  for (var off = 0; off < padded.length; off += 64) {
    var X = wordsOfBlock(padded, off);
    var a = h[0], b = h[1], c = h[2], d = h[3], i;
    // Written as the RFC writes it — four operations per group, registers named
    // in the [abcd] [dabc] [cdab] [bcda] rotation — rather than as a loop over
    // a shift table. The compact form is one transposition away from being
    // wrong in a way only the published vectors would catch.
    for (i = 0; i < 16; i += 4) {                                    // round 1
      a = rotl((a + F(b, c, d) + X[i]) >>> 0, 3);
      d = rotl((d + F(a, b, c) + X[i + 1]) >>> 0, 7);
      c = rotl((c + F(d, a, b) + X[i + 2]) >>> 0, 11);
      b = rotl((b + F(c, d, a) + X[i + 3]) >>> 0, 19);
    }
    for (i = 0; i < 4; i++) {                                        // round 2
      a = rotl((a + G(b, c, d) + X[i] + 0x5a827999) >>> 0, 3);
      d = rotl((d + G(a, b, c) + X[i + 4] + 0x5a827999) >>> 0, 5);
      c = rotl((c + G(d, a, b) + X[i + 8] + 0x5a827999) >>> 0, 9);
      b = rotl((b + G(c, d, a) + X[i + 12] + 0x5a827999) >>> 0, 13);
    }
    for (i = 0; i < 16; i += 4) {                                    // round 3
      a = rotl((a + H(b, c, d) + X[MD4_R3_ORDER[i]] + 0x6ed9eba1) >>> 0, 3);
      d = rotl((d + H(a, b, c) + X[MD4_R3_ORDER[i + 1]] + 0x6ed9eba1) >>> 0, 9);
      c = rotl((c + H(d, a, b) + X[MD4_R3_ORDER[i + 2]] + 0x6ed9eba1) >>> 0,
          11);
      b = rotl((b + H(c, d, a) + X[MD4_R3_ORDER[i + 3]] + 0x6ed9eba1) >>> 0,
          15);
    }
    h[0] = (h[0] + a) >>> 0;
    h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0;
  }
  log.debug("Leaving md4().");
  return digestToBytes(h);
}

var MD5_K = (function () {
  var k = new Array(64);
  for (var i = 0; i < 64; i++) k[i] = Math.floor(Math.abs(Math.sin(i +
      1)) * 4294967296) >>> 0;
  return k;
})();
var MD5_SHIFT = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
];

function md5(input) {
  log.debug("Entering md5().");
  var padded = padMdInput(toBytes(input));
  var h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
  for (var off = 0; off < padded.length; off += 64) {
    var X = wordsOfBlock(padded, off);
    var a = h[0], b = h[1], c = h[2], d = h[3];
    for (var i = 0; i < 64; i++) {
      var f, g;
      if (i < 16) { f = (b & c) | (~b & d); g = i; }
      else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
      else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
      else { f = c ^ (b | ~d); g = (7 * i) % 16; }
      var tmp = d;
      d = c; c = b;
      b = (b + rotl((a + (f >>> 0) + MD5_K[i] + X[g]) >>> 0,
          MD5_SHIFT[i])) >>> 0;
      a = tmp;
    }
    h[0] = (h[0] + a) >>> 0;
    h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0;
  }
  log.debug("Leaving md5().");
  return digestToBytes(h);
}

// HMAC-MD5 (RFC 2104), needed because Web Crypto will not do HMAC over a hash
// it does not implement. Block size 64 bytes, same as the SHA-2 family below
// it.
function hmacMd5(key, message) {
  log.debug("Entering hmacMd5().");
  var k = toBytes(key);
  if (k.length > 64) k = md5(k);
  var ipad = new Uint8Array(64), opad = new Uint8Array(64);
  ipad.set(k); opad.set(k);
  for (var i = 0; i < 64; i++) { ipad[i] ^= 0x36; opad[i] ^= 0x5c; }
  log.debug("Leaving hmacMd5().");
  return md5(concat([opad, md5(concat([ipad, toBytes(message)]))]));
}

// ---------------------------------------------------------------------------
// RC4 (etype 23's cipher).
//
// Symmetric: the same call encrypts and decrypts.
// ---------------------------------------------------------------------------
function rc4(key, data) {
  log.debug("Entering rc4().");
  var k = toBytes(key), input = toBytes(data);
  var s = new Uint8Array(256), i, j = 0, t;
  for (i = 0; i < 256; i++) s[i] = i;
  for (i = 0; i < 256; i++) {
    j = (j + s[i] + k[i % k.length]) & 0xff;
    t = s[i]; s[i] = s[j]; s[j] = t;
  }
  var out = new Uint8Array(input.length);
  i = 0; j = 0;
  for (var n = 0; n < input.length; n++) {
    i = (i + 1) & 0xff;
    j = (j + s[i]) & 0xff;
    t = s[i]; s[i] = s[j]; s[j] = t;
    out[n] = input[n] ^ s[(s[i] + s[j]) & 0xff];
  }
  log.debug("Leaving rc4().");
  return out;
}

module.exports = {
  equalConstantTime: equalConstantTime,
  nfold: nfold,
  md4: md4,
  md5: md5,
  hmacMd5: hmacMd5,
  rc4: rc4
};
