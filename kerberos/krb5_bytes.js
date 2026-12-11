// @ts-check
// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
// File: krb5_bytes.js
//
// ---------------------------------------------------------------------------
// THE KERBEROS CODEC'S BYTE PLUMBING, AND NOTHING ELSE (#2647 P2,
// 2026-12-11).
//
// Uint8Array conversions, UTF-8 and UTF-16LE, concatenation, XOR and hex.
// None of it is cryptography: it computes no algorithm, holds no key and
// compares no secret. It lived in `krb5_primitives.js` until #2647 split
// that file in two, so that the cryptographic half (MD4, MD5, HMAC-MD5, RC4,
// n-fold and the constant-time compare) is an ENGINE required only by
// `krb5_crypto.js`, which `common/crypto.js` alone requires (through
// `common/crypto_impl/door_kerberos.js`). Every codec module and every
// service module that wants bytes requires THIS file; one that wants
// cryptography asks `common/crypto.js`.
//
// The functions are moved as they were, byte for byte in behaviour,
// including the hot-path exemption from Entering/Leaving argued below.
// Requires only bunyan (and CONFIG_FILE for the log level), like its
// siblings, so it loads in a test with no configuration at all.
// ---------------------------------------------------------------------------

var bunyan = require("bunyan");
var logLevelProblem = null;
var log = bunyan.createLogger({
  name: "krb5_bytes",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch (e) {
      // No CONFIG_FILE resolvable here — a node caller rather than the
      // service. A missing log level must not stop the module loading. No
      // logger exists yet; reported on the line after it does.
      logLevelProblem = (e && e.message) || String(e);
      return "info";
    }
  })()
});
if (logLevelProblem) {
  log.debug("Caught in krb5_bytes log level: " + logLevelProblem);
}

// ---------------------------------------------------------------------------
// A HOT PATH, and the Entering/Leaving logging this codebase uses everywhere
// else is deliberately absent from part of it.
//
// `toBytes`, `utf8` and `fromHex` are per-call byte plumbing: every field of
// every message passes through them, so one Kerberos exchange makes thousands
// of calls. Measured on this tree at `logLevel: "debug"` — which
// client/src/env/local.js and docker-tests.js both set, so the browser bundles
// really do run this way — logging them took 2,000 encode/decode round trips
// from 72ms to 947ms, a 13x cost for a trace nobody can read anyway. The whole
// codec measured 27x before the exemption below and 1.5x after it.
//
// This is the same call the codebase already makes for cbor.js's item decoder.
// The crypto routines in krb5_primitives.js (nfold, md4, md5, rc4,
// padMdInput) KEEP their logging: they run once per key derivation, not
// once per byte.
//
// Do not "fix" this by adding the pairs back. If that is ever reconsidered,
// re-measure first — the benchmark is a loop over encKdcReq/readKdcReq with
// CONFIG_FILE pointing at a config whose logLevel is "debug".
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// Bytes.
//
// One representation throughout: Uint8Array. Buffer is a Uint8Array so it
// arrives here unconverted, and a caller in the browser has no Buffer at all.
// ---------------------------------------------------------------------------

// A hot path: called once per field of every message, so no Entering/Leaving
// pair here — it would drown the log (see the measurement above).
function toBytes(value) {
  if (value === null || value === undefined) {
    return new Uint8Array(0);
  }
  if (value instanceof Uint8Array) {
    return value;
  }
  if (Array.isArray(value)) {
    return new Uint8Array(value);
  }
  if (typeof ArrayBuffer !== "undefined" && value instanceof ArrayBuffer) {
    return new Uint8Array(value);
  }
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  throw new Error("krb5: expected bytes, got " + (typeof value));
}

// UTF-8, written out rather than taken from TextEncoder so that the module has
// the same behaviour wherever it runs. Kerberos principal names and passwords
// are not ASCII-only in general.
// A hot path: called once per KerberosString of every message, so no
// Entering/Leaving pair here — it would drown the log.
function utf8(text) {
  var s = String(text);
  var out = [];
  for (var i = 0; i < s.length; i++) {
    var c = s.charCodeAt(i);
    if (c < 0x80) {
      out.push(c);
    } else if (c < 0x800) {
      out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      // A surrogate pair is one code point, and encoding the halves separately
      // (CESU-8) produces bytes a KDC will hash to something else.
      var lo = s.charCodeAt(i + 1);
      var cp = 0x10000 + ((c - 0xd800) << 10) + (lo - 0xdc00);
      out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f),
               0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
      i++;
    } else {
      out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
  }
  return new Uint8Array(out);
}

// The inverse of utf8(), and STRICT: null for anything that is not
// well-formed UTF-8 — a truncated sequence, a stray continuation byte, an
// overlong form, an encoded surrogate or a code point past U+10FFFF — so a
// caller can fall back to another reading rather than get U+FFFD in a
// principal name, which would hash to a key nobody holds. Written out for
// the reason utf8() is. A HOT PATH (decGeneralString calls it once per
// KerberosString of every message), so it does not log; see the note above
// the codec in krb5_asn1.js.
function fromUtf8(bytes) {
  var b = toBytes(bytes);
  var s = "";
  var i = 0;
  while (i < b.length) {
    var c = b[i];
    var need;
    var cp;
    var min;
    if (c < 0x80) {
      s += String.fromCharCode(c);
      i++;
      continue;
    } else if (c >= 0xc2 && c <= 0xdf) {
      need = 1;
      cp = c & 0x1f;
      min = 0x80;
    } else if (c >= 0xe0 && c <= 0xef) {
      need = 2;
      cp = c & 0x0f;
      min = 0x800;
    } else if (c >= 0xf0 && c <= 0xf4) {
      need = 3;
      cp = c & 0x07;
      min = 0x10000;
    } else {
      return null;
    }
    if (i + need >= b.length) {
      return null;
    }
    for (var k = 1; k <= need; k++) {
      var cc = b[i + k];
      if ((cc & 0xc0) !== 0x80) {
        return null;
      }
      cp = (cp << 6) | (cc & 0x3f);
    }
    if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
      return null;
    }
    if (cp >= 0x10000) {
      cp -= 0x10000;
      s += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
    } else {
      s += String.fromCharCode(cp);
    }
    i += need + 1;
  }
  return s;
}

// UTF-16 little-endian: the encoding the NT hash is taken over, and the reason
// etype 23 keys are what they are. No surrogate handling is needed because
// JavaScript strings are already UTF-16 code units.
function utf16le(text) {
  log.debug("Entering utf16le().");
  var s = String(text);
  var out = new Uint8Array(s.length * 2);
  for (var i = 0; i < s.length; i++) {
    var c = s.charCodeAt(i);
    out[i * 2] = c & 0xff;
    out[i * 2 + 1] = (c >> 8) & 0xff;
  }
  log.debug("Leaving utf16le().");
  return out;
}

// A hot path: called once per encoded field of every message, so no
// Entering/Leaving pair here — it would drown the log.
function concat(list) {
  var total = 0, i;
  for (i = 0; i < list.length; i++) total += list[i].length;
  var out = new Uint8Array(total);
  var at = 0;
  for (i = 0; i < list.length; i++) { out.set(list[i],
      at); at += list[i].length; }
  return out;
}

function xor(a, b) {
  log.debug("Entering xor().");
  var n = Math.min(a.length, b.length);
  var out = new Uint8Array(n);
  for (var i = 0; i < n; i++) out[i] = a[i] ^ b[i];
  log.debug("Leaving xor().");
  return out;
}

// A hot path: called once per leaf of every decoded TLV tree, so no
// Entering/Leaving pair here — it would drown the log.
function toHex(bytes) {
  var b = toBytes(bytes), s = "";
  for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? "0" : "") +
      b[i].toString(16);
  return s;
}

// A hot path: per-call byte plumbing (see the measurement above), so no
// Entering/Leaving pair here — it would drown the log.
function fromHex(text) {
  var s = String(text).replace(/[\s:]/g, "");
  if (s.length % 2) {
    throw new Error("krb5: hex string has an odd length");
  }
  var out = new Uint8Array(s.length / 2);
  for (var i = 0; i < out.length; i++) {
    var byte = parseInt(s.substr(i * 2, 2), 16);
    if (isNaN(byte)) {
      throw new Error("krb5: not hex at offset " + (i * 2));
    }
    out[i] = byte;
  }
  return out;
}

module.exports = {
  toBytes: toBytes,
  utf8: utf8,
  fromUtf8: fromUtf8,
  utf16le: utf16le,
  concat: concat,
  xor: xor,
  toHex: toHex,
  fromHex: fromHex
};
