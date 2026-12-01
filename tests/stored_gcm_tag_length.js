// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: stored_gcm_tag_length.js
//
// ===========================================================================
// A STORED AES-GCM VALUE IS HELD TO ITS WHOLE 128-BIT TAG (ASVS 5.0.0
// 11.3.3, 2026-12-01).
//
// `decryptWithDek()` and `unwrapDek()` handed node's GCM decipher whatever
// tag the stored form carried, with no `authTagLength`. Node then accepts any
// tag from 4 octets up and compares only that many, so a stored value whose
// tag had been cut to its first four octets still OPENED: it was checked
// against 32 bits, not 128. Both now refuse a tag that is not 16 octets
// before the cipher (STS-KEYS-0254) and pin the length in the decipher.
//
// The probes cut a REAL tag rather than inventing one, because that is the
// case that opened: a prefix of the right tag is exactly what the short
// comparison accepts. A value with its whole tag must still open, since
// every value already stored was written with one.
// ===========================================================================

// Deleted rather than set, for the reason `config_realm_layer.js` gives.
delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const crypto = require('../common/crypto');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'stored_gcm_tag_length',
  level: process.env.LOG_LEVEL || 'info' });

const CODE = 'STS-KEYS-0254';

// Replaces one `$`-separated field of a stored form with the first `n`
// octets of what it holds.
function cutField(stored, index, n) {
  log.debug("Entering cutField(). index=" + index + " n=" + n);
  const parts = String(stored).split('$');
  parts[index] = Buffer.from(parts[index], 'base64').subarray(0, n)
    .toString('base64');
  log.debug("Leaving cutField().");
  return parts.join('$');
}

// What a call does: `{ opened, value, code, message }`.
function attempt(fn) {
  log.debug("Entering attempt().");
  try {
    const value = fn();
    log.debug("Leaving attempt(). Opened.");
    return { opened: true, value: value, code: null, message: '' };
  } catch (e) {
    log.debug("Caught in attempt(): " + ((e && e.message) || e));
    log.debug("Leaving attempt(). Refused.");
    return { opened: false, value: null, code: errorCodes.codeOf(e),
             message: String((e && e.message) || e) };
  }
}

async function run(t) {
  log.debug("Entering run().");
  const secret = 'a signing key, or something shaped like one';
  const dek = crypto.generateDek();
  const dekId = crypto.generateDekId();
  const sealed = crypto.encryptWithDek(dekId, dek, secret, 'tag-probe');

  t.log.info('=== A. what encryptWithDek() writes ===');
  const sealedTag = Buffer.from(String(sealed).split('$')[5], 'base64');
  t.equal(sealedTag.length, 16,
          'A1. encryptWithDek() writes a 16-octet tag, so the check refuses ' +
          'nothing it ever wrote');
  t.equal(crypto.decryptWithDek(dek, sealed, 'tag-probe'), secret,
          'A2. a value with its whole tag still opens');

  t.log.info('=== B. decryptWithDek() refuses a cut tag ===');
  [4, 12].forEach(function (n) {
    const cut = cutField(sealed, 5, n);
    const out = attempt(function () {
      return crypto.decryptWithDek(dek, cut, 'tag-probe');
    });
    t.check(!out.opened,
            'B. a stored value whose tag is cut to ' + n + ' octets does ' +
            'not open', JSON.stringify(out));
    t.equal(out.code, CODE,
            'B. and it is refused as a short tag (' + CODE + '), before ' +
            'the cipher, not as a tag that failed to verify');
  });

  t.log.info('=== C. unwrapDek() refuses a cut tag ===');
  const kek = nodeCrypto.randomBytes(32).toString('base64');
  const aad = 'sts dek v1|' + dekId + '|s|r|c';
  const wrapped = crypto.wrapDek(kek, dek, aad);
  t.equal(Buffer.from(String(wrapped).split('$')[4], 'base64').length, 16,
          'C1. wrapDek() writes a 16-octet tag');
  const whole = attempt(function () {
    return crypto.unwrapDek(kek, wrapped, aad);
  });
  t.check(whole.opened && Buffer.isBuffer(whole.value) &&
          whole.value.length === 32,
          'C2. a wrapped key with its whole tag still unwraps',
          JSON.stringify({ opened: whole.opened, message: whole.message }));
  [4, 12].forEach(function (n) {
    const cut = cutField(wrapped, 4, n);
    const out = attempt(function () {
      return crypto.unwrapDek(kek, cut, aad);
    });
    t.check(!out.opened,
            'C. a wrapped key whose tag is cut to ' + n + ' octets does not ' +
            'unwrap', JSON.stringify({ opened: out.opened }));
    t.equal(out.code, CODE,
            'C. and it is refused as a short tag (' + CODE + ')');
  });

  t.log.info('=== D. the counters count the refusal ===');
  const before = crypto.kekAccounting();
  attempt(function () {
    return crypto.decryptWithDek(dek, cutField(sealed, 5, 4), 'tag-probe');
  });
  const after = crypto.kekAccounting();
  const failures = function (acc) {
    log.debug("Entering failures().");
    log.debug("Leaving failures().");
    const row = (acc.labels || []).filter(function (one) {
      return one.label === 'tag-probe';
    })[0] || {};
    return Number(row.failures || 0);
  };
  t.check(failures(after) === failures(before) + 1,
          'D1. a refused short tag counts as a failure to read, as any ' +
          'value that will not open does',
          JSON.stringify({ before: failures(before), after: failures(after) }));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'stored_gcm_tag_length',
  describe: 'A value sealed under a data encryption key and a wrapped data ' +
            'encryption key are held to the whole 128-bit AES-GCM tag: a ' +
            'tag cut to 4 or 12 octets is refused STS-KEYS-0254, and a ' +
            'whole one still opens',
  run: run
};
