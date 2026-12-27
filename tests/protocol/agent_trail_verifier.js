// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: tests/protocol/agent_trail_verifier.js
//
// ---------------------------------------------------------------------------
// A VERIFIER OF AN EXPORTED AUDIT TRAIL (#3028), written from
// draft-sharif-agent-audit-trail-12, section 6.3, and from nothing of the
// service: its own canonical JSON, node's own digests and signatures. Not a
// job of its own; `sts_agent_governance.js` and `tests/agent_audit_trail.js`
// use it.
//
// ML-DSA-65 is checked by node where this node has it. Where it has not, the
// record's ES256 signature is what proves it, and a record without one fails.
// ---------------------------------------------------------------------------

const crypto = require('crypto');

const log = require('bunyan').createLogger({ name: 'agent_trail_verifier',
  level: process.env.LOG_LEVEL || 'info' });

const FIELDS = ['record_id', 'timestamp', 'agent_id', 'principal',
  'agent_version', 'session_id', 'action_type', 'action_detail', 'outcome',
  'trust_level', 'parent_record_id', 'prev_hash', 'record_phase'];

// RFC 8785 for what a record holds: texts, whole numbers, booleans, null,
// lists and objects.
function canonical(value) {
  if (Array.isArray(value)) {
    return '[' + value.map(canonical).join(',') + ']';
  }
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map((name) =>
      JSON.stringify(name) + ':' + canonical(value[name])).join(',') + '}';
  }
  if (typeof value === 'number' && !Number.isSafeInteger(value)) {
    throw new Error('a number outside of the profile: ' + value);
  }
  return JSON.stringify(value);
}

function sha256(data) {
  log.debug('Entering sha256().');
  log.debug('Leaving sha256().');
  return crypto.createHash('sha256').update(data).digest();
}

function without(record, names) {
  log.debug('Entering without().');
  const out = Object.assign({}, record);
  names.forEach((name) => delete out[name]);
  log.debug('Leaving without().');
  return out;
}

function hashOf(record) {
  log.debug('Entering hashOf().');
  log.debug('Leaving hashOf().');
  return sha256(canonical(without(record, ['batch']))).toString('hex');
}

function thumbprint(jwk) {
  log.debug('Entering thumbprint().');
  const names = jwk.kty === 'AKP' ? ['alg', 'kty', 'pub']
    : ['crv', 'kty', 'x', 'y'];
  const out = {};
  names.forEach((name) => {
    out[name] = jwk[name];
  });
  log.debug('Leaving thumbprint().');
  return sha256(canonical(out)).toString('base64url');
}

// ML-DSA-65 by this node, or null where it has none.
function byNode(jwk, digest, signature) {
  log.debug('Entering byNode().');
  let out = null;
  try {
    const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    out = crypto.verify(null, digest, key, signature);
  } catch (e) {
    log.debug('Caught in byNode(): ' + ((e && e.message) || e));
  }
  log.debug('Leaving byNode(). ' + out);
  return out;
}

// Why a record's signatures do not prove it, or ''.
function unsigned(record, keys) {
  log.debug('Entering unsigned().');
  const text = Buffer.from(canonical(without(record,
    ['signature', 'signature_classical', 'batch'])), 'utf8');
  const classical = function (kid, value) {
    const jwk = keys.get(kid);
    return !!jwk && jwk.crv === 'P-256' && crypto.verify('sha256', text,
      { key: crypto.createPublicKey({ key: jwk, format: 'jwk' }),
        dsaEncoding: 'ieee-p1363' }, Buffer.from(String(value), 'base64url'));
  };
  let why = '';
  if (record.sig_alg === 'ES256') {
    why = classical(record.signer_kid, record.signature) ? '' : 'ES256';
  } else if (record.sig_alg === 'ML-DSA-65') {
    const jwk = keys.get(record.signer_kid);
    const second = record.signature_classical === undefined ? null
      : classical(record.signer_kid_classical, record.signature_classical);
    const first = jwk && jwk.alg === 'ML-DSA-65' ? byNode(jwk, sha256(text),
      Buffer.from(String(record.signature), 'base64url')) : false;
    why = first === false || second === false ||
      (first === null && second === null) ? 'ML-DSA-65' : '';
  } else {
    why = 'no algorithm';
  }
  log.debug('Leaving unsigned(). ' + why);
  return why && 'the signature: ' + why;
}

/**
 * Checks a trail as section 6.3 says.
 *
 * @param text - the JSON Lines
 * @param jwks - the public keys the realm publishes
 * @returns `{ ok, complete, why, records }`
 */
async function verify(text, jwks) {
  log.debug('Entering verify().');
  const keys = new Map((jwks || []).filter((jwk) => jwk.kty === 'AKP' ||
    jwk.kty === 'EC').map((jwk) => [thumbprint(jwk), jwk]));
  const records = String(text).split('\n').filter(Boolean).map(JSON.parse);
  const ids = new Set();
  const digests = [];
  let why = records.length ? '' : 'no records';
  for (let i = 0; i < records.length && !why; i += 1) {
    const one = records[i];
    const last = records[i - 1];
    const missing = FIELDS.filter((name) => one[name] === undefined);
    const bad = [
      [missing.length, 'without ' + missing.join()],
      [ids.has(one.record_id), 'an id twice'],
      [one.parent_record_id !== (last ? last.record_id : null), 'parent'],
      [one.prev_hash !== (last ? hashOf(last) : null), 'the chain'],
      [one.sequence_number !== i, 'the sequence'],
      [last && Date.parse(one.timestamp) < Date.parse(last.timestamp),
       'the time'],
      [last && one.session_id !== last.session_id, 'the session'],
      [one.trust_level !== 'L1' && !ids.has((one.principal || {})
        .authority_ref), 'an authority that is not in the file']]
      .filter((pair) => pair[0]).map((pair) => pair[1]);
    if (one.prev_hash) {
      digests.push(Buffer.from(one.prev_hash, 'hex'));
    }
    ids.add(one.record_id);
    const problem = bad[0] || unsigned(one, keys);
    why = problem ? 'record ' + i + ': ' + problem : '';
  }
  const end = records[records.length - 1] || { action_detail: {} };
  const complete = end.action_detail.event === 'session_end' &&
    end.action_detail.session_hash === sha256(Buffer.concat(digests))
      .toString('hex');
  log.debug('Leaving verify(). ' + why);
  return { ok: !why, complete: complete, why: why ||
    (complete ? '' : 'the end is missing'), records: records };
}

/**
 * Computes the chain of altered records again, as somebody without the key
 * could.
 *
 * @param records - the records
 * @returns them, chained
 */
function rechain(records) {
  log.debug('Entering rechain().');
  records.forEach((one, i) => {
    one.prev_hash = i ? hashOf(records[i - 1]) : null;
  });
  log.debug('Leaving rechain().');
  return records;
}

module.exports = { verify: verify, rechain: rechain };
