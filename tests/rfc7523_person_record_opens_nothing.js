// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: rfc7523_person_record_opens_nothing.js
//
// ===========================================================================
// VERIFYING AN ASSERTION A PERSON SIGNED OPENS NONE OF THEIR PRIVATE KEYS
// (#3038, ASVS 5.0.0 11.7.2).
//
// `person_assertions.recordFor()` read a person's record with every sealed
// private key OPENED, and the RFC 7523 grant reads that record — directly,
// and through `issuerFor()`, which reads one per holder of a key pair. So a
// token request carrying an assertion a person signed unsealed every private
// key that person held, into plaintext PEM in a request worker, for a check
// that needs public keys and certificates only. No caller used what was
// opened.
//
// **THE KEYS ARE SEALED FOR REAL HERE, OR THE TEST PROVES NOTHING.** In
// development mode the key-encryption key does not persist, so `write()`
// stores the private half in the clear and nothing would ever be opened
// whatever the reader did. And since #3036 `write()` stores no person's
// private half at all, so `writeSealed()` puts on the entry what an earlier
// version left there — the private half sealed in a stand-in envelope — and
// the stand-in `keystore.open()` below COUNTS: the assertion is that the
// verification, the record and both profiles' issuer lookups made no call
// to it at all, and that the record carries no `privateKeyPem` while still
// saying the private half is held. Against the code before #3038 the count
// is one per sealed key per read.
//
// And the other direction, so the count is not zero because the stand-in is
// never reached: a revocation still has to learn which key pair a sealed
// value belongs to in order to drop it, and it does open.
//
// **THE NAME SORTS AFTER `pki.js`** for `rfc7523_person_issuer.js`'s reason:
// every file in `tests/` runs in one process in name order, and the first to
// build the Root chooses its subject. `pki.hasChain()` uses what is there.
// ===========================================================================

const nodeCrypto = require('crypto');
const keystore = require('../common/keystore');
const pki = require('../common/pki');
const personAssertions = require('../common/person_assertions');
const assertionGrant = require('../oauth-oidc/assertion_grant');
// Fills `person_assertions.setDirectory()`; without it nobody is an issuer
// and every assertion is refused for the wrong reason.
const ldap = require('../ldap/ldap_server');

const log = require('bunyan').createLogger({
  name: 'rfc7523_person_record_opens_nothing',
  level: process.env.LOG_LEVEL || 'info' });

const AUD = ['https://localhost:8081/oauth2/token'];
const RUN = nodeCrypto.randomBytes(4).toString('hex');

function b64u(buf) {
  log.debug("Entering b64u().");
  log.debug("Leaving b64u().");
  return Buffer.from(buf).toString('base64url');
}

// This file's own signer, for `rfc7523_person_issuer.js`'s reason: the
// document under test is not built by the module that verifies it.
function signJws(header, payload, privateKeyPem) {
  log.debug("Entering signJws().");
  const head = b64u(Buffer.from(JSON.stringify(header), 'utf8'));
  const body = b64u(Buffer.from(JSON.stringify(payload), 'utf8'));
  const signing = head + '.' + body;
  const digest = { RS256: 'sha256', RS384: 'sha384', RS512: 'sha512',
                   ES256: 'sha256', ES384: 'sha384' }[header.alg];
  if (!digest) {
    log.debug("Leaving signJws(). Unsupported.");
    throw new Error('this file signs RS* and ES*; asked for ' + header.alg);
  }
  const options = /^ES/.test(header.alg)
    ? { key: privateKeyPem, dsaEncoding: 'ieee-p1363' } : privateKeyPem;
  const sig = nodeCrypto.sign(digest, Buffer.from(signing, 'ascii'), options);
  log.debug("Leaving signJws().");
  return signing + '.' + b64u(sig);
}

// Writes an issued key pair, then puts on the entry what an EARLIER version
// left there: its private half sealed (the stand-in envelope) and a record
// without #3036's `privateKeyKept: false`. No door of this version stores a
// person's private half any more (#3036), and the readers this file is about
// have to be shown NOT opening one that is there.
function writeSealed(name, record, purpose) {
  log.debug("Entering writeSealed().");
  const written = personAssertions.write(name, record, { purpose: purpose });
  const names = { jwt: ['stsassertionprivatekey', 'stsassertionkeypair'],
                  saml: ['stssamlassertionprivatekey',
                         'stssamlassertionkeypair'] }[purpose];
  const found = ldap.locateEntry(name);
  const attrs = (found && found.stored && found.stored.attributes) || {};
  let id = null;
  attrs[names[1]] = (attrs[names[1]] || []).map(function (text) {
    const one = JSON.parse(String(text));
    delete one.privateKeyKept;
    id = one.id;
    return JSON.stringify(one);
  });
  attrs[names[0]] = ['$aesgcm$' + Buffer.from(JSON.stringify({
    id: id, pem: record.privateKeyPem })).toString('base64')];
  log.debug("Leaving writeSealed().");
  return written;
}

// Runs `fn` with a `keystore.open()` that opens what the stand-in sealed and
// COUNTS every call. Resolves to `{ value, opens }`.
async function countingOpens(fn) {
  log.debug("Entering countingOpens().");
  const open = keystore.open;
  let opens = 0;
  keystore.open = function (value) {
    opens += 1;
    const text = String(value || '');
    return text.indexOf('$aesgcm$') === 0
      ? Buffer.from(text.slice(8), 'base64').toString() : null;
  };
  try {
    const value = await fn();
    return { value: value, opens: opens };
  } finally {
    keystore.open = open;
    log.debug("Leaving countingOpens(). " + opens + " open(s).");
  }
}

function anyPrivatePem(record) {
  log.debug("Entering anyPrivatePem().");
  const rows = ((record && record.keys && record.keys.jwt) || [])
    .concat((record && record.keys && record.keys.saml) || []);
  const found = rows.some(function (one) {
    return 'privateKeyPem' in one;
  });
  log.debug("Leaving anyPrivatePem(). " + found);
  return found;
}

async function run(t) {
  log.debug("Entering run().");
  t.check(personAssertions.storable(),
          'the directory filled person_assertions.setDirectory()');
  const built = pki.hasChain() ? { ok: true } : await pki.start({});
  t.check(built.ok, 'a certificate authority exists to issue from',
          (built.errors || []).join(' '));

  const NAME = 'pron-' + RUN;
  ldap.createUser(NAME, {});
  const jwt = await pki.issueSigningKeyPair(undefined, {
    identifier: NAME, purpose: 'jwt', subjectKind: 'person' });
  const saml = await pki.issueSigningKeyPair(undefined, {
    identifier: NAME, purpose: 'saml', subjectKind: 'person' });
  t.check(jwt.ok && saml.ok, 'a JWT and a SAML key pair are issued to ' +
          'a person', (jwt.errors || []).concat(saml.errors || []).join(' '));
  const wroteJwt = writeSealed(NAME, jwt.issued, 'jwt');
  const wroteSaml = writeSealed(NAME, saml.issued, 'saml');
  t.check(wroteJwt.ok && wroteSaml.ok,
          'and both carry the SEALED private half an earlier version left',
          (wroteJwt.errors || []).concat(wroteSaml.errors || []).join(' '));

  const record = jwt.issued;
  const now = Math.floor(Date.now() / 1000);
  const assertion = signJws({ alg: record.jwsAlg, typ: 'JWT',
                              kid: record.kid },
    { iss: NAME, sub: NAME, aud: AUD[0], iat: now, exp: now + 120,
      jti: 'pron-' + RUN }, record.privateKeyPem);

  const verified = await countingOpens(function () {
    return assertionGrant.verify({ assertion: assertion, audiences: AUD });
  });
  t.check(verified.value.ok && verified.value.person === NAME,
          'an assertion the person signed about themselves verifies',
          verified.value.description);
  t.equal(verified.opens, 0,
          'and verifying it opened NONE of the person\'s sealed private ' +
          'keys (#3038): the check reads public keys and certificates, and ' +
          'an unseal there put plaintext PEM in the request worker for ' +
          'nothing');

  const read = await countingOpens(function () {
    return { record: personAssertions.recordFor(NAME),
             jwt: personAssertions.issuerFor(NAME),
             saml: personAssertions.issuerFor(NAME, 'saml') };
  });
  t.equal(read.opens, 0, 'recordFor() and both profiles\' issuerFor() ' +
          'open no seal either');
  t.check(read.value.record && read.value.record.hasKeyPair &&
          read.value.record.hasSamlKeyPair,
          'and the record still says the person holds a valid key pair ' +
          'in each profile');
  t.check(!anyPrivatePem(read.value.record) &&
          !anyPrivatePem(read.value.jwt && read.value.jwt.record) &&
          !anyPrivatePem(read.value.saml && read.value.saml.record),
          'with NO privateKeyPem on any row of any record a reader is ' +
          'handed — not opened, and not copied sealed');
  t.check(read.value.record.keys.jwt[0].privateKeyHeld &&
          read.value.record.keys.saml[0].privateKeyHeld,
          'while privateKeyHeld still answers whether the service holds ' +
          'the private half, from the count of sealed values');

  const revoked = await countingOpens(function () {
    return personAssertions.revoke(NAME, 'jwt', record.kid,
                                   'keyCompromise', {});
  });
  t.check(revoked.value && revoked.value.ok,
          'a revocation of the JWT key pair succeeds',
          JSON.stringify(revoked.value).slice(0, 200));
  t.check(revoked.opens > 0, 'and it DOES open the sealed values, to learn ' +
          'which key pair each belongs to — so the zero counts above are ' +
          'the readers opening nothing, not a stand-in nobody reaches');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'rfc7523_person_record_opens_nothing',
  describe: 'verifying an assertion a person signed, and reading their ' +
            'record, opens none of their sealed private keys (#3038)',
  run: run
};
