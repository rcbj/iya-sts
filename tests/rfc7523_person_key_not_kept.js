// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: rfc7523_person_key_not_kept.js
//
// ===========================================================================
// A PERSON'S GENERATED ASSERTION KEY PAIR IS GIVEN ONCE AND NOT KEPT (#3036,
// ASVS 5.0.0 11.1.1).
//
// `docs/v1.2.x/key-management.md` (*Who may hold a key*) says a person's
// assertion key pair is given once and not kept, so it has one holder. Until
// #3036 `person_assertions.write()` also sealed the private half onto the
// person's entry (`stsAssertionPrivateKey`, `stsSamlAssertionPrivateKey`),
// which made this service a second holder. Nothing ever read that copy back
// for use.
//
// What this file holds, on the entry itself rather than on any reply:
//
//   A. An issue of either profile hands the private key back and leaves NO
//      private value on the entry; the record says `privateKeyHeld` false.
//   B. A private half an EARLIER version stored is LEFT ALONE by a later
//      issue — rcbj's decision on #3036: nothing deletes key material on
//      upgrade — and is still reported held for its own key pair only, not
//      for the new one beside it (the `privateKeyKept: false` marker).
//   C. Revoking that earlier key pair drops its private half, as it always
//      did: that is the one way such a copy goes.
//
// The earlier version's state is made by hand on the entry — a sealed value
// with the stand-in envelope and a record without the marker — because no
// door of this version can produce it any more.
//
// **THE NAME SORTS AFTER `pki.js`** for `rfc7523_person_issuer.js`'s reason.
// ===========================================================================

const nodeCrypto = require('crypto');
const keystore = require('../common/keystore');
const pki = require('../common/pki');
const personAssertions = require('../common/person_assertions');
// Fills `person_assertions.setDirectory()`, and is how this file reads and
// shapes the raw entry.
const ldap = require('../ldap/ldap_server');

const log = require('bunyan').createLogger({
  name: 'rfc7523_person_key_not_kept',
  level: process.env.LOG_LEVEL || 'info' });

const RUN = nodeCrypto.randomBytes(4).toString('hex');
const PRIVATE = { jwt: 'stsassertionprivatekey',
                  saml: 'stssamlassertionprivatekey' };
const RECORDS = { jwt: 'stsassertionkeypair',
                  saml: 'stssamlassertionkeypair' };

function attributesOf(name) {
  log.debug("Entering attributesOf().");
  const found = ldap.locateEntry(name);
  log.debug("Leaving attributesOf().");
  return (found && found.stored && found.stored.attributes) || {};
}

function privateValues(name, purpose) {
  log.debug("Entering privateValues().");
  const values = attributesOf(name)[PRIVATE[purpose]] || [];
  log.debug("Leaving privateValues().");
  return (Array.isArray(values) ? values : [values]).filter(Boolean);
}

async function issueAndWrite(name, purpose) {
  log.debug("Entering issueAndWrite().");
  const issued = await pki.issueSigningKeyPair(undefined, {
    identifier: name, purpose: purpose, subjectKind: 'person' });
  const written = issued.ok
    ? personAssertions.write(name, issued.issued, { purpose: purpose })
    : { ok: false, errors: issued.errors };
  log.debug("Leaving issueAndWrite().");
  return { issued: issued, written: written };
}

// Runs `fn` with a `keystore.open()` that opens the stand-in envelope.
function withStandInOpen(fn) {
  log.debug("Entering withStandInOpen().");
  const open = keystore.open;
  keystore.open = function (value) {
    const text = String(value || '');
    return text.indexOf('$aesgcm$') === 0
      ? Buffer.from(text.slice(8), 'base64').toString() : null;
  };
  try {
    return fn();
  } finally {
    keystore.open = open;
    log.debug("Leaving withStandInOpen().");
  }
}

function rowFor(name, purpose, id) {
  log.debug("Entering rowFor().");
  const row = personAssertions.listFor(name, purpose).filter(function (one) {
    return one.id === id;
  })[0] || null;
  log.debug("Leaving rowFor().");
  return row;
}

async function run(t) {
  log.debug("Entering run().");
  t.check(personAssertions.storable(),
          'the directory filled person_assertions.setDirectory()');
  const built = pki.hasChain() ? { ok: true } : await pki.start({});
  t.check(built.ok, 'a certificate authority exists to issue from',
          (built.errors || []).join(' '));

  // -------------------------------------------------------------------------
  t.log.info('=== A. an issue keeps no private half ===');
  const NAME = 'pknk-' + RUN;
  ldap.createUser(NAME, {});
  for (const purpose of ['jwt', 'saml']) {
    const made = await issueAndWrite(NAME, purpose);
    t.check(made.issued.ok && made.written.ok,
            'A. a ' + purpose + ' key pair is issued to a person and ' +
            'written', (made.written.errors || []).join(' '));
    t.check(/PRIVATE KEY/.test(String(made.issued.issued.privateKeyPem)),
            'A. the private key comes back to the caller, once');
    t.equal(privateValues(NAME, purpose).length, 0,
            'A. and the entry holds NO private value for ' + purpose +
            ' (#3036): the person is its one holder');
    const id = purpose === 'saml' ? made.issued.issued.certificateThumbprint
                                  : made.issued.issued.kid;
    const row = rowFor(NAME, purpose, id);
    t.check(row && row.state === 'valid' && row.privateKeyHeld === false,
            'A. the key pair reads valid, its private half not held',
            JSON.stringify(row || {}).slice(0, 200));
    t.check(made.written.key && made.written.key.privateKeyHeld === false,
            'A. and write() says so in its answer');
  }
  const published = personAssertions.holders().filter(function (one) {
    return one.username === NAME;
  })[0];
  t.check(published && published.jwt.keys.every(function (one) {
            return !('privateKeyKept' in one);
          }), 'A. holders() publishes no privateKeyKept marker (its model ' +
          'is closed)');

  // -------------------------------------------------------------------------
  t.log.info('=== B. a copy an earlier version stored is left alone ===');
  const OLD = 'pknk-old-' + RUN;
  ldap.createUser(OLD, {});
  const first = await issueAndWrite(OLD, 'jwt');
  t.check(first.written.ok, 'B. a first key pair is written',
          (first.written.errors || []).join(' '));
  const oldKid = first.issued.issued.kid;
  // THE EARLIER VERSION'S STATE: its record without the marker and its
  // private half sealed on the entry.
  const attrs = attributesOf(OLD);
  attrs[RECORDS.jwt] = (attrs[RECORDS.jwt] || []).map(function (text) {
    const record = JSON.parse(String(text));
    delete record.privateKeyKept;
    return JSON.stringify(record);
  });
  const legacy = '$aesgcm$' + Buffer.from(JSON.stringify({
    id: oldKid, pem: first.issued.issued.privateKeyPem })).toString('base64');
  attrs[PRIVATE.jwt] = [legacy];
  t.check(rowFor(OLD, 'jwt', oldKid).privateKeyHeld,
          'B. the earlier key pair reads as held');

  // The later issue's write opens the sealed value to learn whose it is,
  // which is what a process holding the right key-encryption key does.
  const laterIssued = await pki.issueSigningKeyPair(undefined, {
    identifier: OLD, purpose: 'jwt', subjectKind: 'person' });
  const later = { issued: laterIssued, written: withStandInOpen(function () {
    return personAssertions.write(OLD, laterIssued.issued, { purpose: 'jwt' });
  }) };
  t.check(later.written.ok, 'B. a later issue beside it is written',
          (later.written.errors || []).join(' '));
  t.equal(JSON.stringify(privateValues(OLD, 'jwt')), JSON.stringify([legacy]),
          'B. the earlier private half is LEFT EXACTLY AS IT WAS (rcbj\'s ' +
          'decision on #3036: nothing deletes it on upgrade), and nothing ' +
          'was added beside it');
  t.check(rowFor(OLD, 'jwt', oldKid).privateKeyHeld === true &&
          rowFor(OLD, 'jwt', later.issued.issued.kid).privateKeyHeld ===
            false,
          'B. it is reported held for its own key pair and NOT for the new ' +
          'one — the marker keeps a sealed value an earlier version stored ' +
          'from being counted as the new key pair\'s');

  // -------------------------------------------------------------------------
  t.log.info('=== C. revoking the earlier key pair drops its copy ===');
  const revoked = withStandInOpen(function () {
    return personAssertions.revoke(OLD, 'jwt', oldKid, 'keyCompromise', {});
  });
  t.check(revoked && revoked.ok, 'C. the earlier key pair is revoked',
          JSON.stringify(revoked).slice(0, 200));
  t.equal(privateValues(OLD, 'jwt').length, 0,
          'C. and its private half is gone from the entry — the one way a ' +
          'copy an earlier version stored goes');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'rfc7523_person_key_not_kept',
  describe: 'a person\'s generated assertion key pair is handed over once ' +
            'and its private half is not stored; an earlier version\'s ' +
            'copy is left until its key pair is revoked (#3036)',
  run: run
};
