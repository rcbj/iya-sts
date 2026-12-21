// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sealed_value_binding.js
//
// ===========================================================================
// A SEALED VALUE OPENS ONLY AS WHAT, WHERE AND WHOSE IT WAS SEALED FOR
// (2026-12-02), AND THE THREE CHECKS ON KEY MATERIAL BESIDE IT.
//
//   A. The envelope: version 3 carries a binding digest and authenticates it
//      with the DEK's class; another class or an edited digest does not
//      open; version 2 still reads; `dekIdOf()` reads both.
//   B. `keystore.open()`: a value under a DEK of another class
//      (STS-KEYS-0259), another realm (0260) or bound to another record
//      (0261) is refused when it is version 3; an unbound (version-2) value
//      still opens for a reader naming a record, and read as another class
//      or for another realm it opens and the mismatch is said once;
//      `anyClass` opens any class; a version-2 value under a `rehomed` DEK
//      opens for its reader; `reseal()` keeps the
//      binding; `classOf()` names the class without opening.
//   C. `credentials.ts`: a person's TOTP, HOTP, YubiKey OTP secret and
//      recovery codes are sealed bound to their entryUUID; a secret copied
//      onto another person's entry is UNUSABLE there; a value sealed before
//      the binding still opens and is sealed bound at its next write; a
//      rename (same entryUUID) and an alias keep it readable; a vault
//      copied into the TOTP attribute does not open (another class).
//   D. `kekBytes()`: hex and base64 read; unpadded letters-only base64
//      read and warned (STS-KEYS-0264); a passphrase and letters that are
//      not canonical base64 refused (STS-KEYS-0262); a short key is 0002;
//      raw bytes and their text reading still read.
//   E. A stored scrypt hash's parameters are bounded on read
//      (STS-KEYS-0263): `$scrypt$2$1$1$…` never matches, a hash this
//      service writes and the older defaults still verify.
//   F. The cluster version gate (`krb5_person_keys.ts`'s, for a raised
//      Kerberos count, asked again): a bound seal is version 3 only while
//      every live node reports 1.2.0 or later — no cluster, all 1.2: v3; a
//      membership not read, no live node, a 1.1.1 node or one with no
//      version: v2, still opening; a node that left or lapsed not counted;
//      a 1.1 node joining between two seals moves the next one.
//
// In process: it needs an ephemeral key-encryption key and a stub
// directory, and the refusals are not visible over HTTP by design.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');

const crypto = require('../common/crypto');

const log = require('bunyan').createLogger({ name: 'sealed_value_binding',
  level: process.env.LOG_LEVEL || 'info' });

// Throws, and answers the message; '' when it did not throw.
function thrown(fn) {
  log.debug("Entering thrown().");
  try {
    fn();
  } catch (e) {
    log.debug("Caught in thrown(): " + ((e && e.message) || e));
    log.debug("Leaving thrown(). Threw.");
    return String((e && e.message) || e);
  }
  log.debug("Leaving thrown(). Did not throw.");
  return '';
}

// A directory of people for `Credentials`: each a name, an entryUUID (and
// aliases), and the attributes the credential functions read and write.
function stubDirectory(people) {
  log.debug("Entering stubDirectory().");
  const attr = function (name, which) {
    log.debug("Entering stubDirectory.attr().");
    const p = people[name];
    log.debug("Leaving stubDirectory.attr().");
    return p ? (p[which] || '') : '';
  };
  const write = function (name, which, value) {
    log.debug("Entering stubDirectory.write().");
    const p = people[name];
    if (!p) {
      log.debug("Leaving stubDirectory.write(). Nobody.");
      return false;
    }
    p[which] = value === null || value === undefined ? '' : String(value);
    log.debug("Leaving stubDirectory.write().");
    return true;
  };
  log.debug("Leaving stubDirectory().");
  return {
    readPassword: function () {
      return '';
    },
    writePassword: function () {
      return true;
    },
    entryUuidsOf: function (name) {
      const p = people[name];
      return p ? p.uuids.slice(0) : [];
    },
    readTotp: function (name) {
      return attr(name, 'totp');
    },
    writeTotp: function (name, value) {
      return write(name, 'totp', value);
    },
    readHotp: function (name) {
      return attr(name, 'hotp');
    },
    writeHotp: function (name, value) {
      return write(name, 'hotp', value);
    },
    readYubi: function (name) {
      return attr(name, 'yubi');
    },
    writeYubi: function (name, value) {
      return write(name, 'yubi', value);
    },
    readBackupCodes: function (name) {
      return attr(name, 'codes');
    },
    writeBackupCodes: function (name, value) {
      return write(name, 'codes', value);
    }
  };
}

// The secret a TOTP, HOTP or YubiKey record holds, sealed: its envelope's
// version ('2' or '3').
function versionOf(raw) {
  log.debug("Entering versionOf().");
  let parsed = null;
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    log.debug("Caught in versionOf(): " + ((e && e.message) || e));
    parsed = null;
  }
  const text = parsed ? String(parsed.secret || parsed.vault || '') : '';
  log.debug("Leaving versionOf().");
  return text.split('$')[2] || '';
}

async function run(t) {
  log.debug("Entering run().");
  // -----------------------------------------------------------------------
  // A. THE ENVELOPE
  // -----------------------------------------------------------------------
  t.log.info('=== A. the envelope ===');
  const dek = nodeCrypto.randomBytes(32);
  const dekId = 'dekAAAAAAAAA';
  const digest = crypto.bindingDigest('person|default|u-1|totp-secret');
  const v2 = crypto.encryptWithDek(dekId, dek, 'two', 'probe');
  const v3 = crypto.encryptWithDek(dekId, dek, 'three', 'probe',
                                   { cls: 'totp-secret', digest: digest });
  t.check(v2.split('$')[2] === '2' && v2.split('$').length === 7 &&
          v3.split('$')[2] === '3' && v3.split('$').length === 8,
          'A1. unbound is version 2, bound is version 3 with one more field',
          v3);
  t.check(crypto.dekIdOf(v2) === dekId && crypto.dekIdOf(v3) === dekId,
          'A2. dekIdOf() reads the data key of both');
  t.check(crypto.envelopeBindingOf(v3) === digest &&
          crypto.envelopeBindingOf(v2) === '' &&
          crypto.envelopeBindingOf('nonsense') === null,
          'A3. envelopeBindingOf(): the digest, empty for version 2, null ' +
          'for anything else');
  t.equal(crypto.decryptWithDek(dek, v3, 'probe', 'totp-secret'), 'three',
          'A4. a bound value opens with its class');
  t.equal(crypto.decryptWithDek(dek, v2, 'probe'), 'two',
          'A5. and a version-2 value still opens');
  t.check(!!thrown(function () {
    crypto.decryptWithDek(dek, v3, 'probe', 'recovery-codes');
  }), 'A6. a bound value does not open as another class: the class is in ' +
      'its AAD');
  const parts = v3.split('$');
  parts[4] = crypto.bindingDigest('person|default|u-2|totp-secret');
  t.check(!!thrown(function () {
    crypto.decryptWithDek(dek, parts.join('$'), 'probe', 'totp-secret');
  }), 'A7. nor with its binding digest edited to another record\'s');
  const sivKey = nodeCrypto.randomBytes(64);
  const siv = crypto.encryptWithDek(dekId, sivKey, 'siv', 'probe',
                                    { cls: 'directory', digest: digest });
  t.check(/^\$aessiv\$3\$/.test(siv) &&
          crypto.decryptWithDek(sivKey, siv, 'probe', 'directory') === 'siv' &&
          !!thrown(function () {
            crypto.decryptWithDek(sivKey, siv, 'probe', 'other');
          }), 'A8. AES-256-SIV binds the same way');

  // -----------------------------------------------------------------------
  // B. keystore.open()
  // -----------------------------------------------------------------------
  t.log.info('=== B. keystore.open() ===');
  const keystore = require('../common/keystore');
  keystore.reset();
  t.check(keystore.useEphemeralKek(nodeCrypto.randomBytes(32)
    .toString('hex')), 'B0. an ephemeral key-encryption key is taken');
  try {
    const bound = keystore.seal('totp', 'totp-secret', 'cell',
                                { binding: 'person|default|u-1|totp' });
    t.check(/^\$aes(gcm|siv)\$3\$/.test(String(bound)),
            'B1. seal() with a binding writes version 3');
    t.equal(keystore.open(bound, 'totp-secret',
                          { binding: 'person|default|u-1|totp' }), 'totp',
            'B2. it opens for its own record');
    t.equal(keystore.open(bound, 'totp-secret',
                          { binding: ['person|default|u-9|totp',
                                      'person|default|u-1|totp'] }), 'totp',
            'B3. and for a list naming its record (an alias)');
    t.equal(keystore.open(bound, 'totp-secret',
                          { binding: 'person|default|u-2|totp' }), null,
            'B4. not for another record (STS-KEYS-0261)');
    t.equal(keystore.open(bound, 'recovery-codes'), null,
            'B5. nor read as another class (STS-KEYS-0259)');
    t.equal(keystore.open(bound, 'totp-secret', { realm: 'other-realm' }),
            null, 'B6. nor for another realm (STS-KEYS-0260)');
    t.equal(keystore.open(bound, 'totp-secret', { realm: '' }), 'totp',
            'B7. the default realm named as \'\' is its own');
    t.equal(keystore.open(bound, 'rehome', { anyClass: true }), 'totp',
            'B8. anyClass opens it whatever the class (re-homing)');
    t.equal(keystore.classOf(bound), 'totp-secret',
            'B9. classOf() names its class without opening it');
    const unbound = keystore.seal('old', 'totp-secret', 'cell');
    t.check(/^\$aes(gcm|siv)\$2\$/.test(String(unbound)) &&
            keystore.open(unbound, 'totp-secret',
                          { binding: 'person|default|u-2|totp' }) === 'old',
            'B10. an unbound (version-2) value opens for a reader naming a ' +
            'record: every value sealed before the binding is one');
    // A VERSION-2 MISMATCH IS SAID, NOT REFUSED: its class and realm were
    // never bound to it, and a refusal would leave stored data unopenable.
    const said = [];
    const bunyanProto = require('bunyan').prototype;
    const originalWarn = bunyanProto.warn;
    bunyanProto.warn = function () {
      said.push(Array.prototype.join.call(arguments, ' '));
      return originalWarn.apply(this, arguments);
    };
    let asOther = null;
    let asOtherAgain = null;
    let inOtherRealm = null;
    try {
      asOther = keystore.open(unbound, 'hotp-secret');
      asOtherAgain = keystore.open(unbound, 'hotp-secret');
      inOtherRealm = keystore.open(unbound, 'totp-secret',
                                   { realm: 'other-realm' });
    } finally {
      bunyanProto.warn = originalWarn;
    }
    const count = function (code) {
      log.debug("Entering count().");
      log.debug("Leaving count().");
      return said.filter(function (line) {
        return line.indexOf(code) >= 0;
      }).length;
    };
    t.check(asOther === 'old' && asOtherAgain === 'old' &&
            count('STS-KEYS-0259') === 1,
            'B11. a version-2 value read as another class opens, and is ' +
            'said once (STS-KEYS-0259) for two reads', JSON.stringify(said));
    t.check(inOtherRealm === 'old' && count('STS-KEYS-0260') === 1,
            'B11b. and read for another realm opens, said once ' +
            '(STS-KEYS-0260)', JSON.stringify(said));
    const rehomed = keystore.seal('moved', 'rehomed', 'cell');
    t.equal(keystore.open(rehomed, 'totp-secret'), 'moved',
            'B12. a version-2 value under a `rehomed` data key opens for ' +
            'its reader, as a re-homing sealed every class under it');
    const minted = keystore.seal('row', 'minted-rows', undefined,
                                 { realm: '' });
    t.equal(keystore.open(minted, 'minted-rows'), 'row',
            'B13. a reader naming its own class opens as it always did');
    t.equal(keystore.open(minted), 'row',
            'B14. and one naming no class is not checked');
  } finally {
    keystore.reset();
  }

  // -----------------------------------------------------------------------
  // C. A PERSON'S SECRETS
  // -----------------------------------------------------------------------
  t.log.info('=== C. a person\'s secrets, bound to their entryUUID ===');
  const credentials = require('../common/credentials');
  keystore.reset();
  keystore.useEphemeralKek(nodeCrypto.randomBytes(32).toString('hex'));
  try {
    // `persists()` is what decides that a secret is sealed; true here so
    // the product path runs over the ephemeral key.
    const ks = Object.assign({}, keystore, {
      persists: function () {
        return true;
      }
    });
    const people = {
      alice: { uuids: ['aaaaaaaa-0000-4000-8000-000000000001'] },
      bob: { uuids: ['bbbbbbbb-0000-4000-8000-000000000002'] }
    };
    const C = credentials.Credentials;
    const cred = new C(Object.assign({}, C.defaultDeps(), { keystore: ks }));
    cred.setDirectory(stubDirectory(people));
    const secret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
    const wrote = cred['writeTotpRecord']('alice', { secret: secret,
                                                     digits: 6, period: 30,
                                                     algorithm: 'SHA1' });
    t.check(wrote && wrote.ok && versionOf(people.alice.totp) === '3',
            'C1. a TOTP secret is written sealed and bound', people.alice.totp);
    const own = cred.totpOf('alice');
    t.check(own && !own.unusable && own.secret === secret,
            'C2. and opens for its own person');
    people.bob.totp = people.alice.totp;
    const copied = cred.totpOf('bob');
    t.check(copied && copied.unusable === true,
            'C3. alice\'s sealed secret copied onto bob\'s entry is UNUSABLE ' +
            'there, never accepted', JSON.stringify(copied));
    // A rename keeps the entryUUID, so the secret stays readable.
    people.alice2 = { uuids: people.alice.uuids.slice(0),
                      totp: people.alice.totp };
    const renamed = cred.totpOf('alice2');
    t.check(renamed && renamed.secret === secret,
            'C4. a renamed person (the same entryUUID) still reads it');
    people.alice.uuids = ['00000000-0000-4000-8000-00000000000a']
      .concat(people.alice.uuids);
    const aliased = cred.totpOf('alice');
    t.check(aliased && aliased.secret === secret,
            'C5. and so does one whose entryUUID became an alias (a create ' +
            'race settled afterwards)');
    // A value sealed before the binding: opens, and is bound at its next
    // write.
    people.bob.totp = JSON.stringify({
      secret: ks.seal(secret, 'totp-secret', 'cell'), sealed: true,
      digits: 6, period: 30, algorithm: 'SHA1' });
    const legacy = cred.totpOf('bob');
    t.check(legacy && legacy.secret === secret &&
            versionOf(people.bob.totp) === '2',
            'C6. a version-2 secret sealed before the binding still opens');
    cred['writeTotpRecord']('bob', Object.assign({}, legacy,
                                                 { lastCounter: 1 }));
    t.check(versionOf(people.bob.totp) === '3' &&
            cred.totpOf('bob').secret === secret,
            'C7. and is sealed bound to bob the next time it is written ' +
            '(every successful use writes the counter back)');
    // The status path, which the console counts with, says the same.
    people.bob.totp = people.alice.totp;
    const status = cred['totpStatusOf']('bob');
    t.check(status && status.unusable === true,
            'C8. the status the console reports says unusable too');
    // HOTP and YubiKey OTP, the same way.
    cred['writeHotpRecord']('alice', { secret: secret, counter: 0,
                                       digits: 6, algorithm: 'SHA1' });
    t.check(versionOf(people.alice.hotp) === '3' &&
            cred.hotpOf('alice').secret === secret,
            'C9. an HOTP secret is bound and opens for its person');
    people.bob.hotp = people.alice.hotp;
    t.check(cred.hotpOf('bob').unusable === true,
            'C10. and is unusable copied onto another');
    // Recovery codes: a LEGACY set (codes, not hashes) is the one that is
    // sealed.
    cred['writeBackupCodesRecord']('alice', [{ hash: 'ABCD-1234' },
                                             { hash: 'EFGH-5678' }], {});
    t.check(versionOf(people.alice.codes) === '3',
            'C11. a sealed recovery-code vault is sealed bound',
            people.alice.codes);
    people.bob.codes = people.alice.codes;
    const bobCodes = cred['backupCodesOf']('bob');
    t.check(bobCodes && bobCodes.unusable === true,
            'C12. and is unusable copied onto another person',
            JSON.stringify(bobCodes));
    // Another class in the TOTP attribute: alice's own vault as her secret.
    const vault = JSON.parse(people.alice.codes).vault;
    people.alice.totp = JSON.stringify({ secret: vault, sealed: true,
                                         digits: 6, period: 30 });
    t.check(cred.totpOf('alice').unusable === true,
            'C13. a recovery-code vault put in the TOTP attribute does not ' +
            'open there (another class)');
  } finally {
    keystore.reset();
  }

  // -----------------------------------------------------------------------
  // D. THE KEY-ENCRYPTION KEY AS TEXT
  // -----------------------------------------------------------------------
  t.log.info('=== D. kekBytes() ===');
  const raw = nodeCrypto.randomBytes(32);
  t.check(crypto.kekBytes(raw.toString('hex')).equals(raw) &&
          crypto.kekBytes(raw.toString('base64')).equals(raw) &&
          crypto.kekBytes(raw.toString('base64url')).equals(raw) &&
          crypto.kekBytes(raw).equals(raw),
          'D1. hex, base64, base64url and raw bytes read as they did');
  const letters = Buffer.from('QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY=',
                              'base64');
  t.check(crypto.kekBytes('QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY=')
    .equals(letters), 'D2. base64 with its padding is read even when its ' +
    'other characters are letters');
  const phrase = thrown(function () {
    crypto.kekBytes('correct horse battery staple is my kek');
  });
  t.check(/STS-KEYS-0262/.test(phrase), 'D3. a passphrase is refused', phrase);
  // Unpadded base64 of letters only: read as base64 (an upgrade must not
  // stop a service whose random key happens to be one), and warned.
  const unpadded = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ';
  const warnings = [];
  const bunyan = require('bunyan');
  const proto = bunyan.prototype;
  const protoWarn = proto.warn;
  proto.warn = function () {
    warnings.push(Array.prototype.slice.call(arguments).join(' '));
    return protoWarn.apply(this, arguments);
  };
  let read = null;
  try {
    read = crypto.kekBytes(unpadded);
  } finally {
    proto.warn = protoWarn;
  }
  t.check(read && read.equals(Buffer.from(unpadded, 'base64')) &&
          read.length === 32 && warnings.some(function (w) {
    return /STS-KEYS-0264/.test(w);
  }), 'D4. unpadded letters-only base64 is read as base64 and warned ' +
      '(STS-KEYS-0264)', JSON.stringify(warnings));
  const notBase64 = thrown(function () {
    crypto.kekBytes('abcdefghijklmnopqrstuvwxyzabcdefghijklmnopq');
  });
  t.check(/STS-KEYS-0262/.test(notBase64),
          'D4b. 43 letters that are not canonical base64 are still refused',
          notBase64);
  const short = thrown(function () {
    crypto.kekBytes('too-short');
  });
  t.check(/STS-KEYS-0002/.test(short), 'D5. a short key is still 0002',
          short);
  const binaryText = raw.toString('utf8');
  t.check(!thrown(function () {
    crypto.kekBytes(binaryText);
  }) || Buffer.from(binaryText.trim(), 'utf8').length < 32,
          'D6. raw random bytes read as text (a key file of raw octets) ' +
          'are still used as they were');

  // -----------------------------------------------------------------------
  // E. A STORED SCRYPT HASH'S PARAMETERS
  // -----------------------------------------------------------------------
  t.log.info('=== E. stored scrypt parameters ===');
  const salt = nodeCrypto.randomBytes(16);
  const stored = function (n, r, p, keylen) {
    log.debug("Entering stored().");
    const out = nodeCrypto.scryptSync('pw', salt, keylen || 32,
      { N: n, r: r, p: p, maxmem: 256 * n * r + 1024 * 1024 });
    log.debug("Leaving stored().");
    return '$scrypt$' + n + '$' + r + '$' + p + '$' + salt.toString('base64') +
           '$' + out.toString('base64');
  };
  t.check(crypto.verifySecret('pw', crypto.hashSecret('pw')),
          'E1. a hash this service writes verifies');
  t.check(crypto.verifySecret('pw', stored(32768, 8, 1)) &&
          crypto.verifySecret('pw', stored(16384, 8, 1)) &&
          crypto.verifySecret('pw', stored(8192, 8, 10)),
          'E2. and so do the older defaults (2^15 and 2^14, r=8, p=1) and ' +
          'the password policy\'s floor (2^13, p=10)');
  t.check(!crypto.verifySecret('pw', stored(2, 1, 1)),
          'E3. $scrypt$2$1$1$… never matches, even for its own password');
  t.check(!crypto.verifySecret('pw', stored(4096, 8, 1)) &&
          !crypto.verifySecret('pw', stored(16384, 4, 1)) &&
          !crypto.verifySecret('pw', stored(16384, 8, 1, 8)),
          'E4. nor N under 2^13, r under 8, or a hash under 16 bytes');
  t.check(!crypto.verifySecret('pw', '$scrypt$30000$8$1$' +
            salt.toString('base64') + '$' +
            nodeCrypto.randomBytes(32).toString('base64')) &&
          !crypto.verifySecret('pw', '$scrypt$4194304$8$1$' +
            salt.toString('base64') + '$' +
            nodeCrypto.randomBytes(32).toString('base64')),
          'E5. nor an N that is not a power of two, or one past 2^20');
  t.check(await crypto.verifySecretAsync('pw', stored(16384, 8, 1)) &&
          !(await crypto.verifySecretAsync('pw', stored(2, 1, 1))),
          'E6. the asynchronous door holds the same bounds');

  // -----------------------------------------------------------------------
  // F. THE CLUSTER VERSION GATE
  // -----------------------------------------------------------------------
  t.log.info('=== F. a bound value waits for every cluster node ===');
  keystore.reset();
  keystore.useEphemeralKek(nodeCrypto.randomBytes(32).toString('hex'));
  const now = Date.now();
  const node = function (version, extra) {
    log.debug("Entering node(). " + version);
    log.debug("Leaving node().");
    return Object.assign({ version: version, expiresAt: now + 30000 },
                         extra || {});
  };
  let membership = { mode: 'off', state: null };
  let asks = 0;
  keystore.setMembershipReader(function () {
    log.debug("Entering membershipReader().");
    log.debug("Leaving membershipReader().");
    return {
      mode: function mode() {
        log.debug("Entering mode().");
        log.debug("Leaving mode().");
        return membership.mode;
      },
      snapshot: function snapshot() {
        log.debug("Entering snapshot().");
        asks += 1;
        log.debug("Leaving snapshot().");
        return { state: membership.state, ageMs: 0 };
      }
    };
  });
  const BINDING = 'person|default|u-1|totp-secret';
  const sealedAt = function (state, modeName) {
    log.debug("Entering sealedAt().");
    membership = { mode: modeName || 'active-active', state: state };
    const out = keystore.seal('gated', 'totp-secret', 'cell',
                              { binding: BINDING });
    log.debug("Leaving sealedAt().");
    return { version: String(out || '').split('$')[2] || '',
             opens: keystore.open(out, 'totp-secret',
                                  { binding: BINDING }) === 'gated' };
  };
  try {
    const shown = function (r) {
      log.debug("Entering shown().");
      log.debug("Leaving shown().");
      return r.version + (r.opens ? ' opens' : ' does not open');
    };
    t.equal(shown(sealedAt(null, 'off')), '3 opens',
            'F1. no cluster: version 3');
    t.equal(shown(sealedAt(null)), '2 opens',
            'F2. a cluster whose membership has not been read: version 2');
    t.equal(shown(sealedAt({ now: now, nodes: [node('1.2.0.20261201000000'),
                                               node('1.3.0.0')] })),
            '3 opens', 'F3. every live node 1.2.0 or later: version 3');
    t.equal(shown(sealedAt({ now: now, nodes: [node('1.2.0.1'),
                                               node('1.1.1.5')] })),
            '2 opens', 'F4. a 1.1.1 node is live: version 2, which it reads');
    t.equal(shown(sealedAt({ now: now, nodes: [node('1.2.0.1'),
                                               node('')] })),
            '2 opens', 'F5. a node reporting no version: version 2');
    t.equal(shown(sealedAt({ now: now, nodes: [
      node('1.2.0.1'), node('1.1.0.0', { leftAt: now - 5 }),
      node('1.0.0.0', { expiresAt: now - 1 })] })), '3 opens',
            'F6. a 1.1 node that left and a 1.0 node whose row lapsed are ' +
            'not counted: version 3 again');
    const before = sealedAt({ now: now, nodes: [node('1.2.0.1')] });
    const after = sealedAt({ now: now, nodes: [node('1.2.0.1'),
                                               node('1.1.1.3')] });
    t.check(before.version === '3' && after.version === '2',
            'F7. a 1.1 node joining between two seals: the next is version 2',
            shown(before) + ' then ' + shown(after));
    t.equal(shown(sealedAt({ now: now, nodes: [] })), '2 opens',
            'F8. a cluster with no live node read: version 2');
    t.check(asks >= 7, 'F9. the membership is asked at each bound seal',
            String(asks));
    membership = { mode: 'active-active', state: { now: now,
      nodes: [node('1.1.1.0')] } };
    t.check(/^\$aes(gcm|siv)\$2\$/.test(String(
      keystore.seal('plain', 'minted-rows'))),
            'F10. an unbound seal is version 2 whatever the cluster');
  } finally {
    keystore.setMembershipReader(null);
    keystore.reset();
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'sealed_value_binding',
  describe: 'a sealed value opens only as the class, realm and record it ' +
            'was sealed for; the KEK is hex or base64; stored scrypt ' +
            'parameters are bounded',
  run: run
};
