// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: openpgp_attestation.js
//
// ---------------------------------------------------------------------------
// A YUBIKEY'S ATTESTATION OF AN OPENPGP KEY (#3148), in process, over
// `openpgp_attestation_kit.js`'s software YubiKey.
//
//   1. THE SHIPPED ROOTS match their pins; the extensions decode, as DER and
//      as bare octets.
//   2. EVERY KIND OF KEY a YubiKey holds registers with its attestation, and
//      the device is recorded with it.
//   3. ONE WRONG THING AT A TIME: each is refused with its own code, nothing
//      is written, and the challenge can still be used.
//   4. A KEY ATTESTED IN PART, and `openpgp.requireAttestation`.
//   5. A STATEMENT OF SOMEBODY ELSE'S DEVICE, whose key anybody can bind to
//      their own, records nothing.
//   6. AN ATTESTATION SENT LATER, for the key registered already.
//   7. THE DEVICE LOST: the key goes, neither it nor the device comes back,
//      and once an administrator unblocks it a new key on it does.
//   8. THE DEVICE LOST WHILE A KEY ON IT IS BEING REGISTERED: the key does
//      not stay, and the one it replaced comes back only if it may.
//   9. THE CLASSICAL KEY KEPT beside a newer one goes with its device.
//  10. WHAT THE PAGES DRAW, in the portal and the console.
//
// A real YubiKey's attestation is not in this repository, and none was
// verified by this test: what is real in it is Yubico's published roots.
// ---------------------------------------------------------------------------

const openpgp = require('openpgp');
const config = require('../common/config');
const ldap = require('../ldap/ldap_server');
const mode = require('../common/mode');
const pki = require('../common/pki');
const stsCrypto = require('../common/crypto');
const keys = require('../common/openpgp_keys');
const tokens = require('../common/hardware_tokens');
const errorCodes = require('../common/error_codes');
const kit = require('./openpgp_attestation_kit');

const log = require('bunyan').createLogger({ name: 'openpgp_attestation',
  level: process.env.LOG_LEVEL || 'info' });

const RUN = Date.now().toString(36);
const DOMAIN = 'opgp-' + RUN + '.example.org';
const CAROL = 'opgp-carol-' + RUN;
const BEN = 'opgp-ben-' + RUN;
const SETTINGS = ['openpgp.attestationAnchors', 'openpgp.requireAttestation'];
const FOUND = 'found in the office';

function code(answer) {
  log.debug("Entering code().");
  log.debug("Leaving code().");
  return errorCodes.codeOf(answer) || '';
}

const KINDS = {
  legacy25519: { type: 'ecc', curve: 'curve25519Legacy' },
  curve25519: { type: 'curve25519' },
  p256: { type: 'ecc', curve: 'nistP256' },
  p384: { type: 'ecc', curve: 'nistP384' },
  p521: { type: 'ecc', curve: 'nistP521' },
  rsa3072: { type: 'rsa', rsaBits: 3072 }
};

async function keyFor(name, kind) {
  log.debug("Entering keyFor(). " + kind);
  const made = await openpgp.generateKey(Object.assign({
    userIDs: [{ name: 'OPGP test', email: name + '@' + DOMAIN }],
    format: 'object' }, KINDS[kind || 'legacy25519']));
  log.debug("Leaving keyFor().");
  return made;
}

// Register a key on a fresh challenge, or on `challenge`.
async function register(name, made, attestation, challenge, ctx) {
  log.debug("Entering register().");
  const text = (challenge || keys.issueChallenge(name, { actor: name })
    .challenge).text;
  const signed = await openpgp.sign({
    message: await openpgp.createCleartextMessage({ text: text + '\n' }),
    signingKeys: made.privateKey });
  const out = await keys.register(name, {
    publicKey: made.publicKey.armor(), signed: signed,
    attestation: attestation }, Object.assign({ actor: name, via: 'test' },
                                              ctx));
  log.debug("Leaving register().");
  return out;
}

async function keyOf(name) {
  log.debug("Entering keyOf().");
  const view = await keys.view(name);
  log.debug("Leaving keyOf().");
  return view.key;
}

function openPgpOn(serial) {
  log.debug("Entering openPgpOn().");
  const record = tokens.byKey('yubico/' + serial);
  log.debug("Leaving openPgpOn().");
  return ((record && record.credentials) || []).filter(function (c) {
    return c.kind === 'openpgp';
  });
}

async function checkFacts(t, dev) {
  log.debug("Entering checkFacts().");
  t.log.info('=== 1. the roots and the extensions ===');
  const shipped = pki.openpgpAttestationAnchors('');
  t.check(shipped.source === 'shipped' && shipped.anchors.length === 2 &&
          shipped.intermediates.length === 5, '1a. two roots and five ' +
          'intermediates are shipped, each matching its pin',
          JSON.stringify([shipped.source, shipped.anchors.length,
                          shipped.intermediates.length]));
  const made = await keyFor(CAROL);
  for (const raw of [false, true]) {
    const pem = await kit.statement(dev, made.publicKey, { serial: 12345678,
      raw: raw, touch: 3 });
    const facts = stsCrypto.yubicoOpenpgpAttestationFacts(
      pki.attestationCertificateFacts(pki.certificateBundle(pem)
        .certificates[0].der).extensions);
    t.check(facts.statement && facts.keySource === 'generated' &&
            facts.serial === '12345678' && facts.firmware === '5.7.4' &&
            facts.touchPolicy === 'cached' && facts.shape,
            '1b. the extensions decode, ' + (raw ? 'as bare octets'
                                                  : 'as DER'),
            JSON.stringify(facts));
  }
  log.debug("Leaving checkFacts().");
}

async function checkKinds(t, dev) {
  log.debug("Entering checkKinds().");
  t.log.info('=== 2. every kind of key a YubiKey holds ===');
  for (const kind of Object.keys(KINDS)) {
    const made = await keyFor(CAROL, kind);
    const serial = kit.serial();
    const out = await register(CAROL, made,
                               await kit.bundle(dev, made.publicKey,
                                                { serial: serial }));
    const key = await keyOf(CAROL);
    const on = openPgpOn(serial);
    t.check(out.ok && key.attested && key.attested.whole &&
            key.attested.serial === String(serial) &&
            key.attested.keys.length === 2 && !key.attested.missing.length &&
            on.length === 1 &&
            on[0].ref === made.publicKey.getFingerprint() &&
            (on[0].source || on[0].evidence.source) ===
              'openpgp-attestation',
            '2a. a ' + kind + ' key registers with its attestation, and is ' +
            'on the device\'s record', JSON.stringify([out.errors, key &&
              key.attested, on]));
  }
  log.debug("Leaving checkKinds().");
}

async function checkRefusals(t, dev) {
  log.debug("Entering checkRefusals().");
  t.log.info('=== 3. one wrong thing at a time ===');
  const made = await keyFor(BEN);
  const pub = made.publicKey;
  const other = (await keyFor(BEN)).publicKey;
  const stranger = await kit.device('Somebody Else');
  const s = { serial: kit.serial() };
  const one = await kit.statement(dev, pub, s);
  const cases = [
    ['text that is no certificate', 'STS-OPENPGP-0042', 'not a certificate'],
    ['the device\'s certificate alone', 'STS-OPENPGP-0042', dev.attPem],
    ['four statements', 'STS-OPENPGP-0042', one + one + one + one],
    ['nine certificates', 'STS-OPENPGP-0042',
     one + dev.attPem.repeat(8)],
    ['a statement of another key', 'STS-OPENPGP-0043',
     await kit.bundle(dev, other, s)],
    ['a statement of another key that names this key\'s fingerprint',
     'STS-OPENPGP-0043',
     await kit.bundle(dev, other, { serial: s.serial,
       fingerprint: pub.getFingerprint() })],
    ['a good statement beside one of another key', 'STS-OPENPGP-0043',
     one + await kit.statement(dev, other, s) + dev.attPem],
    ['another maker\'s device', 'STS-OPENPGP-0044',
     await kit.bundle(stranger, pub, s)],
    ['another maker\'s device sent with its own root', 'STS-OPENPGP-0044',
     await kit.bundle(stranger, pub, s) + stranger.rootPem],
    ['a statement without the device\'s certificate', 'STS-OPENPGP-0044',
     one],
    ['an imported key', 'STS-OPENPGP-0045',
     await kit.bundle(dev, pub, { serial: s.serial, source: 0 })],
    ['a key source nobody defined', 'STS-OPENPGP-0045',
     await kit.bundle(dev, pub, { serial: s.serial, source: 7 })],
    ['no key source, so no statement', 'STS-OPENPGP-0042',
     await kit.bundle(dev, pub, { serial: s.serial, source: null })],
    ['no serial number', 'STS-OPENPGP-0046',
     await kit.bundle(dev, pub, { noSerial: true })],
    ['two devices', 'STS-OPENPGP-0046',
     one + await kit.statement(dev, pub.subkeys[0],
                               { serial: s.serial + 1 }) + dev.attPem]
  ];
  const challenge = keys.issueChallenge(BEN, { actor: BEN }).challenge;
  for (const c of cases) {
    const out = await register(BEN, made, c[2], challenge);
    t.equal(code(out), c[1], '3a. ' + c[0] + ' is refused',
            JSON.stringify(out.errors));
    t.check(!/STS-/.test(JSON.stringify(out.errors)),
            '3b. and the answer names no error code (' + c[0] + ')');
  }
  t.check(!(await keyOf(BEN)) && !openPgpOn(s.serial).length,
          '3c. nothing was registered and no device recorded');
  config.clearOverride('openpgp.attestationAnchors');
  t.equal(code(await register(BEN, made, await kit.bundle(dev, pub, s),
                              challenge)), 'STS-OPENPGP-0044',
          '3d. with the shipped roots, this test\'s device is refused');
  config.setOverride('openpgp.attestationAnchors', dev.rootPem);
  const good = await register(BEN, made, await kit.bundle(dev, pub, s),
                              challenge);
  t.check(good.ok, '3e. the same challenge registers it with a good one',
          JSON.stringify(good.errors));
  log.debug("Leaving checkRefusals().");
}

async function checkPart(t, dev) {
  log.debug("Entering checkPart().");
  t.log.info('=== 4. a key attested in part, and the setting ===');
  const made = await keyFor(BEN);
  const serial = kit.serial();
  const part = await kit.statement(dev, made.publicKey,
                                   { serial: serial }) + dev.attPem;
  config.setOverride('openpgp.requireAttestation', true);
  t.equal(code(await register(BEN, made, '')), 'STS-OPENPGP-0047',
          '4a. required, a key with no attestation is refused');
  t.equal(code(await register(BEN, made, part)), 'STS-OPENPGP-0047',
          '4b. and one attested in part');
  config.clearOverride('openpgp.requireAttestation');
  const out = await register(BEN, made, part);
  const key = await keyOf(BEN);
  t.check(out.ok && key.attested && !key.attested.whole &&
          key.attested.missing.join() ===
            made.publicKey.subkeys[0].getFingerprint() &&
          openPgpOn(serial).length === 1 &&
          !tokens.evidenceFor('openpgp',
            made.publicKey.getFingerprint()).hardware,
          '4c. not required, it registers, says which key is missing, and is ' +
          'still filed under the device', JSON.stringify(key.attested));
  const plain = await register(BEN, await keyFor(BEN), '');
  t.check(plain.ok && (await keyOf(BEN)).attested === null,
          '4d. and a key with none says that no device attested it');
  log.debug("Leaving checkPart().");
}

// A statement is public, and so is the key in it: neither shows that the
// person sending them has the device.
async function checkProof(t, dev) {
  log.debug("Entering checkProof().");
  t.log.info('=== 5. the device is somebody else\'s ===');
  const serial = kit.serial();
  const hers = await keyFor(CAROL);
  const all = await kit.bundle(dev, hers.publicKey, { serial: serial });
  await register(CAROL, hers, all);
  const mine = await kit.withForeignSubkey(await keyFor(BEN),
                                           hers.publicKey.subkeys[0]);
  const stolen = await kit.statement(dev, hers.publicKey.subkeys[0],
                                     { serial: serial, slot: 'DEC' }) +
    dev.attPem;
  await keys.removeKey(BEN, { actor: BEN });
  t.equal(code(await register(BEN, mine, stolen)) + ' ' +
          openPgpOn(serial).length + ' ' + !!(await keyOf(BEN)),
          'STS-OPENPGP-0053 1 false',
          '5a. ANOTHER PERSON\'S PUBLIC KEY BOUND AS A SUBKEY, sent with ' +
          'that person\'s statement, records nothing');
  for (const c of [['SIG', 'signing'], ['AUT', 'authentication']]) {
    const bound = await kit.withForeignSubkey(await keyFor(BEN),
                                              hers.publicKey, c[1]);
    t.equal(code(await register(BEN, bound, await kit.statement(dev,
      hers.publicKey, { serial: serial, slot: c[0] }) + dev.attPem)) + ' ' +
            openPgpOn(serial).length + ' ' + !!(await keyOf(BEN)),
            'STS-OPENPGP-0053 1 false', '5a-ii. nor one of the ' + c[0] +
            ' slot, bound for ' + c[1]);
  }
  t.check((await register(BEN, mine, '')).ok, '5b. (without it the key ' +
          'registers)');
  t.equal(code(await keys.attest(BEN, stolen, { actor: BEN })) + ' ' +
          openPgpOn(serial).length, 'STS-OPENPGP-0053 1',
          '5c. nor when the statement is sent later');
  // As the portal asks it, for the person's own devices only.
  t.check(!(await tokens.markLost({ key: 'yubico/' + serial, actor: BEN,
    username: BEN, onlyHolder: BEN, via: 'portal' })).ok &&
          !!(await keyOf(CAROL)),
          '5d. so they cannot report the device, and its holder keeps the ' +
          'key');
  // As a key registered before the signer was kept leaves its entry.
  const old = function (name) {
    log.debug("Entering old().");
    const p = keys.person(name);
    const info = Object.assign({}, p.info);
    delete info.provenBy;
    new keys.OpenPgpKeys(keys.OpenPgpKeys.defaultDeps()).write(p,
      'stsOpenPgpKeyInfo', [JSON.stringify(info)]);
    log.debug("Leaving old().");
  };
  old(BEN);
  t.equal(code(await keys.attest(BEN, stolen, { actor: BEN })),
          'STS-OPENPGP-0053', '5e. nor for a key registered before the ' +
          'signer was kept');
  old(CAROL);
  t.check((await keys.attest(CAROL, all, { actor: CAROL })).ok,
          '5f. where the one key that could sign is known, and its own ' +
          'statement is taken');
  const two = await openpgp.generateKey(Object.assign({
    userIDs: [{ name: 'OPGP test', email: BEN + '@' + DOMAIN }],
    format: 'object', subkeys: [{ sign: true }, {}] }, KINDS.legacy25519));
  await register(BEN, two, '');
  // openpgp.js signs with the signing subkey, never this primary.
  const sent = [];
  for (const one of [two.publicKey, two.publicKey.subkeys[0]]) {
    const answer = await keys.attest(BEN, await kit.statement(dev, one,
      { serial: kit.serial() }) + dev.attPem, { actor: BEN });
    sent.push(answer.ok ? 'taken' : code(answer));
  }
  t.equal(sent.join(' '), 'STS-OPENPGP-0053 taken', '5f-ii. of two keys ' +
          'that can sign, only a statement of the one that did is taken');
  old(BEN);
  t.equal(code(await keys.attest(BEN, await kit.statement(dev, two.publicKey,
    { serial: kit.serial() }) + dev.attPem, { actor: BEN })),
          'STS-OPENPGP-0054', '5g. and where two could, it has to be ' +
          'registered again');
  // A key written onto the entry by another door, over one registered before
  // the signer was kept: nobody proved this one.
  await register(BEN, await keyFor(BEN), '');
  old(BEN);
  const planted = (await keyFor(CAROL)).publicKey;
  const door = new keys.OpenPgpKeys(keys.OpenPgpKeys.defaultDeps());
  door.write(keys.person(BEN), 'stsOpenPgpKey', [planted.armor()]);
  door.write(keys.person(BEN), 'stsOpenPgpFingerprint',
             [planted.getFingerprint()]);
  const claimed = kit.serial();
  t.equal(code(await keys.attest(BEN, await kit.bundle(dev, planted,
    { serial: claimed }), { actor: BEN })) + ' ' + openPgpOn(claimed).length,
          'STS-OPENPGP-0054 0', '5g-ii. A KEY WRITTEN THERE BY ANOTHER DOOR ' +
          'was proved by nobody, and records nothing');
  // Two nodes writing the entry at once: one key, the other's information.
  const p = keys.person(CAROL);
  new keys.OpenPgpKeys(keys.OpenPgpKeys.defaultDeps()).write(p,
    'stsOpenPgpKeyInfo', [JSON.stringify(Object.assign({}, p.info,
      { fingerprint: 'cd'.repeat(20) }))]);
  t.equal((await keyOf(CAROL)).attested, null,
          '5h. what a device attested of another key is not said of this one');
  log.debug("Leaving checkProof().");
}

async function checkLater(t, dev) {
  log.debug("Entering checkLater().");
  t.log.info('=== 6. an attestation sent later ===');
  const made = await keyFor(CAROL);
  const serial = kit.serial();
  await register(CAROL, made, '');
  const ctx = { actor: CAROL, via: 'test' };
  t.equal(code(await keys.attest(CAROL, '', ctx)), 'STS-OPENPGP-0052',
          '6a. an empty one is refused');
  t.equal(code(await keys.attest(CAROL, await kit.bundle(dev,
    (await keyFor(CAROL)).publicKey, { serial: serial }), ctx)),
          'STS-OPENPGP-0043', '6b. one of another key is refused');
  t.check((await keyOf(CAROL)).attested === null && !openPgpOn(serial).length,
          '6c. and neither changed anything');
  const out = await keys.attest(CAROL, await kit.bundle(dev, made.publicKey,
                                                        { serial: serial }),
                                ctx);
  const key = await keyOf(CAROL);
  t.check(out.ok && key.attested.serial === String(serial) &&
          key.fingerprint === made.publicKey.getFingerprint() &&
          openPgpOn(serial).length === 1,
          '6d. the key\'s own is recorded with it',
          JSON.stringify([out.errors, key.attested]));
  const nobody = 'opgp-none-' + RUN;
  ldap.createUser(nobody, { invent: false, attributes: {
    mail: nobody + '@' + DOMAIN } });
  t.equal(code(await keys.attest(nobody, 'x', { actor: nobody })),
          'STS-OPENPGP-0015', '6e. a person with no key has none to attest');
  log.debug("Leaving checkLater().");
}

async function checkLost(t, dev) {
  log.debug("Entering checkLost().");
  t.log.info('=== 7. the device lost, and found ===');
  const made = await keyFor(CAROL);
  const serial = kit.serial();
  const pem = await kit.bundle(dev, made.publicKey, { serial: serial });
  await register(CAROL, made, pem);
  // Replaced before the loss: the first key stays on the device's record.
  const second = await keyFor(CAROL);
  await register(CAROL, second, await kit.bundle(dev, second.publicKey,
                                                 { serial: serial }));
  const lost = await tokens.markLost({ key: 'yubico/' + serial,
    reason: 'stolen', actor: CAROL, username: CAROL, via: 'test' });
  t.check(lost.ok && !(await keyOf(CAROL)) && !lost.notRetired.length,
          '7a. reported stolen, the key is off the entry',
          JSON.stringify([lost.errors, lost.notRetired]));
  t.equal(code(require('../common/device_blocks').refusalFor({ keys: [
    'openpgp:' + made.publicKey.subkeys[0].getFingerprint()] })),
          'STS-HWTOKEN-0018', '7a-ii. and its subkey is blocked too');
  t.equal(code(await register(CAROL, second, '')), 'STS-HWTOKEN-0018',
          '7b. the key does not register again without its attestation');
  t.equal(code(await register(CAROL, made, '')), 'STS-HWTOKEN-0018',
          '7c. nor the key it had replaced');
  const third = await keyFor(CAROL);
  const fresh = await kit.bundle(dev, third.publicKey, { serial: serial });
  t.equal(code(await register(CAROL, third, fresh)), 'STS-HWTOKEN-0018',
          '7d. nor a new key made on the device');
  t.equal(code(await register(BEN, await keyFor(BEN), await kit.bundle(dev,
    (await keyFor(BEN)).publicKey, { serial: serial }))), 'STS-OPENPGP-0043',
          '7e. (another person\'s key is not the one attested)');
  const plain = await register(CAROL, third, '');
  t.equal(code(plain) + (plain.ok ? 'ok' : ''), 'ok',
          '7f. a key nobody ever saw on the device registers without one: ' +
          'nothing says where it is');
  t.equal(code(await keys.attest(CAROL, fresh, { actor: CAROL })),
          'STS-HWTOKEN-0018', '7g. and its attestation is then refused');
  const back = await tokens.unblock({ key: 'yubico/' + serial,
    reason: FOUND, actor: 'admin-' + RUN, via: 'test' });
  const again = await keys.attest(CAROL, fresh, { actor: CAROL });
  t.check(back.ok && again.ok && openPgpOn(serial).length === 1 &&
          (await keyOf(CAROL)).attested.serial === String(serial),
          '7h. unblocked, the device holds a new key again',
          JSON.stringify([back.errors, again.errors]));
  t.equal(code(await register(CAROL, second, '')), 'STS-HWTOKEN-0018',
          '7i. and the keys it held before stay refused');
  log.debug("Leaving checkLost().");
}

// The report arriving while a key is written: the directory's own write is
// where the wait is, so the test reports the device from inside it.
async function checkRace(t, dev) {
  log.debug("Entering checkRace().");
  t.log.info('=== 8. the device lost while a key on it registers ===');
  const first = await keyFor(BEN);
  await register(BEN, first, '');
  const made = await keyFor(BEN);
  const serial = kit.serial();
  const blocks = require('../common/device_blocks');
  const record = tokens.recordAttested({ username: CAROL, vendor: 'yubico',
    serial: String(serial), credential: { kind: 'openpgp',
      ref: 'ab'.repeat(20) }, evidence: { source: 'vendor-import' } });
  t.check(record.ok, '8a. (the device is known here)',
          JSON.stringify(record.errors));
  const pem = await kit.bundle(dev, made.publicKey, { serial: serial });
  const duringWrite = async function (also) {
    log.debug("Entering duringWrite().");
    const real = keys.OpenPgpKeys.prototype.recordDevice;
    keys.OpenPgpKeys.prototype.recordDevice = function (...args) {
      blocks.block({ vendor: 'yubico', serial: String(serial),
                     reason: 'lost', keys: also });
      return real.apply(this, args);
    };
    let out = null;
    try {
      out = await register(BEN, made, pem);
    } finally {
      keys.OpenPgpKeys.prototype.recordDevice = real;
    }
    log.debug("Leaving duringWrite().");
    return out;
  };
  t.equal(code(await duringWrite([])), 'STS-HWTOKEN-0018',
          '8b. the registration is refused');
  t.equal((await keyOf(BEN) || {}).fingerprint,
          first.publicKey.getFingerprint(),
          '8c. and the key it was to replace is back');
  blocks.release('yubico', String(serial));
  t.equal(code(await duringWrite(blocks.DeviceBlocks.openpgpKeys(
    [first.publicKey.getFingerprint()]))), 'STS-HWTOKEN-0018',
          '8d. the same, when the former key was on the device too');
  t.check(!(await keyOf(BEN)), '8e. leaves no key at all');
  blocks.release('yubico', String(serial));
  const proto = keys.OpenPgpKeys.prototype;
  const unreadable = function () {
    return errorCodes.mark({ ok: false, error: 'unread',
                             errors: ['unread'] }, 'STS-HWTOKEN-0019');
  };
  // `at` runs when `method` is called for the new key; `after` it answers.
  const failing = async function (method, at, after) {
    log.debug("Entering failing().");
    const former = await keyFor(BEN);
    await register(BEN, former, '');
    const asks = blocks.refusalFor;
    const real = proto[method];
    proto[method] = function (...args) {
      if (at) {
        at();
      }
      const out = real.apply(this, args);
      return after ? out.then(async function (one) {
        await after(former);
        return one;
      }) : out;
    };
    let out = null;
    try {
      out = await register(BEN, made, pem);
    } finally {
      proto[method] = real;
      blocks.refusalFor = asks;
    }
    const now = (await keyOf(BEN) || {}).fingerprint || 'none';
    log.debug("Leaving failing().");
    return { out: out, now: now === former.publicKey.getFingerprint()
      ? 'former' : now };
  };
  const stop = function () {
    blocks.refusalFor = unreadable;
  };
  const early = await failing('attestedBy', null, stop);
  t.equal(code(early.out) + ' ' + early.now, 'STS-HWTOKEN-0019 former',
          '8f. A BLOCK REGISTER THAT CANNOT BE READ before the write ' +
          'refuses the new key with nothing written');
  const late = await failing('recordDevice', stop, null);
  t.equal(code(late.out) + ' ' + late.now, 'STS-HWTOKEN-0019 none',
          '8g. AFTER THE WRITE THE FORMER KEY IS NOT PUT BACK: nothing says ' +
          'that its device is not reported');
  t.check(/was removed too/.test(late.out.errors.join(' ')) &&
          !/STS-/.test(late.out.errors.join(' ')),
          '8h. and the person is told', JSON.stringify(late.out.errors));
  // The former key removed while the attestation was read, then a refusal.
  const gone = await failing('attestedBy', null, async function () {
    await keys.removeKey(BEN, { actor: BEN });
    const record3 = proto.recordDevice;
    proto.recordDevice = function () {
      proto.recordDevice = record3;
      return errorCodes.mark({ ok: false, error: 'no', errors: ['no'] },
                             'STS-HWTOKEN-0001');
    };
  });
  t.equal(code(gone.out) + ' ' + gone.now, 'STS-HWTOKEN-0001 none',
          '8i. A KEY REMOVED WHILE THE NEW ONE WAS CHECKED stays removed');
  // Another key arriving between the write and the refusal.
  const third = await keyFor(BEN);
  const other = await failing('recordDevice', function () {
    const p = keys.person(BEN);
    const writer = new keys.OpenPgpKeys(keys.OpenPgpKeys.defaultDeps());
    writer.write(p, 'stsOpenPgpFingerprint',
                 [third.publicKey.getFingerprint()]);
    stop();
  }, null);
  t.equal(other.now, third.publicKey.getFingerprint(),
          '8j. and one written since is left alone');
  log.debug("Leaving checkRace().");
}

async function checkKept(t, dev) {
  log.debug("Entering checkKept().");
  t.log.info('=== 9. the classical key kept beside a newer one ===');
  const made = await keyFor(CAROL);
  const serial = kit.serial();
  await register(CAROL, made, await kit.bundle(dev, made.publicKey,
                                               { serial: serial }));
  // As the post-login activity leaves an entry: the attested key in the
  // second slot, and another in the first.
  const now = keys.person(CAROL);
  await register(CAROL, await keyFor(CAROL), '');
  const person = keys.person(CAROL);
  const instance = new keys.OpenPgpKeys(keys.OpenPgpKeys.defaultDeps());
  instance.write(person, 'stsOpenPgpClassicalKey', [now.key]);
  instance.write(person, 'stsOpenPgpClassicalKeyInfo', [JSON.stringify({
    fingerprint: now.fingerprint, keptUntil: '2099-01-01T00:00:00.000Z' })]);
  t.check(!!keys.person(CAROL).classicalKey, '9a. (it is kept)');
  const lost = await tokens.markLost({ key: 'yubico/' + serial,
    actor: CAROL, username: CAROL, via: 'test' });
  const after = keys.person(CAROL);
  t.check(lost.ok && !lost.notRetired.length && !after.classicalKey &&
          !!after.key && after.fingerprint !== now.fingerprint,
          '9b. its device lost, the kept key goes and the other stays',
          JSON.stringify([lost.errors, lost.notRetired]));
  log.debug("Leaving checkKept().");
}

async function checkPages(t, dev) {
  log.debug("Entering checkPages().");
  t.log.info('=== 10. what the pages draw ===');
  const asked = { html: function (key, values) {
    return key + JSON.stringify(values || {});
  }, text: function (key) {
    return key;
  }, date: String };
  const portal = require('../portal/web_openpgp');
  const Portal = portal.OpenPgpPages || portal;
  const Console = require('../admin-ui/web_openpgp');
  const made = await keyFor(CAROL);
  const serial = String(kit.serial());
  await register(CAROL, made, '');
  const draw = async function () {
    log.debug("Entering draw().");
    const view = await keys.view(CAROL);
    log.debug("Leaving draw().");
    return [Portal.keyCard(view, asked, true),
            Console.personBody(asked, Object.assign({ username: CAROL },
                                                    view), true),
            Console.personBody(asked, Object.assign({ username: CAROL },
                                                    view), false)];
  };
  const before = await draw();
  t.check(/key\.notHardware/.test(before[0]) &&
          /value="attest"/.test(before[0]) &&
          /notAttested/.test(before[1]) && /value="attest"/.test(before[1]) &&
          !/value="attest"/.test(before[2]),
          '10a. a key no device attested: both say so and offer to add it, ' +
          'to a reader who may write');
  await keys.attest(CAROL, await kit.bundle(dev, made.publicKey,
                                            { serial: serial }),
                    { actor: CAROL });
  const after = await draw();
  t.check(after[0].indexOf(serial) > 0 && after[1].indexOf(serial) > 0 &&
          !/value="attest"/.test(after[0] + after[1]),
          '10b. an attested key: both name the device and ask for no more');
  const pem = require('../portal/web_pem_file');
  const File = pem.PemFile || pem;
  const bundle = await kit.bundle(dev, made.publicKey, { serial: serial });
  const read = File.check(bundle, 'certificates');
  t.check(read.ok && read.pem.match(/BEGIN CERTIFICATE/g).length === 3 &&
          !File.check(bundle, 'certificate').ok &&
          !File.check('nothing', 'certificates').ok,
          '10c. the portal\'s file box takes the three certificates in one ' +
          'file, where a box for one certificate does not', read.why);
  log.debug("Leaving checkPages().");
}

// Product's rule, stood in for: product mode asks other things of this
// process as well.
async function checkOthers(t, dev) {
  log.debug("Entering checkOthers().");
  t.log.info('=== 11. a device somebody else holds (#3168) ===');
  const asked = mode.refusesSharedHardware;
  mode.refusesSharedHardware = function () {
    return true;
  };
  try {
    for (const name of [CAROL, BEN]) {
      await keys.removeKey(name, { actor: name, via: 'test' });
    }
    const serial = kit.serial();
    const attested = async function (made) {
      log.debug("Entering attested().");
      const pem = await kit.bundle(dev, made.publicKey, { serial: serial });
      log.debug("Leaving attested().");
      return pem;
    };
    const hers = await keyFor(CAROL);
    const first = await register(CAROL, hers, await attested(hers));
    const his = await keyFor(BEN);
    const pem = await attested(his);
    t.check(first.ok && code(await register(BEN, his, pem)) ===
            'STS-HWTOKEN-0026' && !(await keyOf(BEN)),
            '11a. A KEY ON HER DEVICE IS REFUSED TO HIM, and nothing is ' +
            'written', JSON.stringify(first.errors));
    const plain = await register(BEN, his, '');
    const later = await keys.attest(BEN, pem, { actor: BEN, via: 'test' });
    t.check(plain.ok && code(later) === 'STS-HWTOKEN-0026' &&
            (await keyOf(BEN)).attested === null &&
            openPgpOn(serial).length === 1,
            '11b. nor is an attestation of it sent later taken',
            JSON.stringify([plain.errors, later.errors]));
    const busy = await tokens.underDevice({ username: CAROL,
      vendor: 'yubico', serial: String(serial) }, function () {
      return register(BEN, his, pem);
    });
    t.equal(code(busy), 'STS-HWTOKEN-0027', '11c. nor while something else ' +
            'is being registered on that device');
    await keys.removeKey(CAROL, { actor: CAROL, via: 'test' });
    const handed = await keys.attest(BEN, pem, { actor: BEN, via: 'test' });
    const record = tokens.byKey('yubico/' + serial);
    t.check(handed.ok && record.holder === BEN && !record.shared,
            '11d. HER KEY REMOVED, the device is his',
            JSON.stringify([handed.errors, record]));
    for (const name of [CAROL, BEN]) {
      await keys.removeKey(name, { actor: name, via: 'test' });
    }
    const other = kit.serial();
    const made = [await keyFor(CAROL), await keyFor(BEN)];
    const pems = [];
    for (const one of made) {
      pems.push(await kit.bundle(dev, one.publicKey, { serial: other }));
    }
    const both = await Promise.all([register(CAROL, made[0], pems[0]),
                                    register(BEN, made[1], pems[1])]);
    const held = [await keyOf(CAROL), await keyOf(BEN)].filter(Boolean);
    t.equal([both.filter(function (one) {
      return one.ok;
    }).length, held.length, openPgpOn(other).length].join(' '), '1 1 1',
            '11e. TWO PEOPLE AT ONCE: one key registered, on one entry');
  } finally {
    mode.refusesSharedHardware = asked;
  }
  log.debug("Leaving checkOthers().");
}

async function run(t) {
  log.debug("Entering run().");
  try {
    [CAROL, BEN].forEach(function (name) {
      ldap.createUser(name, { invent: false, attributes: {
        mail: name + '@' + DOMAIN } });
    });
    const dev = await kit.device();
    config.setOverride('openpgp.attestationAnchors', dev.rootPem);
    await checkFacts(t, dev);
    await checkKinds(t, dev);
    await checkRefusals(t, dev);
    await checkPart(t, dev);
    await checkProof(t, dev);
    await checkLater(t, dev);
    await checkLost(t, dev);
    await checkRace(t, dev);
    await checkKept(t, dev);
    await checkPages(t, dev);
    await checkOthers(t, dev);
  } finally {
    SETTINGS.forEach(function (k) {
      config.clearOverride(k);
    });
    keys.forgetForTests();
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'openpgp_attestation',
  describe: '#3148: a YubiKey\'s attestation of an OpenPGP key: every kind ' +
            'of key, each refusal, a part, one sent later, the device lost ' +
            'and found, the race with a report, the pages, and a device ' +
            'somebody else holds',
  run: run
};
