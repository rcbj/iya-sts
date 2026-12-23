// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: device_blocks.js
//
// ---------------------------------------------------------------------------
// A LOST OR STOLEN DEVICE IS REFUSED IN ITS REALM (#3147), in process.
//
// ONE CYCLE FOR EACH APPLICATION A DEVICE HAS — passkey, PIV, SSH, HOTP,
// TOTP, YubiKey OTP and OpenPGP: the credential is registered, the device
// is reported, the credential is gone, the same device and the same key are
// refused, an administrator unblocks it, and it is used again.
//
// NONE OF THE DEVICES IS REAL, and the makers are invented on purpose: the
// passkeys carry the enterprise attestation facts of a maker called
// "Example Keys Ltd.", the seed file is written here for "Sample Tokens
// Inc.", and only the PIV and Yubico OTP halves are a YubiKey's, because
// those two protocols are Yubico's own. The PIV attestation is a real chain
// under a root this test makes (`piv_attestation_kit.js`).
//
// Then what crosses applications: a report by one holder of a shared device
// retires everybody's credentials and names only the reporter's; a passkey
// whose device gave no serial; a loss recorded before the block register
// existed; a credential the report could not retire is refused at sign-in;
// a registration racing the report; another realm; and a register that
// cannot be read refuses.
// ---------------------------------------------------------------------------

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const openpgp = require('openpgp');
const config = require('../common/config');
const HttpStatus = require('../common/http_status');
const realms = require('../common/realms');
const pki = require('../common/pki');
const ldap = require('../ldap/ldap_server');
const credentials = require('../common/credentials');
const tokens = require('../common/hardware_tokens');
const blocks = require('../common/device_blocks');
const oath = require('../common/oath_tokens');
const yubiStore = require('../common/yubiotp_store');
const yubiotp = require('../common/yubiotp');
const hotp = require('../common/hotp');
const totp = require('../common/totp');
const pgp = require('../common/openpgp_keys');
const sshUserCa = require('../common/ssh_user_ca');
const enrollment = require('../common/cert_enrollment');
const piv = require('../common/piv_attestation');
const authnPolicy = require('../common/authn_policy');
const errorCodes = require('../common/error_codes');
const counters = require('../cluster/cluster_counters');
const audit = require('../common/audit');
const revocation = require('../common/pki_revocation');
const tlsServer = require('../tls/tls_server');
const Krb5Pkinit = require('../kerberos/krb5_pkinit');
const fidoKit = require('./webauthn_attestation_kit');
const pivKit = require('./piv_attestation_kit');

const log = require('bunyan').createLogger({ name: 'device_blocks',
  level: process.env.LOG_LEVEL || 'info' });

const RUN = nodeCrypto.randomBytes(3).toString('hex');
const ADMIN = 'blk-admin-' + RUN;
const ANN = 'blk-ann-' + RUN;
const BEN = 'blk-ben-' + RUN;
const DOMAIN = 'blk-' + RUN + '.example.org';
const MAKER = 'Example Keys Ltd.';
const MODEL = '11111111-2222-4333-8444-555555555555';
const BLOCKED = 'STS-HWTOKEN-0018';
const OVERRIDDEN = ['est.allowedProfiles', 'piv.attestationAnchors',
                    'yubiotp.offered', 'global.mode'];

function code(answer) {
  log.debug("Entering code().");
  log.debug("Leaving code().");
  return errorCodes.codeOf(answer) || '';
}

// A passkey as the ceremony records it. With no serial it is a retail key.
async function passkey(serial) {
  log.debug("Entering passkey().");
  const made = await fidoKit.credential(-7);
  const attestation = { verified: true, trusted: true, format: 'packed',
    type: 'basic', anchor: 'configured', checkedAt: Date.now(),
    conveyance: 'enterprise', model: 'Example Key', aaguid: MODEL };
  if (serial) {
    attestation.deviceSerial = serial;
    attestation.deviceSerialSource = 'subject-serial-number';
    attestation.deviceVendor = MAKER;
  }
  log.debug("Leaving passkey().");
  return { credentialId: made.id.toString('base64url'),
           publicKeyJwk: made.pair.publicKey.export({ format: 'jwk' }),
           signCount: 0, label: 'work key', attachment: 'cross-platform',
           aaguid: MODEL, transports: ['usb'], attestation: attestation };
}

function holdsPasskey(name, id) {
  log.debug("Entering holdsPasskey().");
  log.debug("Leaving holdsPasskey().");
  return credentials.keysOf(name).some(function (k) {
    return k.credentialId === id;
  });
}

function report(key, reason) {
  log.debug("Entering report().");
  log.debug("Leaving report().");
  return tokens.markLost({ key: key, reason: reason, actor: ADMIN,
                           via: 'api', initiatingEntity: 'admin' });
}

function unblock(key) {
  log.debug("Entering unblock().");
  log.debug("Leaving unblock().");
  return tokens.unblock({ key: key, reason: 'found in the office',
                          actor: ADMIN, via: 'api' });
}

async function checkPasskey(t) {
  log.debug("Entering checkPasskey().");
  t.log.info('=== 1. passkey, a maker that is not Yubico ===');
  const serial = 'F' + RUN;
  const first = await passkey(serial);
  t.check(credentials.addKey(ANN, first).ok, '1a. it is registered');
  const row = (await tokens.tokensOf(ANN)).filter(function (r) {
    return r.serial === serial;
  })[0];
  t.check(row && row.vendor.indexOf('example') === 0 && !row.blocked,
          '1b. its device is on the register, not blocked',
          JSON.stringify(row));
  const key = row.key;
  t.equal(code(await report(key, 'eaten')), 'STS-HWTOKEN-0020',
          '1c. a reason that is neither lost nor stolen is refused');
  const done = await report(key, 'stolen');
  t.check(done.ok && done.token.blocked &&
          done.token.lossReason === 'stolen' &&
          !holdsPasskey(ANN, first.credentialId),
          '1d. reported stolen: blocked, and the passkey is removed',
          JSON.stringify(done.errors || done.notRetired));
  t.equal(code(credentials.addKey(BEN, await passkey(serial))), BLOCKED,
          '1e. A NEW PASSKEY ON THE DEVICE IS REFUSED, to anybody');
  t.equal(credentials.keysOf(BEN).length, 0, '1f. and nothing was written');
  const bare = Object.assign({}, first, { attestation: null });
  t.equal(code(credentials.addKey(BEN, bare)), BLOCKED,
          '1g. the same passkey is refused with no attestation at all');
  t.equal(code(await tokens.unblock({ key: key, reason: '  ',
    actor: ADMIN })), 'STS-HWTOKEN-0021', '1h. no unblock without a reason');
  const back = await unblock(key);
  t.check(back.ok && !back.token.blocked && back.token.unblockedBy === ADMIN &&
          back.token.unblockReason === 'found in the office',
          '1i. an administrator unblocks it, with who and why on the record',
          JSON.stringify(back));
  t.equal(code(await unblock(key)), 'STS-HWTOKEN-0022',
          '1j. a device that is not blocked cannot be unblocked');
  t.equal(code(credentials.addKey(ANN, first)), BLOCKED,
          '1k. THE OLD PASSKEY STAYS REFUSED after the unblock');
  const fresh = await passkey(serial);
  const again = credentials.addKey(ANN, fresh);
  t.check(again.ok && tokens.byKey(key).status === 'active' &&
          tokens.byKey(key).unblockedAt,
          '1l. a new one is registered on it, and the record still says it ' +
          'was unblocked', JSON.stringify(again.errors));
  t.check((await report(key, 'lost')).ok &&
          code(credentials.addKey(ANN, await passkey(serial))) === BLOCKED,
          '1m. and it can be lost again');
  log.debug("Leaving checkPasskey().");
}

async function checkPiv(t) {
  log.debug("Entering checkPiv().");
  t.log.info('=== 2. PIV, and SSH with the same key ===');
  const dev = await pivKit.device({});
  config.setOverride('piv.attestationAnchors', dev.rootPem);
  const issue = async function (name, slotKey) {
    log.debug("Entering issue().");
    const csr = await enrollment.parseCsr(slotKey.csrDer, {});
    log.debug("Leaving issue().");
    return enrollment.issue({ family: 'est', profile: 'piv-auth',
      principal: { kind: 'person', id: name, admin: false, hasEntry: true,
                   via: 'test' },
      target: { kind: 'person', id: name }, publicKeyPem: csr.publicKeyPem,
      requested: csr.requested, keySource: 'client', keyAlg: csr.keyAlg,
      attestations: csr.attestations, via: 'test' });
  };
  const first = await pivKit.slotKey(dev, { inRequest: true });
  const key = 'yubico/' + first.serial;
  const issued = await issue(ANN, first);
  t.check(issued.ok && tokens.byKey(key), '2a. a certificate is issued and ' +
          'its card recorded', JSON.stringify(issued.errors));
  const der = Buffer.from(issued.record.certificatePem
    .replace(/-----[^-]+-----|\s/g, ''), 'base64');
  const refusal = function () {
    log.debug("Entering refusal().");
    log.debug("Leaving refusal().");
    return piv.signInRefusal(issued.record.serialHex,
                             issued.record.thumbprint, der);
  };
  t.equal(refusal(), null, '2b. it may sign in');
  // The SSH form of the same P-256 key.
  const jwk = nodeCrypto.createPublicKey(first.publicPem)
    .export({ format: 'jwk' });
  const field = function (value) {
    log.debug("Entering field().");
    const body = Buffer.from(value);
    const size = Buffer.alloc(4);
    size.writeUInt32BE(body.length);
    log.debug("Leaving field().");
    return Buffer.concat([size, body]);
  };
  const line = 'ecdsa-sha2-nistp256 ' + Buffer.concat([
    field('ecdsa-sha2-nistp256'), field('nistp256'),
    field(Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'),
                         Buffer.from(jwk.y, 'base64url')]))
  ]).toString('base64');
  const ssh = function (name) {
    log.debug("Entering ssh().");
    log.debug("Leaving ssh().");
    return sshUserCa.issue({ username: name, realm: realms.currentId(),
      subject: sshUserCa.subjectOf ? sshUserCa.subjectOf(name) : 'urn:x',
      publicKey: line, principals: [name], lifetimeS: 300 });
  };
  t.check(code(await ssh(ANN)) !== BLOCKED,
          '2c. the SSH CA does not call the key blocked');
  const done = await report(key, 'lost');
  t.check(done.ok && done.retired.some(function (r) {
    return r.kind === 'x509' && r.ok;
  }), '2d. reported lost, the certificate is revoked',
          JSON.stringify(done.notRetired));
  t.equal(code(refusal()), BLOCKED, '2e. and refused at a sign-in by its key');
  const atTls = tlsServer.cardAuthRefusalOf({ raw: der,
    serialNumber: issued.record.serialHex,
    fingerprint256: issued.record.thumbprint });
  const atPkinit = Krb5Pkinit.defaultDeps().hardwareEvidence(der, ANN);
  t.check(atTls && atTls.code === BLOCKED &&
          atPkinit.cardAuthCode === BLOCKED && atPkinit.cardAuth,
          '2e-ii. both certificate sign-ins record it under the device\'s ' +
          'code', JSON.stringify([atTls, atPkinit]));
  const asks = piv.signInRefusal;
  piv.signInRefusal = function () {
    throw new Error('the check failed');
  };
  try {
    const tls = tlsServer.cardAuthRefusalOf({ raw: der });
    const pkinit = Krb5Pkinit.defaultDeps().hardwareEvidence(der, ANN);
    t.check(tls && tls.code === 'STS-HWTOKEN-0019' &&
            pkinit.cardAuth && pkinit.cardAuthCode === 'STS-HWTOKEN-0019',
            '2e-iii. A CHECK THAT FAILS REFUSES at both',
            JSON.stringify([tls, pkinit]));
  } finally {
    piv.signInRefusal = asks;
  }
  t.equal(code(await issue(BEN, first)), BLOCKED,
          '2f. the same key is issued no certificate');
  const second = await pivKit.slotKey(dev, { inRequest: true,
                                             serial: first.serial });
  t.equal(second.serial, first.serial, '2g. precondition: a second key on ' +
          'the same card');
  t.equal(code(await issue(ANN, second)), BLOCKED,
          '2h. nor is any other key on the card');
  t.equal(code(await ssh(ANN)), BLOCKED,
          '2i. THE SAME KEY IS REFUSED BY THE SSH CA');
  await unblock(key);
  t.equal(code(await issue(ANN, first)), BLOCKED,
          '2j. unblocked, the old key stays refused');
  t.equal(code(await ssh(ANN)), BLOCKED, '2k. by the SSH CA too');
  const again = await issue(ANN, second);
  t.check(again.ok, '2l. and a new key on the card is issued one',
          JSON.stringify(again.errors));
  log.debug("Leaving checkPiv().");
}

async function checkSsh(t) {
  log.debug("Entering checkSsh().");
  t.log.info('=== 3. an SSH security key ===');
  const print = nodeCrypto.randomBytes(32).toString('base64')
    .replace(/=+$/, '');
  const serial = 'S' + RUN;
  const record = function (ref) {
    log.debug("Entering record().");
    log.debug("Leaving record().");
    return tokens.recordAttested({ username: ANN, vendor: MAKER,
      serial: serial, credential: { kind: 'ssh', ref: ref },
      evidence: { source: 'ssh-security-key-attestation', aaguid: MODEL } });
  };
  const made = record(print);
  t.check(made.ok, '3a. it is recorded', JSON.stringify(made.errors));
  await report(made.token.key, 'stolen');
  t.equal(code(record('another-print')), BLOCKED,
          '3b. another SSH key on the device is refused');
  t.equal(code(blocks.refusalFor({ keys:
    blocks.DeviceBlocks.sshKeys('SHA256:' + print) })), BLOCKED,
          '3c. and the key by its fingerprint alone');
  await unblock(made.token.key);
  t.check(record('new-print').ok, '3d. unblocked, a new key is recorded');

  // A report that stopped after it marked the record (#3146).
  const Cls = tokens.HardwareTokens;
  const half = async function (name) {
    log.debug("Entering half().");
    const one = tokens.recordAttested({ username: ANN, vendor: MAKER,
      serial: name + serial, credential: { kind: 'ssh', ref: name + print },
      evidence: { source: 'ssh-security-key-attestation', aaguid: MODEL } });
    const stopped = new Cls(Cls.defaultDeps());
    stopped.noteLossRecoveries = function () {
      throw new Error('stopped');
    };
    await stopped.markLost({ key: one.token.key, actor: 'admin', via: 'admin',
                             reason: 'stolen' }).catch(function (e) {
      log.debug('Caught in half(): ' + ((e && e.message) || e));
    });
    log.debug("Leaving half().");
    return one.token.key;
  };
  const rowOf = function (key) {
    log.debug("Entering rowOf().");
    log.debug("Leaving rowOf().");
    return realms.handleFor('hardware_tokens.register')
      .read(realms.currentId(), key).value;
  };
  const free = function (name) {
    log.debug("Entering free().");
    log.debug("Leaving free().");
    return !blocks.refusalFor({ vendor: MAKER, serial: name + serial });
  };
  const keyBlocked = function (name) {
    log.debug("Entering keyBlocked().");
    log.debug("Leaving keyBlocked().");
    return code(blocks.refusalFor({ keys: blocks.DeviceBlocks.sshKeys(
      'SHA256:' + name + print) })) === BLOCKED;
  };
  const x = await half('X');
  const before = Cls.unsettled(rowOf(x)).length;
  await unblock(x);
  t.check(before === 1 && !Cls.unsettled(rowOf(x)).length && free('X') &&
          keyBlocked('X'), '3e. AN UNBLOCK FIRST RETIRES WHAT THE REPORT ' +
          'NEVER REACHED: the device is free and that key is not',
          JSON.stringify(rowOf(x)));
  const y = await half('Y');
  const early = new Cls(Cls.defaultDeps());
  early.markRecordLost = async function () {
    return { ok: false };
  };
  await early.unblock({ key: y, reason: 'found', actor: 'admin' });
  const job = new Cls(Object.assign(Cls.defaultDeps(), {
    now: function () {
      return Date.now() + 600000;
    } }));
  const owed = Cls.unsettled(rowOf(y)).length;
  await job.syncEntries();
  t.check(owed === 1 && !Cls.unsettled(rowOf(y)).length && free('Y') &&
          keyBlocked('Y'), '3f. AND THE ENTRIES JOB, finishing a loss ' +
          'already released, does not block the device again',
          JSON.stringify(rowOf(y)));
  log.debug("Leaving checkSsh().");
}

function seedFile(kind, serial, secret) {
  log.debug("Entering seedFile().");
  const data = kind === 'hotp'
    ? '<Counter><PlainValue>0</PlainValue></Counter>'
    : '<Time><PlainValue>0</PlainValue></Time>' +
      '<TimeInterval><PlainValue>30</PlainValue></TimeInterval>';
  log.debug("Leaving seedFile().");
  return '<?xml version="1.0" encoding="UTF-8"?>' +
    '<KeyContainer Version="1.0" ' +
    'xmlns="urn:ietf:params:xml:ns:keyprov:pskc"><KeyPackage>' +
    '<DeviceInfo><Manufacturer>iana.Sample Tokens Inc.</Manufacturer>' +
    '<SerialNo>' + serial + '</SerialNo></DeviceInfo>' +
    '<Key Id="1" Algorithm="urn:ietf:params:xml:ns:keyprov:pskc:' + kind +
    '"><Issuer>Sample</Issuer><AlgorithmParameters><ResponseFormat ' +
    'Length="6" Encoding="DECIMAL"/></AlgorithmParameters><Data><Secret>' +
    '<PlainValue>' + secret.toString('base64') + '</PlainValue></Secret>' +
    data + '</Data></Key></KeyPackage></KeyContainer>';
}

// A SECOND TOKEN REFUSED AFTER IT WAS INSTALLED, as when it is reported lost
// meanwhile: Ann has the one they had.
async function checkOathPutBack(t, kind, number) {
  log.debug("Entering checkOathPutBack().");
  const held = function () {
    log.debug("Entering held().");
    log.debug("Leaving held().");
    return JSON.stringify(kind === 'hotp' ? credentials.hotpOf(ANN)
                                          : credentials.totpOf(ANN));
  };
  const loaded = await oath.importPskc({ pskc: seedFile(kind,
    kind.toUpperCase() + 'B' + RUN, nodeCrypto.randomBytes(20)),
    actor: ADMIN, via: 'test' });
  const key = ((loaded.imported || [])[0] || {}).key;
  const was = held();
  const record = tokens.recordAttested;
  let during = '';
  let refused = null;
  tokens.recordAttested = function () {
    during = held();
    return errorCodes.mark({ ok: false,
                             status: HttpStatus.FORBIDDEN, why: 'lost',
                             errors: ['lost'] }, BLOCKED);
  };
  try {
    refused = await oath.assign({ key: key, username: ANN, actor: ADMIN,
                                  via: 'api' });
  } finally {
    tokens.recordAttested = record;
  }
  t.check(key && code(refused) === BLOCKED && was !== 'null' &&
          during !== was && held() === was, number + 'l. A TOKEN REFUSED ' +
          'AFTER IT WAS INSTALLED puts back the one it replaced',
          JSON.stringify([key, code(refused), during !== was,
                          held() === was]));
  // The one it replaced on a device that cannot be told of, and then on one
  // reported meanwhile.
  const old = JSON.parse(was) || {};
  const again = async function (meanwhile) {
    log.debug("Entering again().");
    const asks = blocks.refusalFor;
    tokens.recordAttested = function () {
      meanwhile();
      return errorCodes.mark({ ok: false, status: HttpStatus.FORBIDDEN,
                               why: 'lost', errors: ['lost'] }, BLOCKED);
    };
    try {
      await oath.assign({ key: key, username: ANN, actor: ADMIN,
                          via: 'api' });
    } finally {
      tokens.recordAttested = record;
      blocks.refusalFor = asks;
    }
    log.debug("Leaving again().");
    return held();
  };
  t.equal(await again(function () {
    blocks.refusalFor = function () {
      return errorCodes.mark({ ok: false, why: 'unread', errors: ['unread'] },
                             'STS-HWTOKEN-0019');
    };
  }), was, number + 'l-iii. AN OUTAGE DOES NOT TAKE THE SECOND STEP AWAY: ' +
          'the former token is back, and a sign-in with it asks again');
  t.equal(await again(function () {
    blocks.block({ vendor: old.vendor, serial: old.serial,
                   reason: 'stolen' });
  }), 'null', number + 'l-iv. A FORMER TOKEN REPORTED MEANWHILE does not ' +
          'come back');
  blocks.release(old.vendor, old.serial);
  // Reset by somebody while it was being installed: that stands.
  const set = kind === 'hotp' ? 'removeHotp' : 'removeTotp';
  tokens.recordAttested = function () {
    credentials[set](ANN);
    return errorCodes.mark({ ok: false,
                             status: HttpStatus.FORBIDDEN, why: 'lost',
                             errors: ['lost'] }, BLOCKED);
  };
  try {
    refused = await oath.assign({ key: key, username: ANN, actor: ADMIN,
                                  via: 'api' });
  } finally {
    tokens.recordAttested = record;
  }
  t.check(code(refused) === BLOCKED && held() === 'null', number + 'l-ii. ' +
          'AND NOT ONE AN ADMINISTRATOR RESET MEANWHILE', held().slice(0, 80));
  const other = await oath.assign({ key: key, username: BEN, actor: ADMIN,
                                    via: 'api' });
  t.check(other.ok, number + 'm. and it can be assigned later',
          JSON.stringify(other.errors));
  if (kind === 'hotp') {
    credentials.removeHotp(BEN);
  } else {
    credentials.removeTotp(BEN);
  }
  log.debug("Leaving checkOathPutBack().");
}

async function checkOath(t, kind, number) {
  log.debug("Entering checkOath().");
  t.log.info('=== ' + number + '. ' + kind + ', a seed file of ours ===');
  const serial = kind.toUpperCase() + RUN;
  const secret = nodeCrypto.randomBytes(20);
  const file = seedFile(kind, serial, secret);
  const b32 = totp.base32Encode(secret);
  const load = function () {
    log.debug("Entering load().");
    log.debug("Leaving load().");
    return oath.importPskc({ pskc: file, actor: ADMIN, via: 'test' });
  };
  const loaded = await load();
  const row = (loaded.imported || [])[0] || {};
  t.check(loaded.ok && row.key, number + 'a. the token is imported',
          JSON.stringify(loaded.errors || loaded.skipped));
  const give = function (name) {
    log.debug("Entering give().");
    log.debug("Leaving give().");
    return oath.assign({ key: row.key, username: name, actor: ADMIN,
                         via: 'api' });
  };
  const given = await give(ANN);
  t.check(given.ok, number + 'b. and assigned', JSON.stringify(given.errors));
  if (kind === 'hotp') {
    t.check((await credentials.verifyTotpAsync(ANN, hotp.codeAt(b32, 0,
      { digits: 6 }))).ok, number + 'c. its code signs in');
  }
  // A CREDENTIAL STILL ON THE ENTRY: the device is blocked and the report
  // did not retire it, as when a retirer fails.
  blocks.block({ vendor: 'sample-tokens-inc', serial: serial,
                 reason: 'lost' });
  t.equal(code(await credentials.verifyTotpAsync(ANN, kind === 'hotp'
    ? hotp.codeAt(b32, 1, { digits: 6 }) : '123456')), BLOCKED, number +
          'd. A CODE FROM A BLOCKED TOKEN IS REFUSED while it is still on ' +
          'the entry');
  const token = (await tokens.tokensOf(ANN)).filter(function (r) {
    return r.serial === serial;
  })[0];
  const done = await report(token.key, 'lost');
  t.check(done.ok && !credentials.mechanismsFor(ANN)[kind], number +
          'e. reported lost, the secret is off the entry',
          JSON.stringify(done.notRetired));
  const refused = await load();
  t.check(!refused.imported.length &&
          refused.skipped[0].errorCode === BLOCKED, number +
          'f. its seed file is not taken again',
          JSON.stringify(refused.skipped));
  t.check(!(await give(BEN)).ok, number + 'g. nor is it given to anybody');
  await unblock(token.key);
  const back = await load();
  t.check(back.imported.length === 1, number + 'h. unblocked, the seed ' +
          'file is taken again', JSON.stringify(back.skipped));
  const regiven = await give(ANN);
  t.check(regiven.ok, number + 'i. and the token assigned',
          JSON.stringify(regiven.errors));
  if (kind === 'hotp') {
    t.check(!(await credentials.verifyTotpAsync(ANN, hotp.codeAt(b32, 0,
      { digits: 6 }))).ok, number + 'j. A CODE SPENT BEFORE THE LOSS STAYS ' +
            'SPENT');
    const next = await credentials.verifyTotpAsync(ANN, hotp.codeAt(b32, 1,
      { digits: 6 }));
    t.check(next.ok, number + 'k. and the next one signs in',
            JSON.stringify(next));
  }
  await checkOathPutBack(t, kind, number);
  log.debug("Leaving checkOath().");
}

async function checkYubiOtp(t) {
  log.debug("Entering checkYubiOtp().");
  t.log.info('=== 6. YubiKey OTP ===');
  const serial = String(80000000 + nodeCrypto.randomInt(9000000));
  const secret = { publicId: 'cccccc' + nodeCrypto.randomBytes(3)
    .toString('hex').replace(/./g, function (c) {
      return 'cbdefghijklnrtuv'.charAt(parseInt(c, 16));
    }), p: nodeCrypto.randomBytes(6).toString('hex'),
                   k: nodeCrypto.randomBytes(16).toString('hex') };
  const load = function () {
    log.debug("Entering load().");
    log.debug("Leaving load().");
    return yubiStore.importCsv({ csv: 'serial,public id,private id,aes key\n' +
      [serial, secret.publicId, secret.p, secret.k].join(','),
      actor: ADMIN, via: 'test' });
  };
  const give = function (name, use) {
    log.debug("Entering give().");
    log.debug("Leaving give().");
    return yubiStore.assign({ serial: serial, username: name,
      otp: yubiotp.otpFor(secret, use, 1), actor: ADMIN, via: 'api' });
  };
  t.equal((await load()).imported.length, 1, '6a. the token is imported');
  const given = await give(ANN, 1);
  t.check(given.ok, '6b. and assigned', JSON.stringify(given.errors));
  t.check((await credentials.verifyYubiOtpAsync(ANN,
    yubiotp.otpFor(secret, 2, 1))).ok, '6c. its OTP signs in');
  const done = await report('yubico/' + serial, 'stolen');
  t.check(done.ok && !credentials.mechanismsFor(ANN).yubi,
          '6d. reported stolen, it is off the entry',
          JSON.stringify(done.notRetired));
  t.equal((await load()).imported.length, 0, '6e. it is not imported again');
  t.check(!(await give(BEN, 3)).ok, '6f. nor given to anybody');
  await unblock('yubico/' + serial);
  const back = await load();
  t.equal(back.imported.length, 1, '6g. unblocked, it is imported again');
  t.check(!(await give(ANN, 2)).ok, '6h. AN OTP SPENT BEFORE THE LOSS STAYS ' +
          'SPENT');
  const again = await give(ANN, 4);
  t.check(again.ok, '6i. and a new one assigns it',
          JSON.stringify(again.errors));
  log.debug("Leaving checkYubiOtp().");
}

async function checkOpenPgp(t) {
  log.debug("Entering checkOpenPgp().");
  t.log.info('=== 7. OpenPGP ===');
  const make = function () {
    log.debug("Entering make().");
    log.debug("Leaving make().");
    return openpgp.generateKey({ type: 'ecc', curve: 'curve25519Legacy',
      userIDs: [{ name: 'Block test', email: ANN + '@' + DOMAIN }],
      format: 'object' });
  };
  const register = async function (made) {
    log.debug("Entering register().");
    const issued = pgp.issueChallenge(ANN, { actor: ANN, via: 'test' });
    const signed = await openpgp.sign({ signingKeys: made.privateKey,
      message: await openpgp.createCleartextMessage({
        text: issued.challenge.text + '\n' }) });
    log.debug("Leaving register().");
    return pgp.register(ANN, { publicKey: made.publicKey.armor(),
                               signed: signed }, { actor: ANN, via: 'test' });
  };
  const first = await make();
  t.check((await register(first)).ok, '7a. a key is registered');
  const serial = 'P' + RUN;
  const recorded = tokens.recordAttested({ username: ANN, vendor: MAKER,
    serial: serial, credential: { kind: 'openpgp',
      ref: first.publicKey.getFingerprint(),
      keys: blocks.DeviceBlocks.openpgpKeys(first.publicKey.getKeys()
        .map(function (k) {
          return k.getFingerprint();
        })) }, evidence: { source: 'vendor-import' } });
  t.check(recorded.ok, '7b. on a device', JSON.stringify(recorded.errors));
  const done = await report(recorded.token.key, 'lost');
  t.check(done.ok && !(await pgp.view(ANN)).key,
          '7c. reported lost, the key is off the entry',
          JSON.stringify(done.notRetired));
  t.equal(code(await register(first)), BLOCKED,
          '7d. THE SAME KEY IS REFUSED, though its holder proves it');
  t.equal(code(blocks.refusalFor({ keys: blocks.DeviceBlocks.openpgpKeys(
    [first.publicKey.subkeys[0].getFingerprint()]) })), BLOCKED,
          '7e. and so is its subkey');
  await unblock(recorded.token.key);
  t.equal(code(await register(first)), BLOCKED, '7f. unblocked, the old ' +
          'key stays refused');
  t.check((await register(await make())).ok, '7g. and a new one is taken');
  log.debug("Leaving checkOpenPgp().");
}

// A YubiKey lost before the block register: its PIV slot and its Yubico OTP.
async function checkOldLoss(t, before) {
  log.debug("Entering checkOldLoss().");
  const dev = await pivKit.device({});
  config.setOverride('piv.attestationAnchors', dev.rootPem);
  const serial = 70000000 + nodeCrypto.randomInt(9000000);
  const issue = async function (name) {
    log.debug("Entering issue().");
    const slotKey = await pivKit.slotKey(dev, { inRequest: true,
                                                serial: serial });
    const csr = await enrollment.parseCsr(slotKey.csrDer, {});
    log.debug("Leaving issue().");
    return enrollment.issue({ family: 'est', profile: 'piv-auth',
      principal: { kind: 'person', id: name, admin: false, hasEntry: true,
                   via: 'test' },
      target: { kind: 'person', id: name }, publicKeyPem: csr.publicKeyPem,
      requested: csr.requested, keySource: 'client', keyAlg: csr.keyAlg,
      attestations: csr.attestations, via: 'test' });
  };
  const first = await issue(ANN);
  const key = 'yubico/' + serial;
  t.check(first.ok && tokens.byKey(key),
          '8f-iii. precondition: a card is enrolled',
          JSON.stringify(first.errors || key));
  await before.markLost({ key: key, actor: ADMIN, via: 'api' });
  const live = function () {
    log.debug("Entering live().");
    log.debug("Leaving live().");
    return enrollment.enrolledOf({ kind: 'person', id: BEN })
      .filter(function (one) {
        return one.status === 'valid';
      }).length;
  };
  const had = live();
  t.check(code(await issue(BEN)) === BLOCKED && live() === had,
          '8f-iv. a new certificate on it is refused, and none is left valid');
  // A question that cannot be answered, and a revocation that fails too.
  const revokes = revocation.revoke;
  const asksOf = piv.recordToken;
  const unknown = errorCodes.mark({ ok: false,
                                    status: HttpStatus.SERVICE_UNAVAILABLE,
                                    why: 'unread',
    errors: ['unread'] }, 'STS-HWTOKEN-0019');
  revocation.revoke = function () {
    return { ok: false, errors: ['the CA did not answer'] };
  };
  piv.recordToken = function () {
    return unknown;
  };
  let unsure = null;
  try {
    unsure = await issue(BEN);
  } finally {
    revocation.revoke = revokes;
    piv.recordToken = asksOf;
  }
  const doubtful = enrollment.enrolledOf({ kind: 'person', id: BEN })
    .filter(function (one) {
      return one.status === 'valid';
    })[0];
  const doubtKeys = blocks.DeviceBlocks.certificateKeys(
    enrollment.findEnrolled(doubtful.serialHex).record.certificatePem);
  const refusedAs = code(blocks.refusalFor({ keys: doubtKeys }));
  const Expired = blocks.DeviceBlocks;
  t.equal(code(new Expired(Object.assign(Expired.defaultDeps(), {
    now: function () {
      return Date.parse(doubtful.notAfter) + 1000;
    } })).refusalFor({ keys: doubtKeys })), '',
          '8f-iv-a0. a key refused because nobody could check is refused ' +
          'only until its own certificate expires');
  await enrollment.revokeEnrolled(doubtful.serialHex, 'cessationOfOperation',
                                  ADMIN);
  t.equal([code(unsure), refusedAs,
           code(blocks.refusalFor({ keys: doubtKeys }))].join(' '),
          'STS-HWTOKEN-0019 STS-HWTOKEN-0019 ',
          '8f-iv-a. A KEY REFUSED ONLY BECAUSE NOBODY COULD CHECK is let go ' +
          'once its certificate is revoked');
  const ends = 'x509:' + 'e'.repeat(64);
  blocks.block({ reason: 'unchecked', keys: [ends],
                 until: new Date(Date.now() + 60000).toISOString() });
  const Later = blocks.DeviceBlocks;
  const later = new Later(Object.assign(Later.defaultDeps(), {
    now: function () {
      return Date.now() + 61000;
    } }));
  t.equal([code(blocks.refusalFor({ keys: [ends] })),
           code(later.refusalFor({ keys: [ends] }))].join(' '),
          'STS-HWTOKEN-0019 ',
          '8f-iv-a3. and it ends when the certificate expires, whose record ' +
          'may be gone');
  blocks.block({ reason: 'unchecked', keys: doubtKeys });
  blocks.block({ reason: 'stolen', keys: doubtKeys,
                 at: '2020-01-01T00:00:00.000Z' });
  blocks.releaseUnchecked(doubtKeys);
  t.equal(code(blocks.refusalFor({ keys: doubtKeys })), BLOCKED,
          '8f-iv-a2. but not one that was reported');
  // The same with a revocation that does not work.
  const revoke = revocation.revoke;
  revocation.revoke = function () {
    return { ok: false, errors: ['the CA did not answer'] };
  };
  let stuck = null;
  try {
    stuck = await issue(BEN);
  } finally {
    revocation.revoke = revoke;
  }
  const left = enrollment.enrolledOf({ kind: 'person', id: BEN })
    .filter(function (one) {
      return one.status === 'valid';
    })[0];
  const pem = left && enrollment.findEnrolled(left.serialHex).record
    .certificatePem;
  t.check(code(stuck) === BLOCKED && live() === had + 1 && pem &&
          code(piv.signInRefusal(left.serialHex, '', Buffer.from(
            pem.replace(/-----[^-]+-----|\s/g, ''), 'base64'))) === BLOCKED,
          '8f-iv-b. ONE THAT COULD NOT BE REVOKED IS REFUSED AT A SIGN-IN, ' +
          'by its key', JSON.stringify([code(stuck), live(), had]));
  t.check(audit.list({}).some(function (row) {
    return row.errorCode === 'STS-HWTOKEN-0023' &&
           JSON.stringify(row).indexOf(left.serialHex) >= 0;
  }), '8f-iv-c. and the audit log says it was left valid');
  const secret = { publicId: 'cccccc' + nodeCrypto.randomBytes(3)
    .toString('hex').replace(/./g, function (c) {
      return 'cbdefghijklnrtuv'.charAt(parseInt(c, 16));
    }), p: nodeCrypto.randomBytes(6).toString('hex'),
                   k: nodeCrypto.randomBytes(16).toString('hex') };
  const own = Object.assign({}, secret, {
    publicId: secret.publicId.split('').reverse().join('') });
  const ownSerial = String(serial + 1);
  await yubiStore.importCsv({ csv: 'serial,public id,private id,aes key\n' +
    [serial, secret.publicId, secret.p, secret.k].join(',') + '\n' +
    [ownSerial, own.publicId, own.p, own.k].join(','),
    actor: ADMIN, via: 'test' });
  const give = function (which, of, use) {
    log.debug("Entering give().");
    log.debug("Leaving give().");
    return yubiStore.assign({ serial: String(which), username: BEN,
      otp: yubiotp.otpFor(of, use, 1), actor: ADMIN, via: 'api' });
  };
  t.check((await give(ownSerial, own, 1)).ok,
          '8f-v. precondition: Ben has a YubiKey OTP of their own');
  t.check(code(await give(serial, secret, 1)) === BLOCKED &&
          credentials.yubiStatusOf(BEN).serial === ownSerial &&
          (await credentials.verifyYubiOtpAsync(BEN,
            yubiotp.otpFor(own, 2, 1))).ok,
          '8f-vi. the lost one\'s is refused, AND THEIR OWN STILL SIGNS IN');
  log.debug("Leaving checkOldLoss().");
}

// THE STORE'S MERGE of two nodes' writes of one device.
function checkMerge(t) {
  log.debug("Entering checkMerge().");
  const Blocks = blocks.DeviceBlocks;
  const row = function (status, at, more) {
    log.debug("Entering row().");
    log.debug("Leaving row().");
    return { serial: 's', devices: [Object.assign({ vendor: 'v',
      aaguids: [], reason: 'lost', status: status,
      at: '2026-12-22T' + at + ':00:00.000Z' }, more)] };
  };
  const both = function (a, b) {
    log.debug("Entering both().");
    const one = Blocks.mergeRow(a, b);
    const other = Blocks.mergeRow(b, a);
    log.debug("Leaving both().");
    const all = one.devices.map(function (d) {
      return d.status + ' ' + d.at.slice(11, 13) + ' ' + d.aaguids.join();
    }).join('; ');
    return JSON.stringify(one) === JSON.stringify(other) &&
           JSON.stringify(Blocks.mergeRow(one, a)) === JSON.stringify(one)
      ? all
      : 'not the same both ways';
  };
  const freed = row('released', '10', { releasedAt: '2026-12-22T11' });
  t.equal(both(row('blocked', '10', { aaguids: ['a'] }), freed),
          'released 10 a', '9a. a release ends the loss it is about');
  t.equal(both(row('blocked', '12'), freed), 'blocked 12 ',
          '9b. A LATER REPORT STANDS OVER THE RELEASE of an earlier loss');
  t.equal(both(row('blocked', '10', { aaguids: ['b'] }),
               row('blocked', '12', { aaguids: ['a'] })), 'blocked 12 a,b',
          '9c. two reports keep both models');
  t.equal(both(row('blocked', '10', { vendor: 'w' }), freed),
          'released 10 ; blocked 10 ',
          '9c-ii. two makers\' devices of one serial are two devices');
  // The same through the acts: one late node finishing an old loss.
  const serial = 'M' + RUN;
  const at = new Date(Date.now() - 60000).toISOString();
  const ask = function () {
    log.debug("Entering ask().");
    log.debug("Leaving ask().");
    return code(blocks.refusalFor({ vendor: 'merge-co', serial: serial }));
  };
  blocks.block({ vendor: 'merge-co', serial: serial, reason: 'lost', at: at });
  const first = ask();
  blocks.release('merge-co', serial, at);
  blocks.block({ vendor: 'merge-co', serial: serial, reason: 'lost', at: at });
  const late = ask();
  blocks.block({ vendor: 'merge-co', serial: serial, reason: 'stolen' });
  const again = ask();
  blocks.release('merge-co', serial, at);
  t.equal([first, late, again, ask()].join(' '),
          [BLOCKED, '', BLOCKED, BLOCKED].join(' '),
          '9d. a node still finishing the old loss does not block it again, ' +
          'and a release of the old loss does not undo a new report');
  log.debug("Leaving checkMerge().");
}

// THE JOB that blocks what was reported lost before 1.3.0, as the scheduler
// runs it: in the realm it names and in no other, one pass, and again by hand
// (`device_blocks_store.js` S8 is the pass itself).
async function checkOldLossJob(t, realmId, realm) {
  log.debug("Entering checkOldLossJob().");
  const jobs = {};
  require('../common/token_entries').installScheduler({
    job: function () {
      return null;
    },
    register: function (one) {
      jobs[one.id] = one;
      return true;
    } });
  const job = jobs['hardware-tokens.block-old-losses'];
  const serial = 'J' + RUN;
  const file = function (which) {
    log.debug("Entering file().");
    realms.handleFor('hardware_tokens.register').restore(realmId,
      'example-keys/' + which, {
        vendor: 'example-keys', serial: which, holder: 'nobody',
        evidence: [], credentials: [], status: 'lost',
        lost: { at: '2026-11-01T10:00:00.000Z', by: ADMIN, via: 'console',
                retired: [] },
        registeredAt: '2026-10-01T10:00:00.000Z' });
    log.debug("Leaving file().");
  };
  const asked = function (which) {
    log.debug("Entering asked().");
    log.debug("Leaving asked().");
    return code(blocks.refusalFor({ vendor: 'example-keys',
                                    serial: which }));
  };
  const there = function (which) {
    log.debug("Entering there().");
    log.debug("Leaving there().");
    return realms.run(realm, function () {
      return asked(which);
    });
  };
  const again = jobs['hardware-tokens.block-old-losses-again'];
  const before = job.off(realmId);
  file(serial);
  const ran = await job.run({ realm: realmId, trigger: 'schedule' });
  t.check(ran.ok && ran.done && ran.blocked === 1 &&
          there(serial) === BLOCKED && asked(serial) === '',
          '8k-i. THE JOB BLOCKS A DEVICE LOST BEFORE THIS RELEASE in the ' +
          'realm it runs in, and in no other', JSON.stringify(ran));
  t.equal([before, !!job.off(realmId), job.off('')].join('|'), '|true|',
          '8k-ii. and is then OFF in that realm, and in no other');
  file(serial + 'b');
  await job.run({ realm: realmId, trigger: 'schedule' });
  const scheduled = there(serial + 'b');
  t.check(again.manualOnly && !again.off &&
          again.exclusiveGroup === job.exclusiveGroup,
          '8k-iii. the job that makes the pass again is run by hand only, ' +
          'is never off, and never runs beside the other');
  await again.run({ realm: realmId, trigger: 'manual' });
  t.equal(scheduled + '|' + there(serial + 'b'), '|' + BLOCKED,
          '8k-iv. a pass that is made reads nothing, until it is made again');
  // Filed twice by an earlier release, lost as one and registered again as
  // the other (#3146).
  const split = async function (which, registeredAt, addedAt) {
    log.debug("Entering split().");
    const row = function (key, over) {
      log.debug("Entering row().");
      realms.handleFor('hardware_tokens.register').restore(realmId,
        key + '/' + which, Object.assign({ vendor: key, serial: which,
          holder: 'nobody', evidence: [] }, over));
      log.debug("Leaving row().");
    };
    const cred = function (ref, at) {
      log.debug("Entering cred().");
      log.debug("Leaving cred().");
      return { kind: 'fido', ref: which + ref, holder: 'nobody',
               addedAt: at };
    };
    const early = '2026-10-01T10:00:00.000Z';
    row('example-keys', { status: 'lost', registeredAt: early,
      credentials: [cred('old', early), cred('both', early)],
      lost: { at: '2026-11-01T10:00:00.000Z', by: ADMIN, via: 'console',
              retired: [] } });
    row('example-keys-ab', { status: 'active', registeredAt: registeredAt,
      credentials: [cred('new', addedAt), cred('both', addedAt)] });
    await again.run({ realm: realmId, trigger: 'manual' });
    const out = realms.run(realm, function () {
      return [code(blocks.refusalFor({ vendor: 'example-keys-ab',
                                       serial: which }))].concat(
        ['old', 'new', 'both'].map(function (ref) {
          return code(blocks.refusalFor({
            keys: blocks.DeviceBlocks.fidoKeys(which + ref) }));
        })).join('|');
    });
    log.debug("Leaving split().");
    return out;
  };
  const early = '2026-10-02T10:00:00.000Z';
  const late = '2026-11-02T10:00:00.000Z';
  t.equal([await split(serial + 'c', late, late),
           await split(serial + 'd', early, late),
           await split(serial + 'e', early, early)].join(' '),
          ['|' + BLOCKED + '||', '|' + BLOCKED + '||',
           BLOCKED + '|' + BLOCKED + '||' + BLOCKED].join(' '),
          '8k-v. A DEVICE REGISTERED AGAIN UNDER ANOTHER SPELLING OF ITS ' +
          'MAKER IS NOT BLOCKED, nor a key in use on it, and its old key ' +
          'is; one only ever registered before the loss is');
  log.debug("Leaving checkOldLossJob().");
}

async function checkAcross(t) {
  log.debug("Entering checkAcross().");
  t.log.info('=== 8. what crosses applications ===');
  const serial = 'X' + RUN;
  const anns = await passkey(serial);
  const bens = await passkey(serial);
  credentials.addKey(ANN, anns);
  credentials.addKey(BEN, bens);
  const key = (await tokens.tokensOf(BEN)).filter(function (r) {
    return r.serial === serial;
  })[0].key;
  const byBen = await tokens.markLost({ key: key, reason: 'lost',
    actor: BEN, via: 'portal', initiatingEntity: 'user', onlyHolder: BEN });
  t.check(byBen.ok && !holdsPasskey(ANN, anns.credentialId) &&
          !holdsPasskey(BEN, bens.credentialId),
          '8a. one holder of a shared device reports it: BOTH people\'s ' +
          'passkeys go', JSON.stringify(byBen.notRetired));
  t.check(byBen.retired.length === 1 &&
          byBen.retired[0].ref === bens.credentialId &&
          byBen.token.credentials.every(function (c) {
            return c.ref !== anns.credentialId;
          }), '8b. and the answer names only their own');
  // A device that gave no serial.
  const retail = await passkey('');
  credentials.addKey(ANN, retail);
  t.equal(code(await tokens.markPasskeyLost({ username: BEN,
    credentialId: retail.credentialId, actor: BEN, onlyHolder: BEN })),
          'STS-HWTOKEN-0005', '8c. nobody reports another person\'s passkey');
  const gone = await tokens.markPasskeyLost({ username: ANN,
    credentialId: retail.credentialId, reason: 'stolen', actor: ANN,
    onlyHolder: ANN });
  t.check(gone.ok && gone.token && gone.token.key === '' &&
          gone.token.serial === '' && gone.token.blocked === true &&
          gone.token.lossReason === 'stolen' &&
          gone.token.credentials.length === 1 &&
          !holdsPasskey(ANN, retail.credentialId) &&
          code(credentials.addKey(BEN, retail)) === BLOCKED,
          '8d. A PASSKEY WHOSE DEVICE GAVE NO SERIAL is reported by itself: ' +
          'removed, and refused from then on', JSON.stringify(gone));
  // A person's reports block so many of these a year.
  const Limited = tokens.HardwareTokens;
  let counted = 20;
  const limited = new Limited(Object.assign(Limited.defaultDeps(), {
    loadCounters: function () {
      return { countInWindow: function () {
        counted += 1;
        return Promise.resolve({ ok: true, count: counted });
      } };
    } }));
  const one = await passkey('');
  const two = await passkey('');
  const reportOne = async function (which, key) {
    log.debug("Entering reportOne().");
    credentials.addKey(ANN, key);
    const answer = await which.markPasskeyLost({ username: ANN,
      credentialId: key.credentialId, actor: ANN, onlyHolder: ANN });
    log.debug("Leaving reportOne().");
    return answer.ok && !holdsPasskey(ANN, key.credentialId) + ' ' +
      answer.token.blocked + ' ' + code(blocks.refusalFor({
        keys: blocks.DeviceBlocks.fidoKeys(key.credentialId) }));
  };
  counted = 19;
  t.equal([await reportOne(limited, one), await reportOne(limited, two)]
    .join('; '), 'true true ' + BLOCKED + '; true false ',
          '8d-ii. PAST THE YEAR\'S LIMIT the passkey is removed, no key is ' +
          'kept, and the answer does not say it is blocked');
  // The sign-in door's own question, for one still on the entry.
  t.equal(code(credentials.Credentials.lostDeviceRefusal(anns)), BLOCKED,
          '8e. a passkey a report could not remove is refused at sign-in');
  // A loss from before the block register.
  const old = 'O' + RUN;
  const oldKey = await passkey(old);
  credentials.addKey(ANN, oldKey);
  const Cls = tokens.HardwareTokens;
  const before = new Cls(Object.assign(Cls.defaultDeps(), {
    loadBlocks: function () {
      return { DeviceBlocks: blocks.DeviceBlocks, block: function () {},
               refusalFor: function () {
                 return null;
               } };
    } }));
  const oldToken = (await tokens.tokensOf(ANN)).filter(function (r) {
    return r.serial === old;
  })[0].key;
  await before.markLost({ key: oldToken, actor: ADMIN, via: 'api' });
  const racing = await passkey(old);
  t.check(code(tokens.noteFidoKey(ANN, racing)) === BLOCKED,
          '8f. a device reported lost before the block register existed is ' +
          'refused by its own record');
  const through = credentials.addKey(ANN, racing);
  t.check(code(through) === BLOCKED && !holdsPasskey(ANN, racing.credentialId),
          '8f-ii. AND AT THE DOOR: the passkey is refused and is not on the ' +
          'entry', JSON.stringify(through));
  await checkOldLoss(t, before);
  t.check((await unblock(oldToken)).ok, '8g. and can be unblocked');
  // The race: a report and a registration on the device, started together.
  const raced = 'R' + RUN;
  const racer = await passkey(raced);
  t.check(credentials.addKey(ANN, racer).ok,
          '8h. precondition: a passkey is registered');
  const racedToken = (await tokens.tokensOf(ANN)).filter(function (r) {
    return r.serial === raced;
  })[0].key;
  const together = await Promise.all([
    report(racedToken, 'lost'),
    passkey(raced).then(function (one) {
      return credentials.addKey(BEN, one);
    })]);
  t.check(together[0].ok && !credentials.keysOf(BEN).some(function (k) {
    return (k.attestation || {}).deviceSerial === raced;
  }), '8i. A REGISTRATION RACING THE REPORT LEAVES NO PASSKEY of the device ' +
          'behind', JSON.stringify([together[1].ok, together[0].notRetired]));
  // Another realm.
  const other = 'blk' + RUN;
  const made = realms.create({ id: other, name: other,
                               domain: other + '.example.org' });
  t.check(made.ok, '8j. precondition: another realm',
          JSON.stringify(made.errors));
  try {
    realms.run(made.realm, function () {
      t.equal(blocks.refusalFor({ vendor: MAKER, serial: serial,
        keys: blocks.DeviceBlocks.fidoKeys(anns.credentialId) }), null,
              '8k. another realm does not refuse it');
    });
    await checkOldLossJob(t, other, made.realm);
  } finally {
    realms.remove(other);
  }
  // A register that cannot be read (through the store:
  // `device_blocks_store.js`), at a door that writes and at the unblock.
  const Blocks = blocks.DeviceBlocks;
  const broken = new Blocks(Object.assign(Blocks.defaultDeps(), {
    makerOf: function () {
      throw new Error('the store cannot be asked');
    } }));
  t.equal(code(broken.refusalFor({ vendor: MAKER, serial: 'any' })),
          'STS-HWTOKEN-0019',
          '8l. A REGISTER THAT CANNOT BE READ REFUSES');
  const deaf = new Blocks(Object.assign(Blocks.defaultDeps(), {
    behind: function () {
      return true;
    } }));
  const unasked = new Blocks(Object.assign(Blocks.defaultDeps(), {
    behind: function () {
      throw new Error('asked in development');
    } }));
  t.equal(code(unasked.refusalFor({ keys: ['fido:nobody'] })), '',
          '8l-0. development does not ask whether it has heard the others');
  const developing = [code(deaf.refusalFor({ keys: ['fido:nobody'] })),
                      code(broken.refusalFor({ vendor: MAKER,
                                               serial: 'any' }))];
  t.equal(developing.join('|'), '|STS-HWTOKEN-0019',
          '8l-i. DEVELOPMENT ANSWERS "NOT BLOCKED" while it has not heard ' +
          'the others, and still refuses a register it cannot read');
  config.setOverride('global.mode', 'product');
  t.equal([code(deaf.refusalFor({ keys: ['fido:nobody'] })),
           code(deaf.refusalFor({ vendor: MAKER, serial: 'nobody' })),
           code(deaf.refusalFor({}))].join(' '),
          'STS-HWTOKEN-0019 STS-HWTOKEN-0019 ',
          '8l-ii. IN PRODUCT A PROCESS THAT HAS NOT HEARD THE OTHERS ' +
          'REFUSES, and only where a device or key is named');
  config.clearOverride('global.mode');
  const stolen = (await tokens.tokensOf(ANN)).concat(
    await tokens.tokensOf(BEN)).filter(function (r) {
    return r.blocked;
  })[0];
  const unread = new Cls(Object.assign(Cls.defaultDeps(), {
    loadBlocks: function () {
      return Object.assign({}, blocks, {
        refusalFor: broken.refusalFor.bind(broken) });
    } }));
  t.check(stolen && code(await unread.unblock({ key: stolen.key,
    reason: 'found', actor: ADMIN })) === 'STS-HWTOKEN-0019' &&
          tokens.byKey(stolen.key).blocked,
          '8m. AN UNBLOCK THAT CANNOT READ THE BLOCK is not made, and can ' +
          'be made later', JSON.stringify(stolen && stolen.key));
  // Nor one whose record could not be written once the block was released.
  const halfway = new Cls(Object.assign(Cls.defaultDeps(), {
    loadBlocks: function () {
      return Object.assign({}, blocks, {
        release: function () {
          throw new Error('the store failed');
        } });
    } }));
  let threw = false;
  try {
    await halfway.unblock({ key: stolen.key, reason: 'found', actor: ADMIN });
  } catch (e) {
    log.debug("Caught in checkAcross(): " + ((e && e.message) || e));
    threw = true;
  }
  t.check(threw && tokens.byKey(stolen.key).blocked &&
          (await unblock(stolen.key)).ok,
          '8n. one that fails part way leaves the record blocked, and is ' +
          'made again');
  log.debug("Leaving checkAcross().");
}

async function run(t) {
  log.debug("Entering run().");
  counters.reset();
  try {
    if (!pki.hasRoot()) {
      await pki.start({});
    }
    await pki.ensureScope(realms.currentId());
    [ADMIN, ANN, BEN].forEach(function (name) {
      ldap.createUser(name, { invent: false,
        attributes: { mail: name + '@' + DOMAIN } });
    });
    config.setOverride('est.allowedProfiles', 'tls-client,piv-auth');
    config.setOverride('yubiotp.offered', true);
    const allowed = authnPolicy.save('default', Object.assign({},
      authnPolicy.DEFAULTS, { hotpSecondFactor: true,
                              yubicoOtpSecondFactor: true }));
    t.check(allowed.ok, 'the one-time code tokens are on for this run',
            JSON.stringify(allowed.errors || []));
    await checkPasskey(t);
    await checkPiv(t);
    await checkSsh(t);
    await checkOath(t, 'hotp', 4);
    await checkOath(t, 'totp', 5);
    await checkYubiOtp(t);
    await checkOpenPgp(t);
    await checkAcross(t);
    checkMerge(t);
  } finally {
    OVERRIDDEN.forEach(function (k) {
      config.clearOverride(k);
    });
    authnPolicy.reset('default');
    pgp.forgetForTests();
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'device_blocks',
  describe: '#3147: a device reported lost or stolen is refused in its ' +
            'realm for every application on it, and used again once an ' +
            'administrator unblocks it',
  run: run
};
