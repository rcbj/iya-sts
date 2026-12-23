// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: shared_devices.js
//
// ===========================================================================
// A HARDWARE DEVICE HOLDS ONE PERSON'S CREDENTIALS (#3168).
//
//   1  the policy: product only, off in the default profile, no named one
//   2  every door, through itself: a passkey, a PIV certificate, HOTP, TOTP
//      and a YubiKey OTP on a device somebody else holds; what was written
//      is taken back, and the refusal says nobody's name
//   3  who may: the holder again, the people who shared it before, and
//      anybody once it is cleared
//   4  handing a device on, once its last holder has nothing left on it
//   5  two people at once, and the times it cannot be told
//   6  what an administrator sees
//
// SSH is `ssh_user_ca.js`'s and two nodes are `hardware_token_nodes.js`'s.
// The predicate is stood in for product's: product mode asks other things of
// these doors that are not under test.
// ===========================================================================

const nodeCrypto = require('crypto');
const config = require('../common/config');
const mode = require('../common/mode');
const realms = require('../common/realms');
const pki = require('../common/pki');
const ldap = require('../ldap/ldap_server');
const credentials = require('../common/credentials');
const tokens = require('../common/hardware_tokens');
const blocks = require('../common/device_blocks');
const locks = require('../common/holder_lock');
const oath = require('../common/oath_tokens');
const yubiStore = require('../common/yubiotp_store');
const yubiotp = require('../common/yubiotp');
const enrollment = require('../common/cert_enrollment');
const authnPolicy = require('../common/authn_policy');
const passkeyPolicy = require('../common/passkey_policy');
const errorCodes = require('../common/error_codes');
const counters = require('../cluster/cluster_counters');
const fidoKit = require('./webauthn_attestation_kit');
const pivKit = require('./piv_attestation_kit');

const log = require('bunyan').createLogger({ name: 'shared_devices',
  level: process.env.LOG_LEVEL || 'info' });

const RUN = nodeCrypto.randomBytes(3).toString('hex');
const ADMIN = 'shd-admin-' + RUN;
const ANN = 'shd-ann-' + RUN;
const BEN = 'shd-ben-' + RUN;
const CAM = 'shd-cam-' + RUN;
const DAN = 'shd-dan-' + RUN;
const PEOPLE = [ADMIN, ANN, BEN, CAM, DAN];
const MODEL = '11111111-2222-4333-8444-555555555555';
const SHARED = 'STS-HWTOKEN-0026';
const UNTOLD = 'STS-HWTOKEN-0027';
const NAMED = 'STS-HWTOKEN-0028';
const OVERRIDDEN = ['est.allowedProfiles', 'piv.attestationAnchors',
                    'yubiotp.offered', 'global.mode'];

function code(answer) {
  log.debug("Entering code().");
  log.debug("Leaving code().");
  return errorCodes.codeOf(answer) || '';
}

// As the ceremony records it, on a device whose attestation names `serial`.
async function passkey(serial, maker) {
  log.debug("Entering passkey().");
  const made = await fidoKit.credential(-7);
  const attestation = { verified: true, trusted: true, format: 'packed',
    type: 'basic', anchor: 'configured', checkedAt: Date.now(),
    conveyance: 'enterprise', model: 'Example Key', aaguid: MODEL };
  if (serial) {
    attestation.deviceSerial = serial;
    attestation.deviceSerialSource = 'subject-serial-number';
    attestation.deviceVendor = maker || 'Example Keys Ltd.';
  }
  log.debug("Leaving passkey().");
  return { credentialId: made.id.toString('base64url'),
           publicKeyJwk: made.pair.publicKey.export({ format: 'jwk' }),
           signCount: 0, label: 'work key', attachment: 'cross-platform',
           aaguid: MODEL, transports: ['usb'], attestation: attestation };
}

async function give(name, serial, maker) {
  log.debug("Entering give().");
  const key = await passkey(serial, maker);
  const out = await credentials.addKeyClaimed(name, key);
  log.debug("Leaving give().");
  return Object.assign({ id: key.credentialId }, { answer: out });
}

function keysOf(name) {
  log.debug("Entering keysOf().");
  log.debug("Leaving keysOf().");
  return credentials.keysOf(name).map(function (k) {
    return k.credentialId;
  }).sort().join(',');
}

async function rowOf(serial) {
  log.debug("Entering rowOf().");
  const page = await tokens.list({ q: serial });
  log.debug("Leaving rowOf().");
  return page.tokens[0];
}

function allow(on, name) {
  log.debug("Entering allow().");
  log.debug("Leaving allow().");
  return passkeyPolicy.save(name || 'default', Object.assign({},
    passkeyPolicy.DEFAULTS, { allowSharedDevices: on },
    name ? { precedence: 5 } : {}));
}

function checkPolicy(t, asked) {
  log.debug("Entering checkPolicy().");
  t.log.info('=== 1. the policy ===');
  const inDevelopment = asked();
  config.setOverride('global.mode', 'product');
  const inProduct = asked();
  config.clearOverride('global.mode');
  t.equal(inDevelopment + ' ' + inProduct, 'false true',
          '1a. product mode refuses, and development does not');
  t.equal(passkeyPolicy.allowsSharedDevices(), false,
          '1b. sharing is off where nobody turned it on');
  t.equal(code(allow(true, 'shd-' + RUN)), NAMED,
          '1c. a named passkey policy cannot turn it on');
  t.check(allow(false, 'shd-' + RUN).ok, '1d. and is saved with it off');
  passkeyPolicy.reset('shd-' + RUN);
  log.debug("Leaving checkPolicy().");
}

function seedFile(kind, serial) {
  log.debug("Entering seedFile().");
  const data = kind === 'hotp'
    ? '<Counter><PlainValue>0</PlainValue></Counter>'
    : '<Time><PlainValue>0</PlainValue></Time>' +
      '<TimeInterval><PlainValue>30</PlainValue></TimeInterval>';
  log.debug("Leaving seedFile().");
  return '<?xml version="1.0" encoding="UTF-8"?>' +
    '<KeyContainer Version="1.0" ' +
    'xmlns="urn:ietf:params:xml:ns:keyprov:pskc"><KeyPackage>' +
    '<DeviceInfo><Manufacturer>Example Keys</Manufacturer>' +
    '<SerialNo>' + serial + '</SerialNo></DeviceInfo>' +
    '<Key Id="' + (kind === 'hotp' ? 1 : 2) + '" Algorithm="' +
    'urn:ietf:params:xml:ns:keyprov:pskc:' + kind +
    '"><Issuer>Sample</Issuer><AlgorithmParameters><ResponseFormat ' +
    'Length="6" Encoding="DECIMAL"/></AlgorithmParameters><Data><Secret>' +
    '<PlainValue>' + nodeCrypto.randomBytes(20).toString('base64') +
    '</PlainValue></Secret>' + data +
    '</Data></Key></KeyPackage></KeyContainer>';
}

async function checkDoors(t) {
  log.debug("Entering checkDoors().");
  t.log.info('=== 2. every door ===');
  const serial = 'S' + RUN;
  const first = await give(ANN, serial);
  t.check(first.answer.ok, '2a. Ann registers a passkey on a device',
          JSON.stringify(first.answer.errors));
  const second = await give(BEN, serial);
  t.equal(code(second.answer) + '|' + keysOf(BEN), SHARED + '|',
          '2b. A PASSKEY ON IT IS REFUSED TO BEN, and none is left on them');
  const said = JSON.stringify(second.answer);
  t.check(said.indexOf(ANN) < 0 && !/STS-/.test(said) &&
          said.indexOf(serial) < 0,
          '2c. the refusal names nobody, no serial and no code', said);
  const spelled = await give(BEN, serial, 'Example Keys Inc.');
  t.equal(code(spelled.answer), SHARED,
          '2d. nor under another spelling of its maker');
  t.equal(code(credentials.addKey(BEN, await passkey(serial))) + '|' +
          keysOf(BEN), SHARED + '|',
          '2e. nor by a door that took no claim on the device');
  const retail = await give(BEN, '');
  t.check(retail.answer.ok, '2f. a passkey whose attestation names no ' +
          'serial is registered', JSON.stringify(retail.answer.errors));

  for (const kind of ['hotp', 'totp']) {
    const loaded = await oath.importPskc({ pskc: seedFile(kind, serial),
                                           actor: ADMIN, via: 'test' });
    const key = ((loaded.imported || [])[0] || {}).key;
    const held = function () {
      return kind === 'hotp' ? credentials.hotpOf(BEN)
                             : credentials.totpOf(BEN);
    };
    const refused = await oath.assign({ key: key, username: BEN,
                                        actor: ADMIN, via: 'api' });
    t.check(!!key && code(refused) === SHARED && !held(),
            '2g. ' + kind.toUpperCase() + ' ON THE SAME DEVICE IS REFUSED ' +
            'TO BEN, and no secret is left on them',
            JSON.stringify([key, refused.errors]));
    const own = await oath.assign({ key: key, username: ANN, actor: ADMIN,
                                    via: 'api' });
    t.check(own.ok, '2h. and assigned to Ann, whose device it is',
            JSON.stringify(own.errors));
  }

  // A YubiKey: a certificate, then its OTP.
  const dev = await pivKit.device({});
  config.setOverride('piv.attestationAnchors', dev.rootPem);
  const yubikey = 60000000 + nodeCrypto.randomInt(9000000);
  const issue = async function (name) {
    log.debug("Entering issue().");
    const slotKey = await pivKit.slotKey(dev, { inRequest: true,
                                                serial: yubikey });
    const csr = await enrollment.parseCsr(slotKey.csrDer, {});
    log.debug("Leaving issue().");
    return enrollment.issue({ family: 'est', profile: 'piv-auth',
      principal: { kind: 'person', id: name, admin: false, hasEntry: true,
                   via: 'test' },
      target: { kind: 'person', id: name }, publicKeyPem: csr.publicKeyPem,
      requested: csr.requested, keySource: 'client', keyAlg: csr.keyAlg,
      attestations: csr.attestations, via: 'test' });
  };
  const valid = function (name) {
    log.debug("Entering valid().");
    log.debug("Leaving valid().");
    return enrollment.enrolledOf({ kind: 'person', id: name })
      .filter(function (one) {
        return one.status === 'valid';
      }).length;
  };
  const card = await issue(ANN);
  t.check(card.ok, '2i. Ann has a PIV certificate on a YubiKey',
          JSON.stringify(card.errors));
  t.equal(code(await issue(BEN)) + ' ' +
          enrollment.enrolledOf({ kind: 'person', id: BEN }).length,
          SHARED + ' 0', '2j. ONE ON THE SAME YUBIKEY IS REFUSED TO BEN, ' +
          'before anything is issued');
  // Ann's arriving between Ben's check and the record.
  const real = tokens.sharedRefusalFor;
  tokens.sharedRefusalFor = async function () {
    return null;
  };
  let late = null;
  try {
    late = await issue(BEN);
  } finally {
    tokens.sharedRefusalFor = real;
  }
  t.equal(code(late) + ' ' + valid(BEN), SHARED + ' 0',
          '2k. and one already issued when it is found out is revoked');
  const secret = { publicId: 'cccccc' + nodeCrypto.randomBytes(3)
    .toString('hex').replace(/./g, function (c) {
      return 'cbdefghijklnrtuv'.charAt(parseInt(c, 16));
    }), p: nodeCrypto.randomBytes(6).toString('hex'),
                   k: nodeCrypto.randomBytes(16).toString('hex') };
  await yubiStore.importCsv({ csv: 'serial,public id,private id,aes key\n' +
    [yubikey, secret.publicId, secret.p, secret.k].join(','),
    actor: ADMIN, via: 'test' });
  const otp = function (name, use) {
    log.debug("Entering otp().");
    log.debug("Leaving otp().");
    return yubiStore.assign({ serial: String(yubikey), username: name,
      otp: yubiotp.otpFor(secret, use, 1), actor: ADMIN, via: 'api' });
  };
  t.equal(code(await otp(BEN, 1)) + ' ' +
          !!credentials.mechanismsFor(BEN).yubi, SHARED + ' false',
          '2l. ITS YUBIKEY OTP IS REFUSED TO BEN, and taken back off them');
  const mine = await otp(ANN, 2);
  t.check(mine.ok, '2m. and assigned to Ann', JSON.stringify(mine.errors));
  log.debug("Leaving checkDoors().");
  return { yubikey: yubikey, certificate: card.record, issue: issue };
}

// What its last holder no longer has does not hold a device.
async function checkHandOn(t, had) {
  log.debug("Entering checkHandOn().");
  t.log.info('=== 4. handing a device on ===');
  const asked = function (vendor, serial, using) {
    log.debug("Entering asked().");
    log.debug("Leaving asked().");
    return (using || tokens).sharedRefusalFor({ username: BEN,
      vendor: vendor, serial: String(serial) }).then(code);
  };
  // The passkey, and the two code tokens section 2 gave Ann.
  const seeds = 'S' + RUN;
  const key = credentials.keysOf(ANN).filter(function (k) {
    return (k.attestation || {}).deviceSerial === seeds;
  })[0];
  const seen = [];
  for (const act of [function () {
    return credentials.removeKey(ANN, key.credentialId);
  }, function () {
    return credentials.removeHotp(ANN);
  }, function () {
    return credentials.removeTotp(ANN);
  }]) {
    act();
    seen.push(await asked('Example Keys', seeds) || 'free');
  }
  t.equal(seen.join(' '), [SHARED, SHARED, 'free'].join(' '), '4a. A DEVICE ' +
          'IS FREE ONCE ITS PASSKEY, HOTP AND TOTP ARE ALL GONE, and not ' +
          'before');
  const Cls = tokens.HardwareTokens;
  const using = function (deps) {
    log.debug("Entering using().");
    log.debug("Leaving using().");
    return new Cls(Object.assign(Cls.defaultDeps(), deps));
  };
  const behind = using({ caughtUp: async function () {
    return false;
  } });
  t.equal(await asked('Example Keys', seeds, behind) + ' ' +
          await asked('Example Keys', 'never' + RUN, behind),
          'STS-HWTOKEN-0027 ', '4b. nor is it free to a node whose directory ' +
          'is behind, while a device nobody has used is');

  const card = [];
  const revoked = await enrollment.revokeEnrolled(
    had.certificate.serialHex, 'superseded', ADMIN, {});
  card.push(await asked('Yubico', had.yubikey) || 'free');
  credentials.removeYubiOtp(ANN);
  card.push(await asked('Yubico', had.yubikey) || 'free');
  t.equal(card.join(' '), SHARED + ' free', '4c. a YubiKey whose ' +
          'certificate is revoked is free once its YubiKey OTP is gone too');
  const his = await had.issue(BEN);
  const mine = tokens.byKey('yubico/' + had.yubikey);
  t.check(revoked.ok && his.ok && mine.holder === BEN && !mine.shared &&
          mine.credentials.length === 1, '4d. AND IS THEN BEN\'S, with ' +
          'nothing of hers on it',
          JSON.stringify([revoked.errors, his.errors, mine]));
  const gone = await tokens.markLost({ key: 'yubico/' + had.yubikey,
    actor: BEN, username: BEN, onlyHolder: BEN, reason: 'stolen',
    via: 'portal' });
  t.equal(gone.ok + ' ' + code(blocks.refusalFor({
    keys: blocks.DeviceBlocks.certificateKeys(
      had.certificate.certificatePem) })), 'true STS-HWTOKEN-0018',
          '4e. AND REPORTED STOLEN, HER FORMER KEY ON IT IS BLOCKED TOO');

  const serial = 'D' + RUN;
  const theirs = await give(DAN, serial);
  const blind = using({ personEntry: function () {
    throw new Error('the directory did not answer');
  } });
  const without = using({ personEntry: function () {
    return null;
  } });
  t.equal([theirs.answer.ok, await asked('Example Keys', serial, blind),
           await asked('Example Keys', serial, without)].join(' '),
          'true ' + SHARED + ' ', '4f. WHETHER ITS HOLDER IS THERE CANNOT BE ' +
          'READ: it is refused; and with nobody there it is free');
  // Each kind reads by name, and answers a failed read as nothing held.
  const noKeys = { loadCredentials: function () {
    return Object.assign({}, credentials, { keysOf: function () {
      return [];
    } });
  } };
  t.equal([await asked('Example Keys', serial, using(noKeys)),
           await asked('Example Keys', serial, using(Object.assign({
             personNamed: function () {
               return null;
             } }, noKeys)))].join(' '), ' ' + SHARED, '4f-ii. A HOLDER WHOSE ' +
          'NAME CANNOT BE LOOKED UP STILL HOLDS IT, where one found with no ' +
          'passkey left does not');
  const cert = new Cls(Cls.defaultDeps());
  const readable = function (ok) {
    log.debug("Entering readable().");
    cert.deps.loadEnrollment = function () {
      return { resolveEntry: function () {
        return { ok: ok };
      }, enrolledOf: function () {
        return [];
      } };
    };
    log.debug("Leaving readable().");
    return cert.retirers.x509.holds({ kind: 'x509', ref: 'ab' }, DAN);
  };
  t.equal([readable(true), readable(false)].join(' '), 'false true',
          '4f-iii. nor is a certificate gone because its entry was not read');
  const Pgp = require('../common/openpgp_keys').OpenPgpKeys;
  const pgp = new Pgp(Pgp.defaultDeps());
  let openpgp = null;
  pgp.person = function () {
    return { fingerprint: 'cd'.repeat(20),
             classicalInfo: { fingerprint: 'AB'.repeat(20) } };
  };
  pgp.installRetirer({ registerRetirer: function (kind, one) {
    openpgp = one;
    return true;
  } });
  t.check(openpgp.holds({ ref: 'ab'.repeat(20) }, DAN) &&
          !openpgp.holds({ ref: 'ef'.repeat(20) }, DAN),
          '4f-iv. a classical OpenPGP key kept beside a new one is held, ' +
          'however its fingerprint was written');
  const deleted = ldap.deletePerson('uid=' + DAN + ',' + ldap.usersDn());
  const next = await give(BEN, serial);
  const row = await rowOf(serial);
  t.check(deleted.ok && next.answer.ok && row.holder === BEN &&
          !row.shared && row.credentials.length === 1,
          '4g. A DELETED PERSON\'S DEVICE GOES TO THE NEXT, with nothing of ' +
          'theirs on it', JSON.stringify([next.answer.errors, row]));
  log.debug("Leaving checkHandOn().");
}

async function checkWho(t, product) {
  log.debug("Entering checkWho().");
  t.log.info('=== 3. who may ===');
  const serial = 'W' + RUN;
  // Shared while it was allowed, as devices were before this release.
  product(false);
  await give(ANN, serial);
  const both = await give(BEN, serial);
  product(true);
  t.check(both.answer.ok, '3a. development lets two people share a device',
          JSON.stringify(both.answer.errors));
  t.equal([code((await give(CAM, serial)).answer),
           (await give(BEN, serial)).answer.ok,
           (await give(ANN, serial)).answer.ok].join(' '),
          SHARED + ' true true', '3b. A DEVICE ALREADY SHARED TAKES NO NEW ' +
          'HOLDER, and still serves the two it has');
  t.check(allow(true).ok, '3c. the default passkey policy allows sharing');
  const third = await give(CAM, serial);
  passkeyPolicy.reset('default');
  t.check(third.answer.ok, '3d. and then a third person registers',
          JSON.stringify(third.answer.errors));

  const other = 'H' + RUN;
  const only = await give(ANN, other);
  t.check(credentials.removeKey(ANN, only.id).ok &&
          !(await rowOf(other)).credentials.length,
          '3e. (Ann takes their one passkey off a device)');
  const handed = await give(BEN, other);
  const row = await rowOf(other);
  t.check(handed.answer.ok && row.holder === BEN && !row.shared,
          '3f. A CLEARED DEVICE CAN BE HANDED ON, and is then Ben\'s',
          JSON.stringify([handed.answer.errors, row]));
  t.equal(code((await give(ANN, other)).answer), SHARED,
          '3g. and no longer Ann\'s to register');
  t.check(!(await tokens.markLost({ key: row.key, actor: ANN, username: ANN,
                                    onlyHolder: ANN, via: 'portal' })).ok,
          '3h. nor to report lost');
  log.debug("Leaving checkWho().");
}

async function checkAtOnce(t) {
  log.debug("Entering checkAtOnce().");
  t.log.info('=== 5. two at once, and what cannot be told ===');
  const bad = [];
  for (let i = 0; i < 10; i += 1) {
    const serial = 'R' + i + RUN;
    const answers = await Promise.all([ANN, BEN, CAM].map(function (name) {
      return give(name, serial);
    }));
    const won = answers.filter(function (one) {
      return one.answer.ok;
    }).length;
    const refused = answers.filter(function (one) {
      return [SHARED, UNTOLD].indexOf(code(one.answer)) >= 0;
    }).length;
    const row = await rowOf(serial);
    if (won !== 1 || refused !== 2 || row.credentials.length !== 1 ||
        row.shared) {
      bad.push(serial + ' ' + won + ' ' + refused);
    }
    // One person may win every round, and a person has a cap on passkeys.
    [ANN, BEN, CAM].forEach(function (name, at) {
      if (answers[at].answer.ok) {
        credentials.removeKey(name, answers[at].id);
      }
    });
  }
  t.check(!bad.length, '5a. OF THREE PEOPLE REGISTERING ONE DEVICE AT ONCE, ' +
          'ONE DOES, ten times of ten', bad.join('; '));
  const serial = 'L' + RUN;
  const lock = await locks.acquire({ kind: 'hardware-token',
    purpose: 'holder', holderKind: 'device', holder: serial });
  const during = await give(ANN, serial);
  await locks.release(lock);
  t.equal(code(during.answer) + ' ' + (await give(ANN, serial)).answer.ok,
          UNTOLD + ' true', '5b. while another registration on it is under ' +
          'way it is refused, and then it works');
  const Cls = tokens.HardwareTokens;
  let ran = 0;
  const act = function () {
    ran += 1;
    return { ok: true };
  };
  const asking = { username: ANN, vendor: 'Example Keys', serial: 'N' + RUN };
  const down = new Cls(Object.assign(Cls.defaultDeps(), {
    loadLock: function () {
      return locks.create({ claims: function () {
        return { claim: async function () {
          return { ok: false, reason: 'store', why: 'down' };
        } };
      }, persistence: function () {
        return {};
      }, now: Date.now });
    } }));
  t.equal(code(await down.underDevice(asking, act)) + ' ' + ran,
          UNTOLD + ' 0', '5c. A STORE THAT CANNOT BE ASKED REFUSES, and ' +
          'nothing is registered');
  let released = 0;
  const thrown = new Cls(Object.assign(Cls.defaultDeps(), {
    loadLock: function () {
      return { acquire: async function () {
        return { ok: true };
      }, release: async function () {
        released += 1;
      } };
    } }));
  let said = '';
  try {
    await thrown.underDevice(asking, function () {
      throw new Error('the door failed');
    });
  } catch (e) {
    said = e.message;
  }
  t.equal(said + ' ' + released, 'the door failed 1',
          '5d. a door that throws gives the device back');
  log.debug("Leaving checkAtOnce().");
}

async function checkSeen(t) {
  log.debug("Entering checkSeen().");
  t.log.info('=== 6. what an administrator sees ===');
  const list = (await tokens.list({ status: 'shared' })).tokens;
  t.check(list.length && list.every(function (one) {
    return one.shared;
  }) && list.some(function (one) {
    return one.serial === 'W' + RUN;
  }) && !list.some(function (one) {
    return one.serial === 'S' + RUN;
  }), '6a. the list of shared devices holds the shared one and no other',
          JSON.stringify(list.map(function (one) {
            return one.serial;
          })));
  const portal = require('../portal/account_tokens');
  const Rows = portal.AccountTokens || portal;
  const own = (await tokens.tokensOf(BEN)).filter(function (one) {
    return one.serial === 'W' + RUN;
  })[0];
  const drawn = JSON.stringify(Rows.row(own));
  t.check(drawn.indexOf('shared') < 0 && drawn.indexOf(ANN) < 0,
          '6b. a person\'s own page says nothing of the others', drawn);
  const page = require('../admin-ui/web_hardware_tokens');
  const Page = page.HardwareTokensPage || page;
  const words = { html: function (key) {
    return key;
  }, text: function (key) {
    return key;
  } };
  const draw = function (row) {
    log.debug("Entering draw().");
    log.debug("Leaving draw().");
    return Page.tokensTable(words, [row], { write: true });
  };
  t.check(/HardwareTokens\.shared/.test(draw(list[0])) &&
          !/HardwareTokens\.shared/.test(draw(await rowOf('S' + RUN))),
          '6c. the console marks it');
  log.debug("Leaving checkSeen().");
}

async function run(t) {
  log.debug("Entering run().");
  counters.reset();
  const asked = mode.refusesSharedHardware;
  const product = function (on) {
    log.debug("Entering product().");
    mode.refusesSharedHardware = function () {
      return on;
    };
    log.debug("Leaving product().");
  };
  try {
    if (!pki.hasRoot()) {
      await pki.start({});
    }
    await pki.ensureScope(realms.currentId());
    PEOPLE.forEach(function (name) {
      ldap.createUser(name, { invent: false, attributes: {
        mail: name + '@shd-' + RUN + '.example.org' } });
    });
    config.setOverride('est.allowedProfiles', 'tls-client,piv-auth');
    config.setOverride('yubiotp.offered', true);
    authnPolicy.save('default', Object.assign({}, authnPolicy.DEFAULTS,
      { hotpSecondFactor: true, yubicoOtpSecondFactor: true }));
    checkPolicy(t, asked);
    product(true);
    const had = await checkDoors(t);
    await checkWho(t, product);
    await checkHandOn(t, had);
    await checkAtOnce(t);
    await checkSeen(t);
  } finally {
    mode.refusesSharedHardware = asked;
    OVERRIDDEN.forEach(function (k) {
      config.clearOverride(k);
    });
    authnPolicy.reset('default');
    passkeyPolicy.reset('default');
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'shared_devices',
  describe: '#3168: in product a hardware device holds one person\'s ' +
            'credentials: every door, who may, two at once, and what an ' +
            'administrator sees',
  run: run
};
