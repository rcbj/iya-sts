// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: hardware_tokens.js
//
// ---------------------------------------------------------------------------
// THE HARDWARE TOKEN REGISTER (#1955 P1), in process.
//
//   1. THE ONE WRITER: a serial from anything but attestation is refused, and
//      so is one with no serial, an unknown credential kind and a person with
//      no entry; an attested one is recorded, and a second credential on the
//      same physical token joins the same record. 1b and 1c (#3146): one
//      device is one record whoever made it and two makers' devices are
//      never one, the same serial under another maker is named and not
//      blocked (#3182), a loss reaches every credential on every record of the
//      device, and two nodes writing one token at once keep both writes.
//   2. THE ATTESTATION WIRING: a passkey written by `credentials.addKey()`
//      whose trusted enterprise attestation named a serial makes a token, one
//      without a serial makes none, and removing the passkey drops it from
//      the record.
//   3. THE LOST-KEY ACT: the token is marked lost, its passkey is removed
//      even when it was the person's only way in, a certificate on it is
//      handed to the x509 retirer, a kind with no retirer is reported as not
//      retired, a second report is refused, and the portal's `onlyHolder`
//      cannot reach another person's token.
//   4. X3: a synthetic PIV evidence row earns `hwk` and `sc` for a
//      certificate sign-in, a lost token earns nothing, the PKINIT inference
//      follows `hardwareTokens.hardwareClaims`, and the KDC's
//      `pkinit-smartcard` indicator becomes `sc`.
//   5. REALM ISOLATION: a token recorded in one realm is unknown to another.
//
// The over-HTTP half — `/admin-api/hardware-tokens` and the account API's
// `/account-api/tokens` — is `tests/protocol/sts_hardware_tokens.js`.
// ---------------------------------------------------------------------------

const audit = require('../common/audit');
const config = require('../common/config');
const realms = require('../common/realms');
const pki = require('../common/pki');
const ldap = require('../ldap/ldap_server');
const credentials = require('../common/credentials');
const tokens = require('../common/hardware_tokens');
const blocks = require('../common/device_blocks');
const errorCodes = require('../common/error_codes');
const krb5Tokens = require('../kerberos/krb5_tokens');
const mechanisms = require('../common/authn_mechanisms');
const gate = require('../common/issuance_gate');
const templates = require('../xacml/xacml_templates');
const rolePep = require('../xacml/xacml_role_pep');
const kit = require('./webauthn_attestation_kit');

const log = require('bunyan').createLogger({ name: 'hardware_tokens',
  level: process.env.LOG_LEVEL || 'info' });

const RUN = Date.now().toString(36);
const ALICE = 'hwt-alice-' + RUN;
const BOB = 'hwt-bob-' + RUN;
const SERIAL = String(10000000 + (Date.now() % 80000000));
const CAROL = 'hwt-carol-' + RUN;
const OVERRIDDEN = ['hardwareTokens.hardwareClaims', 'global.mode'];

function code(answer) {
  log.debug("Entering code().");
  log.debug("Leaving code().");
  return errorCodes.codeOf(answer) || '';
}

// A passkey record as the registration ceremony writes it, its attestation
// the enterprise one #532 reads a serial from.
async function attestedKey(serial) {
  log.debug("Entering attestedKey().");
  const cred = await kit.credential(-7);
  const attestation = { verified: true, trusted: true, format: 'packed',
    type: 'basic', anchor: 'configured', checkedAt: Date.now(),
    conveyance: 'enterprise', model: 'YubiKey 5 NFC',
    aaguid: '2fc0579f-8113-47ea-b116-bb5a8db9202a' };
  if (serial) {
    attestation.deviceSerial = serial;
    attestation.deviceSerialSource = 'yubico-extension';
  }
  log.debug("Leaving attestedKey().");
  return { credentialId: cred.id.toString('base64url'),
           publicKeyJwk: cred.pair.publicKey.export({ format: 'jwk' }),
           signCount: 0, label: 'work key', attachment: 'cross-platform',
           aaguid: attestation.aaguid, transports: ['usb', 'nfc'],
           attestation: attestation };
}

function checkWriter(t) {
  log.debug("Entering checkWriter().");
  t.log.info('=== 1. the one writer ===');
  const base = { username: ALICE, vendor: 'Yubico AB', serial: 'w-' + RUN,
                 credential: { kind: 'fido', ref: 'cred-w-' + RUN } };
  t.equal(code(tokens.recordAttested(Object.assign({}, base, {
    evidence: { source: 'self-declared' } }))), 'STS-HWTOKEN-0001',
          '1a. a serial from anything but attestation is refused');
  t.equal(code(tokens.recordAttested(Object.assign({}, base, {
    serial: '', evidence: { source: 'fido-enterprise-attestation' } }))),
          'STS-HWTOKEN-0002', '1b. no serial is refused');
  t.equal(code(tokens.recordAttested(Object.assign({}, base, {
    credential: { kind: 'telepathy', ref: 'x' },
    evidence: { source: 'fido-enterprise-attestation' } }))),
          'STS-HWTOKEN-0003', '1c. an unknown credential kind is refused');
  t.equal(code(tokens.recordAttested(Object.assign({}, base, {
    username: 'nobody-' + RUN,
    evidence: { source: 'fido-enterprise-attestation' } }))),
          'STS-HWTOKEN-0004', '1d. a person with no entry is refused');
  const made = tokens.recordAttested(Object.assign({}, base, {
    evidence: { source: 'fido-enterprise-attestation' } }));
  t.check(made.ok && made.created && made.token.key === 'yubico/w-' + RUN &&
          made.token.holder === ALICE && made.token.attested,
          '1e. an attested serial is recorded, the vendor read as yubico',
          JSON.stringify(made));
  const again = tokens.recordAttested(Object.assign({}, base, {
    credential: { kind: 'x509', ref: '00:AB:CD' },
    evidence: { source: 'piv-attestation', smartCard: true } }));
  t.check(again.ok && !again.created &&
          again.token.credentials.length === 2 &&
          again.token.credentials[1].ref === 'abcd',
          '1f. a second credential joins the same token, a certificate ' +
          'serial normalised to lower-case hex', JSON.stringify(again));
  log.debug("Leaving checkWriter().");
  return made.token.key;
}

// ONE DEVICE, ONE RECORD, WHATEVER ITS MAKER IS CALLED (#3146).
const AAGUID = '11111111-2222-3333-4444-555555555555';
const OTHER_AAGUID = '66666666-7777-8888-9999-aaaaaaaaaaaa';

// A passkey of another maker's device, its vendor READ FROM AN ATTESTATION
// CERTIFICATE by the function the registration uses.
let anchor = null;
async function makersKey(serial, vendor, aaguid) {
  log.debug("Entering makersKey().");
  const key = await attestedKey(serial);
  Object.assign(key.attestation, { model: 'Example Key',
    aaguid: aaguid || AAGUID, deviceSerialSource: 'subject-serialNumber' });
  if (vendor) {
    anchor = anchor || await kit.root('Makers root');
    const made = await kit.packed(await kit.ceremony({}), anchor, null, null,
                                  { subject: serial, vendor: vendor });
    key.attestation.deviceVendor = pki.attestationVendorName(made.leaf.der);
  }
  log.debug("Leaving makersKey().");
  return key;
}

function seed(name, serial, vendor, through) {
  log.debug("Entering seed().");
  const out = (through || tokens).recordAttested({ username: name,
    vendor: vendor, serial: serial,
    credential: { kind: 'hotp', ref: vendor + '/' + serial + '/1' },
    evidence: { source: 'pskc-import' } });
  log.debug("Leaving seed().");
  return out;
}

// A one-time-code credential's evidence is its holder's: the reference is
// read off the entry of whoever presents the code.
function checkCodeHolder(t) {
  log.debug("Entering checkCodeHolder().");
  const serial = 'OE' + RUN;
  const ref = 'Example Keys/' + serial + '/1';
  const made = seed(ALICE, serial, 'Example Keys');
  const own = tokens.oathEvidence('hotp', ref, ALICE);
  t.check(made.ok && own.hardware === true && !!own.token,
          '1b-ii. an imported token\'s code is evidence of hardware for the ' +
          'person it is assigned to', JSON.stringify([made, own]));
  const others = [BOB, 'hwt-nobody-' + RUN, ''].map(function (name) {
    return tokens.oathEvidence('hotp', ref, name);
  });
  t.check(others.every(function (one) {
    return one.hardware === false && one.token === '';
  }) && tokens.oathEvidence('totp', ref, ALICE).hardware === false,
          '1b-iii. and of nothing for anybody else naming that token, or as ' +
          'another kind of credential', JSON.stringify(others));
  // The credentials module asks for the person whose entry holds the record.
  const credentials = require('../common/credentials');
  const real = new credentials.Credentials(
    credentials.Credentials.defaultDeps());
  const record = { source: 'pskc-import', token: ref };
  t.check(real.oathHardware('hotp', record, ALICE) === true &&
          real.oathHardware('hotp', record, BOB) === false &&
          real.oathHardware('totp', record, ALICE) === false,
          '1b-iv. a code is evidence of hardware when its record is its ' +
          'holder\'s, and not when it is on another entry');
  log.debug("Leaving checkCodeHolder().");
}

async function checkMakers(t) {
  log.debug("Entering checkMakers().");
  t.log.info('=== 1b. one device is one record, whoever made it ===');
  const H = tokens.HardwareTokens;
  t.check(H.makerOf('Example Keys Co., Ltd.') === 'example-keys' &&
          H.makerOf('iana.Example Keys') === 'example-keys' &&
          H.makerOf('example-keys-co-ltd') === 'example-keys' &&
          H.makerOf('Yubico AB') === 'yubico' &&
          H.makerOf('Other Example') === 'other-example' &&
          H.makerOf('unknown') === '' && H.makerOf('aaguid:01') === '',
          '1g. a maker\'s legal, registered and short names compare equal, ' +
          'and a model or no name is no maker');
  const alike = ['Token', 'Token Co', 'Token AG', 'Token Technologies AG',
                 'Token Technology Inc.', 'Token Systems Inc.'];
  t.equal(alike.map(function (one) {
    return H.makerOf(one);
  }).filter(function (one, i, all) {
    return all.indexOf(one) === i;
  }).length, alike.length, '1g-ii. SEVERAL COMPANIES WITH ONE FIRST WORD ' +
          'ARE NOT ONE MAKER');
  // The seed file first, then the passkey; and the other way round.
  const s1 = 'mk1-' + RUN;
  const first = seed(CAROL, s1, 'Example Keys');
  const joined = tokens.noteFidoKey(CAROL,
    await makersKey(s1, 'Example Keys Co., Ltd.'));
  t.check(first.ok && joined.ok && !joined.created &&
          joined.token.key === 'example-keys/' + s1 &&
          joined.token.credentials.length === 2,
          '1h. a passkey joins the record its device\'s seed file made, ' +
          'which keeps its key', JSON.stringify(joined));
  const s2 = 'mk2-' + RUN;
  const made = tokens.noteFidoKey(CAROL,
    await makersKey(s2, 'Example Keys Co., Ltd.'));
  const after = seed(CAROL, s2, 'iana.Example Keys');
  t.check(made.created && !after.created &&
          made.token.key === after.token.key &&
          made.token.key.indexOf('aaguid:') < 0 &&
          after.token.credentials.length === 2,
          '1i. and a seed file joins the record a passkey made',
          JSON.stringify(after));
  // A record from before the maker was recorded, found by its model.
  const s3 = 'mk3-' + RUN;
  const old = tokens.noteFidoKey(CAROL, await makersKey(s3, ''));
  const newer = tokens.noteFidoKey(CAROL,
    await makersKey(s3, 'Example Keys Inc.'));
  t.check(old.token.key === 'aaguid:' + AAGUID + '/' + s3 &&
          !newer.created && newer.token.key === old.token.key,
          '1j. a record filed under a model is found by that model',
          JSON.stringify(newer));
  // The serial alone joins nothing, and nor does the all-zero AAGUID.
  const other = seed(CAROL, s1, 'Somebody Else');
  const s4 = 'mk4-' + RUN;
  const zero = '00000000-0000-0000-0000-000000000000';
  tokens.noteFidoKey(CAROL, await makersKey(s4, 'Example Keys', zero));
  const zeroOther = tokens.noteFidoKey(CAROL,
    await makersKey(s4, 'Somebody Else', zero));
  t.check(other.created && other.token.key === 'somebody-else/' + s1 &&
          zeroOther.created,
          '1k. another maker\'s device with the same serial is another ' +
          'device', JSON.stringify([other, zeroOther]));
  // Alice's seed and Bob's passkey: two makers whose names begin alike.
  const s5 = 'mk5-' + RUN;
  seed(ALICE, s5, 'Token');
  const bobs = tokens.noteFidoKey(BOB,
    await makersKey(s5, 'Token Technologies AG'));
  t.check(bobs.created && !(await tokens.tokensOf(BOB)).some(function (one) {
    return one.key === 'token/' + s5;
  }), '1l. ONE PERSON\'S KEY DOES NOT JOIN ANOTHER\'S TOKEN of a maker ' +
          'whose name begins alike', JSON.stringify(bobs));
  // The model is the authenticator's word, and does not overrule the names.
  const s6 = 'mk6-' + RUN;
  tokens.noteFidoKey(CAROL, await makersKey(s6, 'Example Keys'));
  const liar = tokens.noteFidoKey(CAROL, await makersKey(s6, 'Somebody Else'));
  const model = tokens.noteFidoKey(CAROL,
    await makersKey(s6, 'Example Keys', OTHER_AAGUID));
  t.check(liar.created, '1m. a model alone does not join two makers\' ' +
          'devices', JSON.stringify(liar));
  t.check(!model.created, '1n. and one maker and serial is one record',
          JSON.stringify(model));
  t.check(!H.oneDevice({ vendor: 'example-keys', models: [AAGUID] },
            { vendor: 'example-keys-inc', models: [OTHER_AAGUID] }) &&
          H.oneDevice({ vendor: 'example', models: [AAGUID] },
            { vendor: 'example-technologies', models: [AAGUID] }),
          '1o. two models are two devices, and names that agree in part ' +
          'join on the model');
  await checkSameSerial(t);
  log.debug("Leaving checkMakers().");
}

// 1d. THE SAME SERIAL UNDER ANOTHER MAKER (#3182) is named, not blocked.
async function checkSameSerial(t) {
  log.debug("Entering checkSameSerial().");
  const serial = 'mk7-' + RUN;
  const one = seed(CAROL, serial, 'Example Keys').token.key;
  const other = seed(BOB, serial, 'Somebody Else').token.key;
  const lone = seed(CAROL, 'mk8-' + RUN, 'Example Keys').token.key;
  const rowOf = async function (key) {
    log.debug("Entering rowOf().");
    log.debug("Leaving rowOf().");
    return (await tokens.list({ q: serial, limit: 50 })).tokens.filter(
      function (r) {
        return r.key === key;
      })[0];
  };
  const report = function (key, name) {
    log.debug("Entering report().");
    log.debug("Leaving report().");
    return tokens.markLost(Object.assign({ key: key, reason: 'lost',
      actor: name || 'admin', username: name || '',
      via: name ? 'portal' : 'api' }, name ? { onlyHolder: name } : {}));
  };
  t.equal(JSON.stringify((await rowOf(one)).sameSerial), '[]',
          '1d-1. a token in use is drawn with no warning');
  const said = await report(one, CAROL);
  t.check(said.ok && JSON.stringify(said).indexOf(other) < 0 &&
          !said.token.sameSerial.length, '1d-2. A PERSON REPORTING THEIR OWN ' +
          'IS NOT TOLD that somebody else holds one of that serial',
          JSON.stringify(said));
  t.equal((await rowOf(one)).sameSerial.join(), other, '1d-3. AN ' +
          'ADMINISTRATOR IS: the list names it on the lost one');
  const audited = audit.list({}).filter(function (row) {
    return row.action === 'hardware-token.lost' &&
      (row.detail || {}).key === one;
  })[0];
  t.equal(String(((audited || {}).detail || {}).sameSerial || ''), other,
          '1d-4. and so does the report\'s audit row');
  const left = await rowOf(other);
  t.check(left.status === 'active' && !left.blocked, '1d-5. it stays in use',
          JSON.stringify(left));
  seed(CAROL, serial, 'Third Maker');
  const third = 'third-maker/' + serial;
  const both = await report(third, CAROL);
  t.check(both.ok && !both.token.sameSerial.length, '1d-6. nor is a person ' +
          'told of one of theirs already reported',
          JSON.stringify(both.token));
  seed(BOB, serial, 'Fourth Maker');
  const own = await report(other, BOB);
  t.equal(own.token.sameSerial.join(), 'fourth-maker/' + serial,
          '1d-7. A PERSON IS TOLD OF ANOTHER OF THEIR OWN');
  await report('fourth-maker/' + serial);
  t.equal((await rowOf(one)).sameSerial.length, 0,
          '1d-8. and nothing is named once every one is reported');
  t.check(!(await report(lone)).token.sameSerial.length,
          '1d-9. nor for a serial on one record');
  const page = require('../admin-ui/web_hardware_tokens');
  const Page = page.HardwareTokensPage || page;
  const words = { html: function (key, values) {
    return key + JSON.stringify(values || {});
  }, text: String };
  t.check(Page.tokensTable(words, [Object.assign({}, left, {
    sameSerial: [other] })], { write: true }).indexOf(
    'sameSerial{"keys":"' + other + '"}') > 0 &&
    Page.tokensTable(words, [left], { write: true })
      .indexOf('sameSerial') < 0, '1d-10. the console draws it');
  t.check(['more', 'unchecked'].every(function (check) {
    return Page.tokensTable(words, [Object.assign({}, left, {
      sameSerialCheck: check })], { write: true }).indexOf(
      check === 'more' ? 'sameSerialMore' : 'sameSerialUnchecked') > 0;
  }), '1d-11. and what the warning leaves out');
  await checkSameSerialReads(t, report);
  log.debug("Leaving checkSameSerial().");
}

// 1d, from the review of #3198: which records count, and what it costs.
async function checkSameSerialReads(t, report) {
  log.debug("Entering checkSameSerialReads().");
  const freed = 'mk9-' + RUN;
  seed(CAROL, freed, 'Example Keys');
  const back = seed(BOB, freed, 'Somebody Else').token.key;
  await report(back);
  const unblocked = await tokens.unblock({ key: back, actor: 'admin',
    reason: 'found', via: 'api' });
  const lost = await report('example-keys/' + freed);
  t.check(unblocked.ok && lost.token.sameSerial.join() === back,
          '1d-12. ONE THAT WAS UNBLOCKED IS IN USE, and is named',
          JSON.stringify([unblocked.errors, lost.token]));

  // The device's second record, filed by another node after the report.
  const twice = 'mk10-' + RUN;
  const named = seed(CAROL, twice, 'Example Keys').token.key;
  const theirs = seed(BOB, twice, 'Somebody Else').token.key;
  await report(named);
  realms.handleFor('hardware_tokens.register').restore('default',
    'example-keys-inc/' + twice, { vendor: 'example-keys-inc',
      serial: twice, holder: 'nobody', evidence: [], credentials: [],
      status: 'active', lost: null,
      registeredAt: '2026-10-01T10:00:00.000Z' });
  const again = await report(named);
  t.check(again.ok && again.token.key === named &&
          again.token.sameSerial.join() === theirs, '1d-13. reported again ' +
          'for the device\'s other record, the answer still names it',
          JSON.stringify(again));

  // One number on every unit.
  const many = 'mk11-' + RUN;
  for (let i = 0; i < 22; i += 1) {
    seed(i ? BOB : CAROL, many, 'Maker ' + String.fromCharCode(65 + i) + 'x');
  }
  const own = await report('maker-ax/' + many, CAROL);
  t.check(own.ok && !own.token.sameSerial.length &&
          own.token.sameSerialCheck === '', '1d-14. A PERSON IS NOT TOLD ' +
          'THERE ARE MORE when none is theirs', JSON.stringify(own.token));
  const some = (await tokens.list({ q: many, status: 'lost' })).tokens[0];
  t.check(some.sameSerialCheck === 'more' && some.sameSerial.length > 0 &&
          some.sameSerial.length <= 20, '1d-15. A NUMBER ON MANY RECORDS ' +
          'is read in part, and the row says so',
          some.sameSerialCheck + ' ' + some.sameSerial.length);

  const Cls = tokens.HardwareTokens;
  const down = new Cls(Cls.defaultDeps());
  down.filedUnder = async function () {
    throw new Error('the store did not answer');
  };
  const told = (await down.list({ q: many, status: 'lost' })).tokens[0];
  t.equal(told.sameSerialCheck, 'unchecked', '1d-16. AND THAT IT COULD NOT ' +
          'BE CHECKED, where the store cannot be asked');
  const counted = new Cls(Cls.defaultDeps());
  const asked = [];
  let now = 0;
  let most = 0;
  counted.filedUnder = async function (index, limit) {
    asked.push(limit);
    now += 1;
    most = Math.max(most, now);
    await new Promise(setImmediate);
    now -= 1;
    return [];
  };
  for (let i = 0; i < 9; i += 1) {
    await report(seed(CAROL, 'mk12-' + i + RUN, 'Example Keys').token.key);
  }
  const drawn = (await counted.list({ status: 'lost', limit: 50 })).tokens
    .filter(function (r) {
      return r.blocked && r.serial;
    }).length;
  // Twice for a number with letters in it, small and capital, until the pass
  // over an earlier release's records is made (#3195).
  t.check(drawn >= 9 && asked.length === drawn * 2 && most === 4 &&
          asked.every(function (limit) {
            return limit === 21;
          }), '1d-17. a page asks two small questions a blocked row, four at ' +
          'a time', [drawn, asked.length, most, asked[0]].join(' '));
  log.debug("Leaving checkSameSerialReads().");
}

// 1c. A LOSS REPORT REACHES EVERY CREDENTIAL ON THE DEVICE (#3146), and two
// nodes writing one token at once lose nothing.
async function checkTogether(t) {
  log.debug("Entering checkTogether().");
  t.log.info('=== 1c. one device, two writers, one report ===');
  const Cls = tokens.HardwareTokens;
  const make = function () {
    log.debug("Entering make().");
    const gone = [];
    const own = new Cls(Cls.defaultDeps());
    own.registerRetirer('hotp', { label: 'HOTP secret',
      retire: function (token, credential) {
        gone.push(credential.ref);
        return { ok: true };
      } });
    log.debug("Leaving make().");
    return { own: own, gone: gone };
  };
  // A joined record: the ticket's own defect.
  const s1 = 'tg1-' + RUN;
  const key = await makersKey(s1, 'Example Keys Co., Ltd.');
  seed(CAROL, s1, 'Example Keys');
  t.check(credentials.addKey(CAROL, key).ok, 'precondition: the passkey is ' +
          'written');
  const a = make();
  const done = await a.own.markLost({ key: 'example-keys/' + s1,
                                      actor: 'admin-' + RUN, via: 'api' });
  t.check(done.ok && a.gone.length === 1 &&
          !credentials.keysOf(CAROL).some(function (one) {
            return one.credentialId === key.credentialId;
          }), '1p. REPORTED LOST, BOTH ITS PASSKEY AND ITS SEED ARE RETIRED',
          JSON.stringify([done.retired, done.notRetired]));

  // Two nodes registering one device at once: neither sees the other's
  // record, so there are two. A node whose lookup finds nothing.
  const blind = new Cls(Cls.defaultDeps());
  blind.sameDevice = function () {
    return null;
  };
  const s2 = 'tg2-' + RUN;
  seed(CAROL, s2, 'Example Keys');
  seed(CAROL, s2, 'Example Keys Inc.', blind);
  t.check(!!tokens.byKey('example-keys/' + s2) &&
          !!tokens.byKey('example-keys-inc/' + s2), 'precondition: one ' +
          'device on two records');
  const b = make();
  const both = await b.own.markLost({ key: 'example-keys/' + s2,
                                      actor: CAROL, via: 'portal',
                                      onlyHolder: CAROL });
  t.check(both.ok && b.gone.length === 2 && both.retired.length === 2 &&
          tokens.byKey('example-keys-inc/' + s2).status === 'lost',
          '1q. A DEVICE ON TWO RECORDS IS REPORTED LOST ON BOTH',
          JSON.stringify([both, b.gone]));
  t.equal(both.token.sameSerial.length, 0, '1q-ii. and neither is named as ' +
          'another maker\'s (#3182)');
  t.equal(code(await b.own.markLost({ key: 'example-keys/' + s2,
                                      actor: CAROL })), 'STS-HWTOKEN-0006',
          '1r. and a second report is refused as before');
  const s3 = 'tg3-' + RUN;
  seed(CAROL, s3, 'Example Keys');
  seed(BOB, s3, 'Example Keys Inc.', blind);
  const c = make();
  const told = await c.own.markLost({ key: 'example-keys/' + s3,
                                      actor: CAROL, via: 'portal',
                                      onlyHolder: CAROL });
  t.check(c.gone.length === 2 &&
          tokens.byKey('example-keys-inc/' + s3).status === 'lost' &&
          told.retired.length === 1, '1s. a report retires what somebody ' +
          'else has on the device\'s other record, and does not name it to ' +
          'the reporter (#3147)', JSON.stringify([c.gone, told.retired]));
  const freed = await c.own.unblock({ key: 'example-keys/' + s3,
                                      actor: 'admin-' + RUN,
                                      reason: 'found in the office' });
  t.check(freed.ok && seed(CAROL, s3, 'Example Keys').ok &&
          seed(BOB, s3, 'Example Keys Inc.').ok &&
          !tokens.byKey('example-keys-inc/' + s3).blocked,
          '1s-ii. AND ONE UNBLOCK FREES THE DEVICE UNDER EVERY RECORD',
          JSON.stringify(freed));

  // Two nodes writing ONE record: what the store's merge makes of them.
  const handle = realms.handleFor('hardware_tokens.register');
  const merge = handle.mergeRow;
  const at = function (n) {
    return new Date(1760000000000 + n * 1000).toISOString();
  };
  const cred = function (ref, n) {
    return { kind: 'fido', ref: ref, holder: 'u1', addedAt: at(n),
             evidence: { source: 'fido-enterprise-attestation' } };
  };
  const base = { vendor: 'example-keys', serial: 's', holder: 'u1',
    model: '', firmware: '', formFactor: '', credentials: [cred('a', 0)],
    evidence: [{ source: 'pskc-import', at: at(0) }], status: 'active',
    lost: null, previousLoss: null, registeredAt: at(0), updatedAt: at(0),
    rev: 1 };
  const copy = function (row, more) {
    return Object.assign(JSON.parse(JSON.stringify(row)), more || {});
  };
  const same = function (x, y) {
    return JSON.stringify(Object.keys(x).sort().map(function (k) {
      return [k, x[k]];
    })) === JSON.stringify(Object.keys(y).sort().map(function (k) {
      return [k, y[k]];
    }));
  };
  const refs = function (row) {
    return row.credentials.map(function (one) {
      return one.ref;
    }).join(',');
  };
  const nodeA = copy(base, { rev: 2, updatedAt: at(1),
    credentials: [cred('a', 0), cred('b', 1)] });
  const nodeB = copy(base, { rev: 2, updatedAt: at(2),
    credentials: [cred('a', 0), cred('c', 2)] });
  const ab = merge(copy(nodeA), copy(nodeB));
  const ba = merge(copy(nodeB), copy(nodeA));
  t.check(refs(ab) === 'a,b,c' && same(ab, ba) &&
          ab.entrySync === 'pending', '1t. TWO NODES ADDING A CREDENTIAL TO ' +
          'ONE TOKEN KEEP BOTH, whichever is saved first, and their ' +
          'entries are written again', JSON.stringify([ab, ba]));
  t.check(same(merge(copy(ab), copy(ab)), ab) &&
          same(merge(copy(ab), copy(nodeA)), ab) &&
          same(merge(copy(nodeB), copy(ab)), ab),
          '1u. merging the answer again changes nothing');
  const removed = copy(ab, { rev: 3, credentials: [cred('a', 0),
    cred('c', 2)], removed: [{ kind: 'fido', ref: 'b', at: at(3) }] });
  t.equal(refs(merge(copy(removed), copy(ab))), 'a,c',
          '1v. a credential removed on one node is not brought back');
  t.equal(refs(merge(copy(removed, { rev: 4, credentials:
    removed.credentials.concat([cred('b', 4)]) }), copy(removed))), 'a,c,b',
          '1w. and one registered again after that is kept');
  const lost = copy(base, { rev: 2, status: 'lost',
                            lost: { at: at(5), retired: [] } });
  const racing = merge(copy(nodeA), copy(lost));
  t.check(racing.status === 'lost' && same(racing,
            merge(copy(lost), copy(nodeA))),
          '1x. a loss reported while a credential is added stands',
          JSON.stringify(racing));
  t.check(Cls.unsettled(racing).some(function (one) {
    return one.ref === 'b';
  }), '1x-ii. and that credential is known to be still live',
          JSON.stringify(racing.lost));
  const again = copy(lost, { rev: 3, status: 'active', lost: null,
    previousLoss: lost.lost, credentials: [cred('d', 6)],
    removed: [{ kind: 'fido', ref: 'a', at: at(6) }] });
  const back = merge(copy(again), copy(lost));
  t.check(back.status === 'active' && refs(back) === 'd',
          '1y. and a device registered again after a loss is in use, with ' +
          'none of its old credentials', JSON.stringify(back));
  // A report that stopped half way, and a retirement that failed.
  const s5 = 'tg5-' + RUN;
  seed(CAROL, s5, 'Example Keys');
  const stopped = new Cls(Cls.defaultDeps());
  stopped.noteLossRecoveries = function () {
    throw new Error('stopped');
  };
  await stopped.markLost({ key: 'example-keys/' + s5, actor: 'admin-' + RUN,
                           via: 'admin' }).catch(function (e) {
    log.debug('Caught in checkTogether(): ' + ((e && e.message) || e));
  });
  const half = tokens.byKey('example-keys/' + s5);
  // The device released as an unblock does, with its loss left unfinished
  // (#3147): an unblock finishes it first, `device_blocks.js` 3e.
  const free = function (serial) {
    log.debug("Entering free().");
    const key = 'example-keys/' + serial;
    const row = handle.read(realms.currentId(), key).value;
    stopped.put(key, copy(row, { lost: Object.assign({}, row.lost,
      { released: { at: new Date().toISOString(), by: 'admin', via: 'test',
                    reason: 'found in the office' } }) }), row);
    blocks.release('example-keys', serial);
    log.debug("Leaving free().");
    return serial;
  };
  const evidence = function (ref) {
    log.debug("Entering evidence().");
    log.debug("Leaving evidence().");
    return tokens.evidenceFor('hotp', ref).token !== '';
  };
  const first = 'Example Keys/' + s5 + '/1';
  const anew = seed(CAROL, free(s5), 'Example Keys Inc.');
  const row5 = function () {
    log.debug("Entering row5().");
    log.debug("Leaving row5().");
    return handle.read(realms.currentId(), 'example-keys/' + s5).value;
  };
  t.check(half.status === 'lost' && anew.ok &&
          refs(row5()).split(',').length === 2 && !evidence(first) &&
          evidence('Example Keys Inc./' + s5 + '/1'),
          '1y-ii. A DEVICE REGISTERED AGAIN KEEPS WHAT ITS LOSS NEVER ' +
          'RETIRED, as evidence of nothing', JSON.stringify(
            [half, row5()]));
  const later = function (made) {
    log.debug("Entering later().");
    made.own.deps.now = function () {
      return Date.now() + 600000;
    };
    log.debug("Leaving later().");
    return made;
  };
  const e5 = later(make());
  await e5.own.syncEntries();
  t.check(e5.gone.filter(function (one) {
    return one.indexOf(s5) >= 0;
  }).join(',') === first && row5().status === 'active' &&
          refs(row5()) === 'Example Keys Inc./' + s5 + '/1',
          '1y-iii. THE ENTRIES JOB THEN RETIRES IT, and nothing registered ' +
          'since', JSON.stringify([e5.gone, row5()]));

  // A retirement that failed, by a report and after registering again.
  const s6 = 'tg6-' + RUN;
  seed(CAROL, s6, 'Example Keys');
  const e6 = make();
  let works = false;
  const tried6 = [];
  e6.own.registerRetirer('hotp', { label: 'HOTP secret',
    retire: function (token, credential) {
      tried6.push(credential.ref);
      return works ? { ok: true } : { ok: false, why: 'not now' };
    } });
  const report6 = function () {
    log.debug("Entering report6().");
    log.debug("Leaving report6().");
    return e6.own.markLost({ key: 'example-keys/' + s6,
                             actor: 'admin-' + RUN, via: 'admin' });
  };
  const failed6 = await report6();
  const other6 = seed(CAROL, free(s6), 'Example Keys Inc.');
  const old6 = 'Example Keys/' + s6 + '/1';
  works = true;
  tried6.length = 0;
  const kept6 = !evidence(old6);
  const second6 = await report6();
  t.check(failed6.notRetired.length === 1 && other6.ok && kept6 &&
          second6.retired.length === 2 && tried6.indexOf(old6) >= 0,
          '1y-iv. A CREDENTIAL WHOSE RETIREMENT FAILED stays on the device ' +
          'registered again, and the next report retires it',
          JSON.stringify([failed6, second6]));
  works = false;
  const s7 = 'tg7-' + RUN;
  seed(CAROL, s7, 'Example Keys');
  const report7 = function () {
    log.debug("Entering report7().");
    log.debug("Leaving report7().");
    return e6.own.markLost({ key: 'example-keys/' + s7,
                             actor: 'admin-' + RUN, via: 'admin' });
  };
  await report7();
  works = true;
  const retried = await report7();
  t.check(retried.ok && retried.retired.length === 1,
          '1y-v. and a second report tries again what failed',
          JSON.stringify(retried));

  // R2 of the #3152 review: the job never reports a loss itself.
  const s8 = 'tg8-' + RUN;
  const s9 = 'tg9-' + RUN;
  for (const serial of [s8, s9]) {
    seed(CAROL, serial, 'Example Keys');
    await stopped.markLost({ key: 'example-keys/' + serial, actor: 'x',
                             via: 'admin' }).catch(function (e) {
      log.debug('Caught in checkTogether(): ' + ((e && e.message) || e));
    });
  }
  const lossOf8 = handle.read(realms.currentId(), 'example-keys/' + s8)
    .value.lost.at;
  const e8 = later(make());
  let renewed = '';
  e8.own.registerRetirer('hotp', { label: 'HOTP secret',
    retire: function (token, credential) {
      e8.gone.push(credential.ref);
      if (!renewed && [s8, s9].indexOf(token.serial) >= 0) {
        renewed = token.serial === s8 ? s9 : s8;
        seed(BOB, free(renewed), 'Example Keys Inc.');
      }
      return { ok: true };
    } });
  await e8.own.syncEntries();
  const bobs = 'Example Keys Inc./' + renewed + '/1';
  const row8 = handle.read(realms.currentId(), 'example-keys/' + renewed)
    .value;
  t.check(renewed && row8.status === 'active' && refs(row8) === bobs &&
          e8.gone.indexOf(bobs) < 0 && evidence(bobs),
          '1y-vi. A DEVICE REGISTERED AGAIN WHILE THE JOB IS ON ANOTHER ROW ' +
          'keeps its new credentials and is not reported lost',
          JSON.stringify([e8.gone, row8]));
  const s11 = 'tg11-' + RUN;
  seed(CAROL, s11, 'Example Keys');
  await stopped.markLost({ key: 'example-keys/' + s11, actor: 'x',
                           via: 'admin' }).catch(function (e) {
    log.debug('Caught in checkTogether(): ' + ((e && e.message) || e));
  });
  seed(BOB, free(s8), 'Example Keys Inc.');
  e8.gone.length = 0;
  const direct = await e8.own.markRecordLost({ key: 'example-keys/' + s8,
    actor: 'x', via: 'admin' }, { finishing: lossOf8 });
  const wrong = await e8.own.markRecordLost({ key: 'example-keys/' + s11,
    actor: 'x', via: 'admin' }, { finishing: '2020-01-01T00:00:00.000Z' });
  t.check(!direct.ok && !wrong.ok && !e8.gone.length &&
          tokens.byKey('example-keys/' + s8).status === 'active',
          '1y-vii. asked to finish a loss with nothing left, or another ' +
          'one, it does nothing', JSON.stringify([direct, wrong]));

  // R5: registered again while the report itself is running.
  const s10 = 'tg10-' + RUN;
  seed(CAROL, s10, 'Example Keys');
  const e10 = make();
  e10.own.registerRetirer('hotp', { label: 'HOTP secret',
    retire: function () {
      seed(BOB, free(s10), 'Example Keys Inc.');
      return { ok: true };
    } });
  await e10.own.markLost({ key: 'example-keys/' + s10,
                           actor: 'admin-' + RUN, via: 'admin' });
  const row10 = handle.read(realms.currentId(), 'example-keys/' + s10).value;
  t.check(row10.status === 'active' &&
          refs(row10) === 'Example Keys Inc./' + s10 + '/1' &&
          row10.previousLoss.retired.length === 1 &&
          row10.previousLoss.retired[0].ok === true,
          '1y-viii. REGISTERED AGAIN WHILE THE REPORT RUNS, the device has ' +
          'the outcome on its previous loss and only the new credential',
          JSON.stringify(row10));
  // And a copy that still lists the retired one does not put it back.
  const stale10 = copy(row10, { rev: row10.rev + 5, status: 'active',
    lost: null, previousLoss: null, registeredAt: at(0), holder: 'u9',
    removed: [], credentials: [Object.assign(cred('late', 1),
      { kind: 'hotp', sinceLoss: '' }), Object.assign(cred('x', 1),
      { kind: 'hotp', ref: 'Example Keys/' + s10 + '/1', sinceLoss: '' })] });
  const met = merge(copy(row10, {}), stale10);
  t.check(refs(met).indexOf('Example Keys/' + s10 + '/1') < 0 &&
          met.holder === row10.holder &&
          Cls.unsettled(met).map(function (one) {
            return one.ref;
          }).join(',') === 'late', '1y-ix. a copy that had not heard neither ' +
          'puts the retired one back nor takes the device\'s holder; what it ' +
          'added is still to be retired', JSON.stringify(met));
  // The removals are written by the register itself.
  const s4 = 'tg4-' + RUN;
  const mine = await makersKey(s4, 'Example Keys');
  tokens.noteFidoKey(CAROL, mine);
  tokens.forgetCredential('fido', mine.credentialId);
  const stored = (handle.read(realms.currentId(),
                              'example-keys/' + s4) || {}).value || {};
  t.check((stored.removed || []).some(function (one) {
    return one.ref === mine.credentialId;
  }) && !stored.credentials.length,
          '1z. a credential dropped from a record is noted as removed',
          JSON.stringify(stored));
  log.debug("Leaving checkTogether().");
}

async function checkWiring(t) {
  log.debug("Entering checkWiring().");
  t.log.info('=== 2. the attestation wiring ===');
  const key = await attestedKey(SERIAL);
  const stored = credentials.addKey(ALICE, key);
  t.check(stored && stored.ok !== false, 'precondition: the passkey is ' +
          'written', JSON.stringify(stored));
  const token = tokens.byKey('yubico/' + SERIAL);
  t.check(!!token && token.holder === ALICE && token.model ===
          'YubiKey 5 NFC' && token.credentials.some(function (c) {
            return c.kind === 'fido' && c.ref === key.credentialId &&
                   c.source === 'fido-enterprise-attestation';
          }), '2a. an enterprise-attested passkey naming a serial makes a ' +
          'token', JSON.stringify(token));
  const plain = await attestedKey('');
  credentials.addKey(ALICE, plain);
  t.check(!tokens.evidenceFor('fido', plain.credentialId).token,
          '2b. a passkey whose attestation names no serial makes none');
  const mine = await tokens.tokensOf(ALICE);
  t.check(mine.some(function (one) {
    return one.key === 'yubico/' + SERIAL;
  }), '2c. the person\'s tokens are found through the holder index',
          JSON.stringify(mine.map(function (one) { return one.key; })));
  const removed = credentials.removeKey(ALICE, plain.credentialId);
  t.check(removed.ok, 'precondition: a passkey can be removed',
          JSON.stringify(removed));
  // A key on a token, removed by the ordinary door: the token drops it.
  const second = await attestedKey(SERIAL);
  credentials.addKey(ALICE, second);
  credentials.removeKey(ALICE, second.credentialId);
  t.check(!tokens.byKey('yubico/' + SERIAL).credentials.some(function (c) {
    return c.ref === second.credentialId;
  }), '2d. a passkey removed by another door leaves the token\'s record');
  log.debug("Leaving checkWiring().");
  return key;
}

async function checkLost(t, key) {
  log.debug("Entering checkLost().");
  t.log.info('=== 3. the lost-key act ===');
  const tokenKey = 'yubico/' + SERIAL;
  // A certificate and a kind with no retirer on the same token.
  tokens.recordAttested({ username: ALICE, vendor: 'yubico', serial: SERIAL,
    credential: { kind: 'x509', ref: 'beef01' },
    evidence: { source: 'piv-attestation' } });
  tokens.recordAttested({ username: ALICE, vendor: 'yubico', serial: SERIAL,
    credential: { kind: 'openpgp', ref: 'pgp-' + RUN },
    evidence: { source: 'vendor-import' } });
  const revoked = [];
  const Cls = tokens.HardwareTokens;
  const own = new Cls(Object.assign(Cls.defaultDeps(), {
    loadEnrollment: function () {
      return { revokeEnrolled: function (serial, reason) {
        revoked.push(serial + ':' + reason);
        return Promise.resolve({ ok: true });
      } };
    }
  }));
  t.equal(code(await own.markLost({ key: tokenKey, actor: BOB, via: 'portal',
                                    onlyHolder: BOB })),
          'STS-HWTOKEN-0005', '3a. the portal cannot reach another ' +
          'person\'s token');
  const before = credentials.keysOf(ALICE).length;
  const done = await own.markLost({ key: tokenKey, actor: 'admin-' + RUN,
                                    via: 'api', initiatingEntity: 'admin' });
  t.check(done.ok && done.token.status === 'lost',
          '3b. the token is marked lost', JSON.stringify(done));
  t.check(!credentials.keysOf(ALICE).some(function (k) {
    return k.credentialId === key.credentialId;
  }) && credentials.keysOf(ALICE).length === before - 1,
          '3c. its passkey is removed, though it was the person\'s only ' +
          'way in', String(credentials.keysOf(ALICE).length));
  t.check(revoked.length === 1 && revoked[0] === 'beef01:keyCompromise',
          '3d. its certificate is handed to the x509 retirer for ' +
          'keyCompromise', JSON.stringify(revoked));
  t.check((done.notRetired || []).some(function (r) {
    return r.kind === 'openpgp' && r.errorCode === 'STS-HWTOKEN-0009';
  }), '3e. a kind with no retirer is reported as NOT retired',
          JSON.stringify(done.notRetired));
  t.equal(code(await own.markLost({ key: tokenKey, actor: 'admin-' + RUN })),
          'STS-HWTOKEN-0006', '3f. a second report is refused');
  t.check(!own.registerRetirer('telepathy', { label: 'x',
                                              retire: function () {} }) &&
          !own.registerRetirer('hotp', { retire: function () {} }) &&
          own.registerRetirer('hotp', { label: 'HOTP secret',
                                        retire: function () {
                                          return { ok: true };
                                        } }),
          '3g. a retirer is validated whole at installation');
  log.debug("Leaving checkLost().");
}

function checkClaims(t, writerKey) {
  log.debug("Entering checkClaims().");
  t.log.info('=== 4. evidence-based hwk and sc ===');
  t.equal(tokens.certificateAmr('ABCD').join(','), 'hwk,sc',
          '4a. a certificate a PIV evidence row covers, on a card, earns ' +
          'hwk and sc');
  t.equal(tokens.certificateAmr('beef01').join(','), 'swk',
          '4b. a certificate on a LOST token earns swk');
  t.equal(tokens.certificateAmr('0123456789').join(','), 'swk',
          '4c. a certificate with no evidence earns swk, as before');
  t.check(tokens.inferenceAllowed(), '4d. the PKINIT inference stands by ' +
          'default (hardwareTokens.hardwareClaims inference)');
  config.setOverride('hardwareTokens.hardwareClaims', 'evidence');
  t.check(!tokens.inferenceAllowed(), '4e. and not under evidence');
  config.clearOverride('hardwareTokens.hardwareClaims');
  const f = krb5Tokens.factorsFor(['hw-authent'],
    ['pkinit', 'pkinit-hardware', 'pkinit-smartcard'], true);
  const g = krb5Tokens.factorsFor(['hw-authent'],
    ['pkinit', 'pkinit-hardware'], true);
  t.check(f.amr.indexOf('sc') >= 0 && f.amr.indexOf('hwk') >= 0 &&
          g.amr.indexOf('sc') < 0,
          '4f. the KDC\'s pkinit-smartcard indicator becomes sc, and only ' +
          'it', JSON.stringify([f.amr, g.amr]));
  t.check(!!writerKey, 'precondition: the writer\'s token exists');
  log.debug("Leaving checkClaims().");
}

// 6. X4: what an authentication on a token says to policy — the event's
// snapshot, the `attested-hardware` mechanism, the gate's facts brought up
// to date against the register, and the PEP's attributes.
async function checkPolicyFacts(t) {
  log.debug("Entering checkPolicyFacts().");
  t.log.info('=== 6. X4: the token as policy facts ===');
  const serial = 'pf-' + RUN;
  const key = await attestedKey(serial);
  credentials.addKey(CAROL, key);
  const Authn = require('../authn/authn').Authn;
  const snap = Authn.hardwareTokenOf({ kind: 'webauthn',
                                       id: key.credentialId });
  t.check(!!snap && snap.key === 'yubico/' + serial &&
          snap.model === 'YubiKey 5 NFC' &&
          snap.source === 'fido-enterprise-attestation',
          '6a. a sign-in\'s credential on a token records a snapshot of it',
          JSON.stringify(snap));
  t.check(Authn.hardwareTokenOf({ kind: 'webauthn', id: 'nope' }) === null &&
          Authn.hardwareTokenOf({ kind: 'certificate', id: 'x' }) === null,
          '6b. and nothing for a credential no token lists');
  const event = { authenticated: true, amr: ['hwk'], acr: '1',
                  authority: { kind: 'local' },
                  context: { credential: { kind: 'webauthn',
                                           hardwareToken: snap } } };
  const plain = { authenticated: true, amr: ['hwk'], acr: '1',
                  authority: { kind: 'local' },
                  context: { credential: { kind: 'webauthn' } } };
  t.check(mechanisms.ofEvent(event).join(',') ===
          'webauthn,attested-hardware' &&
          mechanisms.ofEvent(plain).join(',') === 'webauthn',
          '6c. the event satisfies attested-hardware beside webauthn, and ' +
          'a key on no token only webauthn',
          JSON.stringify([mechanisms.ofEvent(event),
                          mechanisms.ofEvent(plain)]));
  const asked = function (who, ev) {
    return { kind: gate.ISSUANCE.SESSION, authenticationEvent: ev,
             subject: { kind: 'user', name: who, authenticated: true } };
  };
  const mine = gate.hardwareTokenFactsOf(asked(CAROL, event));
  const theirs = gate.hardwareTokenFactsOf(asked(BOB, event));
  const none = gate.hardwareTokenFactsOf(asked(CAROL, plain));
  t.check(mine.attested === true && mine.holderMatches === true &&
          mine.status === 'active' && theirs.holderMatches === false &&
          none.attested === false && !none.key,
          '6d. the gate\'s facts: attested and held by the subject, not ' +
          'held by another, and attested false with no token',
          JSON.stringify([mine, theirs, none]));
  t.check(gate.hardwareTokenFactsOf(Object.assign(asked(CAROL, event),
    { kind: gate.ISSUANCE.WSTRUST_TOKEN })) === null,
          '6e. nothing for an issuance that is not a browser sign-in');
  const H = templates.HARDWARE_TOKEN_ATTRIBUTE;
  const text = JSON.stringify(rolePep.buildRequest({
    application: 'hwt-app', kind: 'start-session',
    subject: { kind: 'user', name: CAROL, authenticated: true },
    hardwareToken: mine }, ['EVERYBODY'], [], ['EVERYBODY']));
  const bare = JSON.stringify(rolePep.buildRequest({
    application: 'hwt-app', kind: 'start-session',
    subject: { kind: 'user', name: CAROL, authenticated: true },
    hardwareToken: { attested: false } }, ['EVERYBODY'], [],
    ['EVERYBODY']));
  t.check([H.ATTESTED, H.KEY, H.VENDOR, H.MODEL, H.EVIDENCE, H.SMART_CARD,
           H.HOLDER_MATCHES, H.STATUS].every(function (urn) {
    return text.indexOf(urn) >= 0;
  }) && text.indexOf('YubiKey 5 NFC') >= 0 &&
          bare.indexOf(H.ATTESTED) >= 0 && bare.indexOf(H.MODEL) < 0,
          '6f. the PEP sends every hardware-token attribute for a token, ' +
          'and only ATTESTED without one');
  // 7. THE RECOVERY THE LOSS OWES (#724): Carol's only passkey is on it.
  config.setOverride('global.mode', 'product');
  const lost = await tokens.markLost({ key: 'yubico/' + serial,
    actor: CAROL, via: 'portal', onlyHolder: CAROL });
  const pending = credentials.recoveryPending(CAROL);
  t.check(lost.ok && (lost.recoveryNoted || []).indexOf(CAROL) >= 0 &&
          pending && pending.door === 'lost-key',
          '7a. a person whose every passkey was on the lost token is ' +
          'handed to the recovery path: a lost-key recovery is pending',
          JSON.stringify([lost.recoveryNoted, pending]));
  t.check(credentials.keysOf(CAROL).length === 0 &&
          credentials.holdsPasskey(CAROL) === true,
          '7b. with the key gone they are still covered by the passkey ' +
          'policy while the recovery is pending');
  credentials.setRecoveryPending(CAROL, 'password-reset');
  t.equal((credentials.recoveryPending(CAROL) || {}).door, 'lost-key',
          '7c. a later door\'s recovery does not replace the loss');
  credentials.setRecoveryPending(CAROL, '');
  t.check(!credentials.recoveryPending(CAROL) &&
          credentials.holdsPasskey(CAROL) === false,
          '7d. a passkey signing them in clears it, and the cover with it');
  t.check(gate.hardwareTokenFactsOf(asked(CAROL, event)).attested === false,
          '7e. a token reported lost since the sign-in is no longer attested');
  config.clearOverride('global.mode');
  log.debug("Leaving checkPolicyFacts().");
}

function checkIsolation(t, writerKey) {
  log.debug("Entering checkIsolation().");
  t.log.info('=== 5. realm isolation ===');
  const id = 'hwt-' + RUN;
  const made = realms.create({ id: id, name: id,
                               description: 'Created by ' + __filename });
  if (!made.ok) {
    t.bad('could not create the realm "' + id + '"',
          (made.errors || []).join(' '));
    log.debug("Leaving checkIsolation().");
    return;
  }
  try {
    const seen = realms.run(made.realm, function () {
      return { token: tokens.byKey(writerKey),
               evidence: tokens.evidenceFor('x509', 'abcd') };
    });
    t.check(seen.token === null && !seen.evidence.hardware,
            '5a. a token recorded in one realm is unknown to another',
            JSON.stringify(seen));
  } finally {
    realms.remove(id);
  }
  t.check(!!tokens.byKey(writerKey), '5b. and still known in its own');
  log.debug("Leaving checkIsolation().");
}

// 8. THE #1955 REVIEW: a certificate by its thumbprint and for its holder,
// the token's holder kept, a credential's holder able to report it lost,
// the passkey's hwk from evidence, and attested-hardware asked again.
async function checkReview(t) {
  log.debug("Entering checkReview().");
  t.log.info('=== 8. the review ===');
  const thumb = 'ab'.repeat(32);
  const serial = 'r-' + RUN;
  const made = tokens.recordAttested({ username: ALICE, vendor: 'yubico',
    serial: serial,
    credential: { kind: 'x509', ref: 'sha256:' + thumb, serial: 'c0ffee',
                  thumbprint: thumb },
    evidence: { source: 'piv-attestation', smartCard: true, slot: '9a' } });
  t.check(made.ok && made.token.credentials[0].ref === 'sha256:' + thumb,
          '8a. a certificate is filed by its SHA-256 thumbprint',
          JSON.stringify(made));
  t.equal(tokens.certificateAmr({ thumbprint: thumb.toUpperCase()
    .match(/../g).join(':'), serial: 'c0ffee', username: ALICE }).join(','),
          'hwk,sc', '8b. its holder presenting it earns hwk and sc, the ' +
          'thumbprint in fingerprint256 form');
  t.equal(tokens.certificateAmr({ thumbprint: thumb, serial: 'c0ffee',
                                  username: BOB }).join(','), 'swk',
          '8c. anybody else presenting it earns swk');
  t.equal(tokens.certificateAmr({ thumbprint: 'cd'.repeat(32),
                                  serial: 'c0ffee', username: ALICE })
    .join(','), 'swk', '8d. another certificate with its serial earns swk');
  tokens.recordAttested({ username: ALICE, vendor: 'yubico', serial: serial,
    credential: { kind: 'x509', ref: 'sha256:' + 'ef'.repeat(32),
                  serial: '9e9e', thumbprint: 'ef'.repeat(32) },
    evidence: { source: 'piv-attestation', smartCard: true, slot: '9e' } });
  t.equal(tokens.certificateAmr({ thumbprint: 'ef'.repeat(32),
                                  serial: '9e9e', username: ALICE })
    .join(','), 'swk', '8e. a slot 9e key (no PIN) is no evidence at all');
  const bobs = tokens.recordAttested({ username: BOB, vendor: 'yubico',
    serial: serial, credential: { kind: 'fido', ref: 'bob-cred-' + RUN },
    evidence: { source: 'fido-enterprise-attestation' } });
  t.check(bobs.ok && bobs.token.holder === ALICE,
          '8f. A SECOND PERSON\'S CREDENTIAL DOES NOT TAKE THE TOKEN: its ' +
          'holder is still who registered it first', JSON.stringify(bobs));
  const Cls = tokens.HardwareTokens;
  const own = new Cls(Object.assign(Cls.defaultDeps(), {
    loadEnrollment: function () {
      return { revokeEnrolled: function () {
        return Promise.resolve({ ok: true });
      } };
    }
  }));
  const byBob = await own.markLost({ key: 'yubico/' + serial, actor: BOB,
                                     via: 'portal', onlyHolder: BOB });
  t.check(byBob.ok && byBob.retired.concat(byBob.notRetired)
    .every(function (r) {
      return r.ref === 'bob-cred-' + RUN;
    }) && tokens.byKey('yubico/' + serial).status === 'lost',
          '8g. a person holding a credential on the token may report it ' +
          'lost, and the answer names only their own credentials (#3147)',
          JSON.stringify(byBob.errors || byBob.notRetired));
  // hwk for a passkey under `evidence`.
  t.equal(tokens.fidoAmr(ALICE, 'no-such-key'), 'hwk',
          '8h. under inference, the default, a passkey earns hwk as before');
  config.setOverride('hardwareTokens.hardwareClaims', 'evidence');
  t.equal(tokens.fidoAmr(ALICE, 'no-such-key'), 'swk',
          '8i. under evidence a key with no trusted attestation earns swk');
  const trusted = await attestedKey('');
  credentials.addKey(ALICE, trusted);
  t.equal(tokens.fidoAmr(ALICE, trusted.credentialId), 'hwk',
          '8j. and one whose attestation is verified and trusted earns hwk');
  config.clearOverride('hardwareTokens.hardwareClaims');
  credentials.removeKey(ALICE, trusted.credentialId);
  // attested-hardware asked again of the register.
  const lostEvent = { authenticated: true, amr: ['hwk'],
    context: { credential: { kind: 'webauthn',
                             hardwareToken: { key: 'yubico/' + serial } } } };
  t.check(mechanisms.ofEvent(lostEvent).indexOf('attested-hardware') < 0,
          '8k. A SIGN-IN ON A TOKEN REPORTED LOST SINCE no longer meets ' +
          'attested-hardware');
  log.debug("Leaving checkReview().");
}

async function run(t) {
  log.debug("Entering run().");
  try {
    [ALICE, BOB, CAROL].forEach(function (name) {
      ldap.createUser(name, { invent: false, attributes: {} });
    });
    const writerKey = checkWriter(t);
    checkCodeHolder(t);
    await checkMakers(t);
    await checkTogether(t);
    const key = await checkWiring(t);
    await checkLost(t, key);
    checkClaims(t, writerKey);
    await checkPolicyFacts(t);
    checkIsolation(t, writerKey);
    await checkReview(t);
  } finally {
    OVERRIDDEN.forEach(function (k) {
      config.clearOverride(k);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'hardware_tokens',
  describe: '#1955 P1: the hardware token register — the attestation-only ' +
            'writer, the FIDO wiring, the lost-key fan-out by kind, ' +
            'evidence-based hwk/sc and realm isolation',
  run: run
};
