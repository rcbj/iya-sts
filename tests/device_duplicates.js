// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: device_duplicates.js
//
// ===========================================================================
// ONE HARDWARE DEVICE ON TWO RECORDS (#3195).
//
//   1  a seed file that names no maker: imported with a warning, refused
//      while its number is on a lost device or somebody else's, and given
//      once its maker is named
//   2  one serial number written in two cases is one device, for the
//      refusal and for a loss report; leading zeros are not dropped
//   3  the records that may be one device are listed, and others are not
//   4  a merge: everything on one record, the old key still answered for
//   5  a merge where one was reported lost, and one unblocked since
//   6  what is refused, a merge that stops half way, and two at once
//   7  the pass over the records of an earlier release
//
// The sharing predicate is stood in for product's, as `shared_devices.js`
// does and for its reason.
// ===========================================================================

const nodeCrypto = require('crypto');
const audit = require('../common/audit');
const mode = require('../common/mode');
const realms = require('../common/realms');
const ldap = require('../ldap/ldap_server');
const credentials = require('../common/credentials');
const tokens = require('../common/hardware_tokens');
const blocks = require('../common/device_blocks');
const oath = require('../common/oath_tokens');
const authnPolicy = require('../common/authn_policy');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'device_duplicates',
  level: process.env.LOG_LEVEL || 'info' });

const RUN = nodeCrypto.randomBytes(3).toString('hex');
const ADMIN = 'dup-admin-' + RUN;
const ANN = 'dup-ann-' + RUN;
const BEN = 'dup-ben-' + RUN;
const PEOPLE = [ADMIN, ANN, BEN];
const MAKER = 'Example Keys';
const MODEL = '11111111-2222-4333-8444-555555555555';
const fidoKit = require('./webauthn_attestation_kit');
const register = realms.handleFor('hardware_tokens.register');

function code(answer) {
  log.debug("Entering code().");
  log.debug("Leaving code().");
  return errorCodes.codeOf(answer) || '';
}

function seedFile(serial, keyId, maker) {
  log.debug("Entering seedFile().");
  log.debug("Leaving seedFile().");
  return '<?xml version="1.0" encoding="UTF-8"?>' +
    '<KeyContainer Version="1.0" ' +
    'xmlns="urn:ietf:params:xml:ns:keyprov:pskc"><KeyPackage>' +
    '<DeviceInfo>' + (maker ? '<Manufacturer>' + maker +
                              '</Manufacturer>' : '') +
    '<SerialNo>' + serial + '</SerialNo></DeviceInfo>' +
    '<Key Id="' + keyId + '" Algorithm="' +
    'urn:ietf:params:xml:ns:keyprov:pskc:hotp"><Issuer>Sample</Issuer>' +
    '<AlgorithmParameters><ResponseFormat Length="6" Encoding="DECIMAL"/>' +
    '</AlgorithmParameters><Data><Secret><PlainValue>' +
    nodeCrypto.randomBytes(20).toString('base64') + '</PlainValue></Secret>' +
    '<Counter><PlainValue>0</PlainValue></Counter></Data></Key>' +
    '</KeyPackage></KeyContainer>';
}

function load(serial, keyId, maker, more) {
  log.debug("Entering load().");
  log.debug("Leaving load().");
  return oath.importPskc(Object.assign({ pskc: seedFile(serial, keyId, maker),
    actor: ADMIN, via: 'test' }, more || {}));
}

function assign(key, name) {
  log.debug("Entering assign().");
  log.debug("Leaving assign().");
  return oath.assign({ key: key, username: name, actor: ADMIN, via: 'api' });
}

// One credential on a device, as a door records it.
function put(name, serial, maker, ref) {
  log.debug("Entering put().");
  const out = tokens.recordAttested({ username: name, vendor: maker,
    serial: serial, credential: { kind: 'hotp',
      ref: ref || maker + '/' + serial + '/1' },
    evidence: { source: 'pskc-import' } });
  log.debug("Leaving put().");
  return out;
}

// A passkey the person holds, on a device whose attestation names it: sharing
// is judged by the credentials that are still there.
async function passkey(name, serial) {
  log.debug("Entering passkey().");
  const made = await fidoKit.credential(-7);
  const out = await credentials.addKeyClaimed(name, {
    credentialId: made.id.toString('base64url'),
    publicKeyJwk: made.pair.publicKey.export({ format: 'jwk' }),
    signCount: 0, label: 'work key', attachment: 'cross-platform',
    aaguid: MODEL, transports: ['usb'],
    attestation: { verified: true, trusted: true, format: 'packed',
      type: 'basic', anchor: 'configured', checkedAt: Date.now(),
      conveyance: 'enterprise', model: 'Example Key', aaguid: MODEL,
      deviceSerial: serial, deviceSerialSource: 'subject-serial-number',
      deviceVendor: MAKER } });
  log.debug("Leaving passkey().");
  return out;
}

function lose(key) {
  log.debug("Entering lose().");
  log.debug("Leaving lose().");
  return tokens.markLost({ key: key, reason: 'stolen', actor: ADMIN,
                           via: 'api', initiatingEntity: 'admin' });
}

function merge(key, duplicate) {
  log.debug("Entering merge().");
  log.debug("Leaving merge().");
  return tokens.merge({ key: key, duplicate: duplicate, actor: ADMIN,
                        via: 'api' });
}

async function duplicates(serial) {
  log.debug("Entering duplicates().");
  await tokens.syncEntries();
  const page = await tokens.list({ status: 'duplicate', limit: 300 });
  log.debug("Leaving duplicates().");
  return page.tokens.filter(function (r) {
    return r.serial.toLowerCase() === serial.toLowerCase();
  });
}

async function checkNoMaker(t, product) {
  log.debug("Entering checkNoMaker().");
  t.log.info('=== 1. a seed file that names no maker ===');
  const serial = '7700' + parseInt(RUN, 16);
  const here = 'example-keys/' + serial;
  await passkey(ANN, serial);
  const loaded = await load(serial, 'k1', '');
  const key = 'unknown/' + serial + '/k1';
  t.equal(JSON.stringify([loaded.ok, loaded.noMaker]),
          JSON.stringify([true, [key]]),
          '1a. it is imported, and its token is named as having no maker');
  const refused = await assign(key, BEN);
  t.check(code(refused) === 'STS-HWTOKEN-0029' && !credentials.hotpOf(BEN),
          '1b. IT IS NOT GIVEN TO BEN while its number is on Ann\'s device',
          JSON.stringify(refused.errors));
  t.check(JSON.stringify(refused).indexOf(ANN) < 0,
          '1c. and the refusal does not say whose');
  const none = await oath.nameMaker({ key: key, manufacturer: ' -- ',
                                      actor: ADMIN });
  const word = await oath.nameMaker({ key: key, manufacturer: 'unknown',
                                      actor: ADMIN });
  t.equal(code(none) + ' ' + code(word), 'STS-OATH-0052 STS-OATH-0052',
          '1d. a name with nothing in it, or "unknown", is not a maker');
  const named = await oath.nameMaker({ key: key,
    manufacturer: 'Example Keys Ltd.', actor: ADMIN });
  t.equal(code(await assign(key, BEN)), 'STS-HWTOKEN-0026',
          '1e. ITS MAKER NAMED, it is Ann\'s device and refused to Ben as ' +
          'one');
  const given = await assign(key, ANN);
  const row = tokens.byKey(here);
  t.check(named.ok && given.ok && row.credentials.length === 2 &&
          !tokens.byKey('unknown/' + serial), '1f. and given to Ann, on the ' +
          'record the device has', JSON.stringify([given.errors, row]));
  t.equal(code(await oath.nameMaker({ key: key, manufacturer: 'Another Maker',
    actor: ADMIN })), 'STS-OATH-0053', '1g. a maker is not named twice');

  const other = '7800' + parseInt(RUN, 16);
  put(ANN, other, MAKER);
  await load(other, 'k1', '');
  await oath.nameMaker({ key: 'unknown/' + other + '/k1',
                         manufacturer: 'Another Maker', actor: ADMIN });
  t.check((await assign('unknown/' + other + '/k1', BEN)).ok,
          '1h. named as another maker\'s, it is another device');

  const lost = '7900' + parseInt(RUN, 16);
  put(ANN, lost, MAKER);
  await lose('example-keys/' + lost);
  const after = await load(lost, 'k1', '');
  product(false);
  const inDevelopment = await assign('unknown/' + lost + '/k1', ANN);
  product(true);
  t.check(after.imported.length === 1 &&
          code(inDevelopment) === 'STS-HWTOKEN-0029', '1i. ON A STOLEN ' +
          'DEVICE\'S NUMBER it is given to nobody, in either mode',
          JSON.stringify([after.skipped, inDevelopment.errors]));
  const free = await load('7600' + parseInt(RUN, 16), 'k1', '');
  t.check((await assign(free.noMaker[0], BEN)).ok, '1j. and one whose number ' +
          'is on nothing else is given as before');

  const told = await load('AB' + RUN, 'k9', '', { manufacturer: MAKER });
  t.equal(JSON.stringify([told.noMaker, told.imported[0].vendor]),
          JSON.stringify([[], MAKER]),
          '1k. a maker given with the import is the keys\' that name none');
  const same = await load('ab' + RUN, 'k9', 'Example Keys Inc.');
  t.check(!same.imported.length && same.skipped.length === 1, '1l. the same ' +
          'key of the same device is not taken in twice, its maker and ' +
          'serial spelled another way', JSON.stringify(same));
  log.debug("Leaving checkNoMaker().");
}

// The other way round: the nameless token was there first.
async function checkNameless(t) {
  log.debug("Entering checkNameless().");
  t.log.info('=== 1b. another device, where a nameless token was first ===');
  const nameMaker = function (key, maker) {
    log.debug("Entering nameMaker().");
    log.debug("Leaving nameMaker().");
    return tokens.nameMaker({ key: key, manufacturer: maker, actor: ADMIN,
                              via: 'api' });
  };
  const serial = '7100' + parseInt(RUN, 16);
  const key = 'unknown/' + serial;
  await load(serial, 'k1', '');
  const own = await assign(key + '/k1', BEN);
  t.equal(code(own) + '|' + code(await passkey(ANN, serial)),
          '|STS-HWTOKEN-0029', '1m. A DEVICE WITH THE NUMBER OF BEN\'S ' +
          'NAMELESS TOKEN IS REFUSED TO ANN');
  t.equal(code(await oath.nameMaker({ key: key + '/k1',
    manufacturer: 'Another Maker', actor: ADMIN })), 'STS-OATH-0041',
          '1n. a token already assigned is not named in the inventory');
  t.equal(code(await nameMaker(key, 'unknown')) + ' ' +
          code(await nameMaker('unknown/none-' + RUN, MAKER)),
          'STS-HWTOKEN-0032 STS-HWTOKEN-0005', '1o. nor by a word that ' +
          'names nobody, nor one that is not there');
  const named = await nameMaker(key, 'Another Maker');
  t.check(named.ok && named.token.key === key && named.token.namesMaker &&
          (await passkey(ANN, serial)).ok, '1p. ITS MAKER NAMED on its ' +
          'record, Ann registers hers', JSON.stringify(named));
  t.equal(code(await nameMaker(key, MAKER)), 'STS-HWTOKEN-0033',
          '1q. and it is not named twice');

  const stolen = '7200' + parseInt(RUN, 16);
  put(BEN, stolen, 'unknown');
  await lose('unknown/' + stolen);
  t.equal(code(await passkey(ANN, stolen)), 'STS-HWTOKEN-0029',
          '1r. A NAMELESS TOKEN REPORTED STOLEN: its number is refused to ' +
          'Ann');
  const after = await nameMaker('unknown/' + stolen, 'Another Maker');
  const asked = function (vendor) {
    log.debug("Entering asked().");
    log.debug("Leaving asked().");
    return code(blocks.refusalFor({ vendor: vendor, serial: stolen }));
  };
  t.check(after.ok && asked('another-maker') === 'STS-HWTOKEN-0018' &&
          asked('unknown') === 'STS-HWTOKEN-0018' &&
          (await passkey(ANN, stolen)).ok, '1s. named, it is blocked under ' +
          'its maker, and Ann\'s is another device', JSON.stringify(after));
  await tokens.unblock({ key: 'unknown/' + stolen, reason: 'found',
                         actor: ADMIN });
  t.equal(asked('another-maker') + asked('unknown'), '',
          '1t. and unblocked under both names');
  const twice = '7300' + parseInt(RUN, 16);
  put(ANN, twice, MAKER);
  put(ANN, twice, 'unknown');
  t.equal(code(await nameMaker('unknown/' + twice, MAKER)),
          'STS-HWTOKEN-0033', '1u. one whose maker has a record of that ' +
          'number is merged instead');
  log.debug("Leaving checkNameless().");
}

async function checkCase(t) {
  log.debug("Entering checkCase().");
  t.log.info('=== 2. one serial number, two cases ===');
  const serial = 'Cd' + RUN + 'E';
  const key = 'example-keys/' + serial;
  await passkey(ANN, serial);
  const second = put(ANN, serial.toUpperCase(), MAKER, 'second-' + RUN);
  t.check(second.ok && second.token.key === key &&
          second.token.credentials.length === 2,
          '2a. a second credential joins the record the device has',
          JSON.stringify(second));
  t.equal(code(put(BEN, serial.toLowerCase(), MAKER, 'third-' + RUN)),
          'STS-HWTOKEN-0026', '2b. AND BEN IS REFUSED IT in any case');
  t.equal((await tokens.list({ q: serial.toLowerCase() })).tokens.length, 1,
          '2c. the list finds it in any case');
  await lose(key);
  t.equal([serial, serial.toLowerCase(), serial.toUpperCase()].map(
    function (one) {
      return code(blocks.refusalFor({ vendor: 'example-keys',
                                      serial: one }));
    }).join(' '), Array(3).fill('STS-HWTOKEN-0018').join(' '),
          '2d. REPORTED LOST, IT IS REFUSED in every case');
  await tokens.unblock({ key: key, reason: 'found',
                         actor: ADMIN });
  t.equal(code(blocks.refusalFor({ vendor: 'example-keys',
    serial: serial.toUpperCase() })), '', '2e. and unblocked in every case');
  const zeros = parseInt(RUN, 16) + '1';
  const short = put(ANN, zeros, MAKER);
  const long = put(BEN, '00' + zeros, MAKER);
  t.check(short.ok && long.ok && short.token.key !== long.token.key,
          '2f. leading zeros make another device', JSON.stringify(long));
  log.debug("Leaving checkCase().");
}

async function checkListed(t) {
  log.debug("Entering checkListed().");
  t.log.info('=== 3. the list ===');
  const serial = '8100' + parseInt(RUN, 16);
  put(ANN, serial, MAKER);
  put(ANN, serial, 'unknown');
  const rows = await duplicates(serial);
  t.equal(rows.map(function (r) {
    return [r.key].concat(r.duplicateOf).sort().join(' ');
  })[0], 'example-keys/' + serial + ' unknown/' + serial,
          '3a. a record with no maker is listed with the one it may be');
  const page = require('../admin-ui/web_hardware_tokens');
  const words = { html: String, text: String };
  const drawn = (page.HardwareTokensPage || page).tokensTable(words, rows,
                                                              { write: true });
  t.check(drawn.indexOf('name="action" value="merge"') > 0 &&
          drawn.indexOf('name="key" value="example-keys/' + serial) > 0 &&
          drawn.indexOf('name="duplicate" value="unknown/' + serial) > 0,
          '3b. and the console offers to merge it into the one with a maker',
          drawn);
  t.check((page.HardwareTokensPage || page).tokensTable(words, rows,
    { write: false }).indexOf('value="merge"') < 0,
          '3c. to somebody who may write');
  const two = '8200' + parseInt(RUN, 16);
  put(ANN, two, MAKER);
  put(BEN, two, 'Another Maker');
  t.equal((await duplicates(two)).length, 0,
          '3d. TWO MAKERS\' DEVICES WITH ONE NUMBER ARE NOT LISTED');
  // Two nodes at once: neither saw the other's.
  const raced = '8300' + parseInt(RUN, 16);
  const row = function (vendor) {
    return { vendor: vendor, serial: raced, holder: '', credentials: [],
             evidence: [], status: 'active', lost: null,
             twins: { n: 1, state: 'check' },
             registeredAt: '2026-11-01T10:00:00.000Z' };
  };
  register.restore('default', 'example-keys/' + raced, row('example-keys'));
  register.restore('default', 'example-keys-inc/' + raced,
                   row('example-keys-inc'));
  t.check((await duplicates(raced)).length > 0, '3e. two records written at ' +
          'two nodes at once are listed');
  log.debug("Leaving checkListed().");
}

async function checkMerge(t) {
  log.debug("Entering checkMerge().");
  t.log.info('=== 4. a merge ===');
  const serial = '8400' + parseInt(RUN, 16);
  const kept = 'example-keys/' + serial;
  const gone = 'unknown/' + serial;
  put(ANN, serial, MAKER);
  put(ANN, serial, 'unknown');
  put(ANN, serial, 'unknown', 'more-' + RUN);
  const out = await merge(kept, gone);
  t.check(out.ok && out.token.key === kept && out.merged === gone &&
          out.token.credentials.length === 3 && !out.retired.length,
          '4a. EVERY CREDENTIAL IS ON THE ONE RECORD', JSON.stringify(out));
  t.equal((await tokens.list({ q: serial })).tokens.length, 1,
          '4b. and the other is gone');
  t.equal((tokens.byKey(gone) || {}).key, kept,
          '4c. its key is still answered for');
  t.check(tokens.evidenceFor('hotp', 'more-' + RUN) !== null,
          '4d. a credential that was on it is still evidence');
  t.equal((await duplicates(serial)).length, 0, '4e. nothing is left to list');
  const said = audit.list({}).filter(function (r) {
    return r.action === 'hardware-token.merge' &&
      (r.detail || {}).merged === gone;
  })[0];
  t.check(said && said.actor === ADMIN && said.detail.key === kept,
          '4f. and the audit says who merged what', JSON.stringify(said));
  const next = put(ANN, serial, 'unknown', 'later-' + RUN);
  t.equal(next.token.key, kept, '4g. a later credential from the same ' +
          'nameless import joins it');
  await tokens.rebuildFromEntries();
  t.check((tokens.byKey(gone) || {}).key === kept &&
          tokens.byKey(kept).credentials.length === 4, '4h. A REBUILD FROM ' +
          'THE PEOPLE\'S ENTRIES keeps it merged',
          JSON.stringify(tokens.byKey(kept)));
  const lost = await lose(gone);
  t.check(lost.ok && lost.token.key === kept &&
          code(blocks.refusalFor({ vendor: 'unknown', serial: serial })) ===
            'STS-HWTOKEN-0018',
          '4i. reported lost by its old key, it is refused under both makers',
          JSON.stringify(lost.token));
  await tokens.unblock({ key: kept, reason: 'found', actor: ADMIN });
  t.equal(['unknown', 'example-keys'].map(function (vendor) {
    return code(blocks.refusalFor({ vendor: vendor, serial: serial }));
  }).join(''), '', '4j. and unblocked under both');
  log.debug("Leaving checkMerge().");
}

async function checkLost(t) {
  log.debug("Entering checkLost().");
  t.log.info('=== 5. a device reported lost ===');
  for (const which of ['kept', 'merged']) {
    const serial = (which === 'kept' ? '8500' : '8600') + parseInt(RUN, 16);
    const kept = 'example-keys/' + serial;
    const gone = 'unknown/' + serial;
    put(ANN, serial, MAKER);
    put(ANN, serial, 'unknown');
    await lose(which === 'kept' ? kept : gone);
    const live = tokens.byKey(which === 'kept' ? gone : kept);
    const out = await merge(kept, gone);
    t.check(live.status === 'active' && out.ok && out.token.blocked &&
            out.retired.length + out.notRetired.length === 1,
            '5a. THE ' + which.toUpperCase() + ' RECORD WAS REPORTED LOST: ' +
            'the other\'s credential is retired and the device is blocked',
            JSON.stringify(out));
  }
  const serial = '8700' + parseInt(RUN, 16);
  const kept = 'example-keys/' + serial;
  put(ANN, serial, 'unknown');
  await lose('unknown/' + serial);
  await tokens.unblock({ key: 'unknown/' + serial, reason: 'found',
                         actor: ADMIN });
  put(BEN, serial, MAKER, 'fresh-' + RUN);
  const out = await merge(kept, 'unknown/' + serial);
  await tokens.syncEntries();
  const row = tokens.byKey(kept);
  t.check(out.ok && row.status === 'active' && !row.blocked &&
          row.credentials.some(function (c) {
            return c.ref === 'fresh-' + RUN;
          }) && tokens.evidenceFor('hotp', 'fresh-' + RUN) !== null,
          '5b. one unblocked since leaves the device, and what is in use on ' +
          'it, in use', JSON.stringify(row));
  log.debug("Leaving checkLost().");
}

async function checkRefused(t) {
  log.debug("Entering checkRefused().");
  t.log.info('=== 6. what is refused ===');
  const serial = '8800' + parseInt(RUN, 16);
  const kept = 'example-keys/' + serial;
  const gone = 'unknown/' + serial;
  put(ANN, serial, MAKER);
  put(ANN, serial, 'unknown');
  put(ANN, serial + '1', MAKER);
  t.equal([await merge(kept, kept), await merge(gone, kept),
           await merge(kept, kept + '1')].map(code).join(' '),
          Array(3).fill('STS-HWTOKEN-0030').join(' '),
          '6a. a record with itself, into the one with no maker, and one of ' +
          'another number');
  t.equal(code(await merge(kept, 'nobody/' + serial)), 'STS-HWTOKEN-0005',
          '6b. a record that is not there');
  const Cls = tokens.HardwareTokens;
  let asked = 0;
  const failing = new Cls(Object.assign(Cls.defaultDeps(), {
    committed: async function () {
      asked += 1;
      throw new Error('the store did not answer');
    } }));
  const half = await failing.merge({ key: kept, duplicate: gone,
                                     actor: ADMIN });
  t.check(asked === 1 && code(half) === 'STS-HWTOKEN-0031' &&
          (await tokens.list({ q: serial })).tokens.length === 2,
          '6c. A MERGE THAT COULD NOT BE COMMITTED LEAVES BOTH RECORDS',
          JSON.stringify(half));
  const both = await Promise.all([merge(kept, gone), merge(kept, gone)]);
  const audited = function (key) {
    log.debug("Entering audited().");
    log.debug("Leaving audited().");
    return audit.list({}).filter(function (r) {
      return r.action === 'hardware-token.merge' &&
        (r.detail || {}).merged === key;
    }).length;
  };
  t.check(both.some(function (one) {
    return one.ok;
  }) && both.every(function (one) {
    return one.ok || code(one) === 'STS-HWTOKEN-0031';
  }) && tokens.byKey(kept).credentials.length === 2 && audited(gone) === 1,
          '6d. done again it is finished, once, by two at once',
          JSON.stringify(both.map(code)));
  t.check((await merge(kept, gone)).ok && audited(gone) === 1,
          '6e. asked once more, it answers that it is done');

  const two = '9100' + parseInt(RUN, 16);
  put(ANN, two, MAKER);
  put(BEN, two, 'Another Maker');
  t.equal(code(await merge('example-keys/' + two, 'another-maker/' + two)),
          'STS-HWTOKEN-0030', '6f. TWO MAKERS\' DEVICES ARE NOT MERGED');

  // What happens while the merge waits: for its lock, or for its commit.
  const during = async function (number, when, act) {
    log.debug("Entering during().");
    put(ANN, number, MAKER, 'k-' + number);
    put(ANN, number, 'unknown', 'g-' + number);
    const deps = Cls.defaultDeps();
    let once = true;
    const first = async function () {
      if (once) {
        once = false;
        await act('example-keys/' + number, 'unknown/' + number);
      }
    };
    const one = new Cls(Object.assign({}, deps, when === 'lock'
      ? { loadLock: function () {
        const locks = deps.loadLock();
        return { release: locks.release, acquire: async function (spec) {
          await first();
          return locks.acquire(spec);
        } };
      } } : { committed: async function () {
        await first();
        return deps.committed();
      } }));
    log.debug("Leaving during().");
    return one.merge({ key: 'example-keys/' + number,
      duplicate: 'unknown/' + number, actor: ADMIN, via: 'api' });
  };
  const named = await during('9200' + parseInt(RUN, 16), 'lock',
    function (kept, gone) {
      const row = JSON.parse(JSON.stringify(register.read('', gone).value));
      row.vendor = 'another-maker';
      register.restore('default', gone, row);
    });
  t.equal(code(named), 'STS-HWTOKEN-0030', '6g. A RECORD THAT CHANGED WHILE ' +
          'THE LOCK WAS AWAITED is judged as it is now');
  const lostKept = '9300' + parseInt(RUN, 16);
  // A report made at another node, which saw only what was on it then.
  const lostElsewhere = function (key, ref) {
    log.debug("Entering lostElsewhere().");
    const row = JSON.parse(JSON.stringify(register.read('', key).value));
    row.status = 'lost';
    row.lost = { reason: 'stolen', at: new Date().toISOString(), by: ADMIN,
                 via: 'test', retired: [{ kind: 'hotp', ok: true,
                                          ref: ref }] };
    register.restore('default', key, row);
    log.debug("Leaving lostElsewhere().");
  };
  const ended = await during(lostKept, 'commit', function (kept) {
    lostElsewhere(kept, 'k-' + lostKept);
  });
  t.check(ended.ok && ended.token.blocked &&
          ended.retired.concat(ended.notRetired).map(function (r) {
            return r.ref;
          }).join() === 'g-' + lostKept, '6h. THE RECORD THAT STAYS REPORTED ' +
          'LOST MEANWHILE: what came to it is retired too',
          JSON.stringify(ended));
  const lostHere = '9500' + parseInt(RUN, 16);
  const reached = await during(lostHere, 'commit', lose);
  t.check(reached.ok && reached.token.blocked &&
          !tokens.byKey('example-keys/' + lostHere).credentials.some(
            function (c) {
              return tokens.evidenceFor('hotp', c.ref).hardware;
            }), '6h-ii. and here, where the report reaches both',
          JSON.stringify(reached));
  const lostGone = '9400' + parseInt(RUN, 16);
  const stopped = await during(lostGone, 'commit', function (kept, gone) {
    lostElsewhere(gone, 'g-' + lostGone);
  });
  t.check(code(stopped) === 'STS-HWTOKEN-0031' &&
          !!tokens.byKey('unknown/' + lostGone) &&
          audited('unknown/' + lostGone) === 1,
          '6i. THE OTHER ONE REPORTED LOST MEANWHILE is left there, and the ' +
          'audit says how far it got', JSON.stringify(stopped));
  t.check(tokens.byKey('example-keys/' + lostGone).status === 'lost' &&
          !tokens.evidenceFor('hotp', 'k-' + lostGone).hardware,
          '6i-ii. AND THE ONE THAT STAYS IS LOST AT ONCE, its own credential ' +
          'retired');
  const finished = await merge('example-keys/' + lostGone,
                               'unknown/' + lostGone);
  t.check(finished.ok && finished.token.blocked, '6j. and merged again, the ' +
          'device is lost', JSON.stringify(finished));

  // The old key asked at a node that does not hold the record.
  const other = new Cls(Cls.defaultDeps());
  other.mergedInto = function () {
    return '';
  };
  const old = await other.markLost({ key: gone, reason: 'lost',
    actor: ADMIN, via: 'api', initiatingEntity: 'admin' });
  t.check(old.ok && old.token.key === kept, '6k. a report by the old key ' +
          'finds the record in the store', JSON.stringify(old));
  log.debug("Leaving checkRefused().");
}

// Naming a maker can let a held token go, as an unblock can.
function checkSignIn(t) {
  log.debug("Entering checkSignIn().");
  const api = require('../mgmt-api/hardware_tokens_api');
  const row = api.ROUTES.filter(function (one) {
    return /hardware-tokens\/:action$/.test(String(one.route || one.path));
  })[0];
  const real = api.HardwareTokensApi.signInIsStale;
  const answers = {};
  api.HardwareTokensApi.signInIsStale = function () {
    return true;
  };
  try {
    ['name-maker', 'name-oath-maker', 'unblock'].forEach(function (action) {
      const res = { locals: { apiCaller: { name: ADMIN } },
        set: function () {
          return res;
        }, type: function () {
          return res;
        }, status: function (n) {
          answers[action] = n;
          return res;
        }, send: function (body) {
          answers[action] += ' ' + JSON.parse(body).error;
          return res;
        } };
      row.handler({ params: { action: action }, headers: {}, body: {} }, res);
    });
  } finally {
    api.HardwareTokensApi.signInIsStale = real;
  }
  const wanted = '401 insufficient_user_authentication';
  t.equal(Object.values(answers).join(' | '),
          [wanted, wanted, wanted].join(' | '),
          '6l. NAMING A MAKER ASKS FOR A RECENT SIGN-IN, as an unblock does');
  log.debug("Leaving checkSignIn().");
}

async function checkOlder(t) {
  log.debug("Entering checkOlder().");
  t.log.info('=== 7. the records of an earlier release ===');
  const serial = 'Mx' + RUN;
  const row = function (vendor, as) {
    return { vendor: vendor, serial: as, holder: '', credentials: [],
             evidence: [], status: 'active', lost: null,
             registeredAt: '2026-09-01T10:00:00.000Z' };
  };
  register.restore('default', 'example-keys/' + serial,
                   row('example-keys', serial));
  register.restore('default', 'example-keys/' + serial.toLowerCase(),
                   row('example-keys', serial.toLowerCase()));
  const plain = '8900' + parseInt(RUN, 16);
  register.restore('default', 'example-keys/' + plain,
                   row('example-keys', plain));
  register.restore('default', 'unknown/' + plain, row('unknown', plain));
  t.equal((await duplicates(serial)).length + (await duplicates(plain)).length,
          0, '7a. they are not listed before the pass');
  t.check(!tokens.oldLossesDone(), '7b. which has not been made');
  let ran = null;
  for (let i = 0; i < 20 && !(ran && ran.done); i += 1) {
    ran = await tokens.blockOldLosses({});
  }
  t.check(ran.done && tokens.oldLossesDone(), '7c. it is made',
          JSON.stringify(ran));
  t.check((await duplicates(serial)).length > 0 &&
          (await duplicates(plain)).length > 0, '7d. AND THEN THEY ARE');
  t.equal((await tokens.list({ q: serial.toUpperCase() })).tokens.length, 2,
          '7e. and found by the number in any case');
  const Cls = tokens.HardwareTokens;
  const counted = new Cls(Cls.defaultDeps());
  const asks = [];
  const real = counted.filedUnder;
  counted.filedUnder = function (index, limit) {
    asks.push(index);
    return real.call(counted, index, limit);
  };
  await counted.rowsOfSerial(serial);
  t.equal(asks.join(' '), 's:' + serial.toLowerCase(),
          '7f. which is one question once the pass is made');
  log.debug("Leaving checkOlder().");
}

async function run(t) {
  log.debug("Entering run().");
  const asked = mode.refusesSharedHardware;
  const product = function (on) {
    log.debug("Entering product().");
    mode.refusesSharedHardware = function () {
      return on;
    };
    log.debug("Leaving product().");
  };
  try {
    PEOPLE.forEach(function (name) {
      ldap.createUser(name, { invent: false, attributes: {
        mail: name + '@dup-' + RUN + '.example.org' } });
    });
    authnPolicy.save('default', Object.assign({}, authnPolicy.DEFAULTS,
      { hotpSecondFactor: true }));
    product(true);
    await checkNoMaker(t, product);
    await checkNameless(t);
    await checkCase(t);
    await checkListed(t);
    await checkMerge(t);
    await checkLost(t);
    await checkRefused(t);
    checkSignIn(t);
    await checkOlder(t);
  } finally {
    mode.refusesSharedHardware = asked;
    authnPolicy.reset('default');
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'device_duplicates',
  describe: '#3195: a hardware device on two records: an import that names ' +
            'no maker, one serial in two cases, the list of them and the ' +
            'merge',
  run: run
};
