// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: unit_pki_atomicity.js
//
// ===========================================================================
// A CERTIFICATE AUTHORITY'S CHANGE IS ITS OPERATION'S (ASVS 5.0.0 2.3.3,
// #1590 P3), AND SO IS A REALM'S CREATION.
//
//   1  A certificate issued inside a unit that aborts: its slot goes back,
//      its SERIAL stays in the issued register (an OCSP responder must not
//      answer `unknown` about a certificate that exists), and nothing else
//      of the row moved.
//   2  A revocation made inside a unit that aborts stays: a revocation is a
//      union, never lost.
//   3  A tier the unit replaced comes back — unless another row has revoked
//      it, when the tier the unit left stays (the forward recovery: a
//      rebuild that failed after superseding what it replaced keeps the
//      replacement).
//   4  A REAL rebuild (`buildChain()`) whose operation fails after it: the
//      new branch is kept, because it superseded the old Intermediate on
//      the Root's list, and the realm's chain still verifies.
//   5  A hierarchy built because it was needed (`ensureScope()`) inside a
//      unit that aborts stays built: it is nobody's operation.
//   6  CONCURRENCY: a unit issuing under a scope another open unit changed
//      depends on it; when that one aborts, the issuer is rolled back too
//      and answered 503, and its certificate's slot is gone with it.
//   8  CONCURRENCY: ten certificates enrolled, and one revoked, while
//      another enrollment of the realm is in flight: each is done at once,
//      and stays when that one fails; its own serial stays in the register
//   9  A hold released on the Root's list and on the row an earlier release
//      kept it on (#3228) is one change: its operation's failure keeps both
//   7  A realm created inside a unit that aborts is removed again; one
//      whose unit commits stays.
// ===========================================================================

const nodeCrypto = require('crypto');
const HttpStatus = require('../common/http_status');

const log = require('bunyan').createLogger({
  name: 'unit_pki_atomicity', level: process.env.LOG_LEVEL || 'info' });

const USE = 'tls-client';
// The Issuing CA the enrollments of 8 are signed by.
const ENROLLED = 'acme';

function keyPem() {
  log.debug("Entering keyPem().");
  const pair = nodeCrypto.generateKeyPairSync('ec',
                                              { namedCurve: 'prime256v1' });
  log.debug("Leaving keyPem().");
  return pair.publicKey.export({ type: 'spki', format: 'pem' });
}

function issueIn(pki, realm, who) {
  log.debug("Entering issueIn(). " + who);
  const slot = 'person:' + who + ':' + nodeCrypto.randomBytes(6)
    .toString('hex');
  log.debug("Leaving issueIn().");
  return pki.certify(realm, USE, {
    slot: slot, alg: 'ES256', label: who + ' tls', commonName: who,
    keyAlg: 'p-256', publicKeyPem: keyPem(), profile: 'tls-client',
    keyUsage: ['digitalSignature'],
    extensions: { extKeyUsage: { present: true, critical: false,
                                 usages: ['clientAuth'] } } })
    .then(function (made) {
      return { slot: USE + ':' + slot, made: made };
    });
}

function issuedSerials(row) {
  log.debug("Entering issuedSerials().");
  log.debug("Leaving issuedSerials().");
  return (row && row.issuedKeyPairs || []).map(function (one) {
    return String(one && one.serialHex || '').toLowerCase()
      .replace(/^0+/, '');
  });
}

function serialOf(text) {
  log.debug("Entering serialOf().");
  log.debug("Leaving serialOf().");
  return String(text || '').toLowerCase().replace(/[^0-9a-f]/g, '')
    .replace(/^0+/, '');
}

async function failing(scope, name, fn) {
  log.debug("Entering failing(). " + name);
  const out = await scope.unit(name, async function () {
    await fn();
    throw new Error(name + ': a later step fails');
  }).then(function () {
    return 'committed';
  }, function (e) {
    return e && e.status === HttpStatus.SERVICE_UNAVAILABLE ? 'refused' :
      'rolledBack';
  });
  log.debug("Leaving failing(). " + out);
  return out;
}

async function sections(t, realm) {
  log.debug("Entering sections().");
  const pki = require('../common/pki');
  const keystore = require('../common/keystore');
  const realms = require('../common/realms');
  const revocation = require('../common/pki_revocation');
  const scope = require('../persistence/write_scope');

  // 5. Built because it was needed, inside a unit that aborts.
  const built = await failing(scope, '5 a sign-in that needs a CA',
    function () {
      return realms.run(realms.get(realm), function () {
        return pki.ensureScope(realm);
      });
    });
  const branch = pki.rawRowFor(realm);
  t.check(built === 'rolledBack' && !!branch && !!branch.intermediate &&
          !!(branch.issuing && branch.issuing[USE]),
          '5. a hierarchy built because it was needed stays built when ' +
          'the operation that needed it is rolled back', built);

  // 1. An issuance.
  const before = pki.rawRowFor(realm);
  const slotsBefore = Object.keys(before.certs || {}).sort();
  let issued = null;
  const one = await failing(scope, '1 an enrolment', async function () {
    issued = await issueIn(pki, realm, 'p3-alice');
  });
  const after1 = pki.rawRowFor(realm);
  t.check(one === 'rolledBack' && issued && issued.made.ok &&
          !(after1.certs || {})[issued.slot] &&
          JSON.stringify(Object.keys(after1.certs || {}).sort()) ===
            JSON.stringify(slotsBefore),
          '1. an issuance whose operation is rolled back leaves no slot',
          JSON.stringify({ one: one, ok: issued && issued.made.ok }));
  t.check(issued && issuedSerials(after1).indexOf(
            serialOf(issued.made.record.serialHex)) >= 0,
          '1. and its serial stays in the issued register');
  t.check(after1.intermediate === before.intermediate &&
          after1.issuing[USE] === before.issuing[USE],
          '1. and the tiers are the ones it had');

  // 1b. The same on a row this process did not save itself: one another
  // process sent, whose first change here is the operation's.
  keystore.adoptPki(realm, Object.assign({}, pki.rawRowFor(realm)));
  const objectId = 'p3-object-' + nodeCrypto.randomBytes(4).toString('hex');
  let stored = null;
  const oneB = await failing(scope, '1b a stored object', function () {
    stored = pki.putObject(realm, { id: objectId, label: 'p3' });
    return Promise.resolve();
  });
  t.check(oneB === 'rolledBack' && stored && stored.ok &&
          !pki.objectFor(realm, objectId),
          '1b. an object put on a row just adopted is gone when its ' +
          'operation is rolled back', oneB);

  // 2. A revocation inside a unit that aborts.
  const kept = await issueIn(pki, realm, 'p3-bob');
  const two = await failing(scope, '2 a revocation', function () {
    const done = revocation.revoke(realm, USE, {
      serialHex: kept.made.record.serialHex, reason: 'keyCompromise',
      subject: kept.made.record.subject, note: 'the test' });
    return Promise.resolve(done);
  });
  t.check(two === 'rolledBack' &&
          !!revocation.isRevoked(realm, USE, kept.made.record.serialHex),
          '2. a revocation stays when its operation is rolled back', two);

  // 3. A tier replaced, by hand, then the same with the old tier revoked.
  const held = pki.rawRowFor(realm);
  const oldIntermediate = held.intermediate;
  const fake = Object.assign({}, oldIntermediate,
                             { serialHex: 'fa' + nodeCrypto.randomBytes(7)
                                 .toString('hex') });
  const three = await failing(scope, '3a a tier replaced', function () {
    const now = Object.assign({}, pki.rawRowFor(realm),
                              { intermediate: fake });
    delete now.tiers;
    keystore.attachPki(realm, now);
    return Promise.resolve();
  });
  t.check(three === 'rolledBack' &&
          pki.rawRowFor(realm).intermediate === oldIntermediate,
          '3. a tier the operation replaced comes back', three);
  const service = keystore.pkiFor(pki.SERVICE_SCOPE);
  const threeB = await failing(scope, '3b a tier superseded',
    function () {
      const now = Object.assign({}, pki.rawRowFor(realm),
                                { intermediate: fake });
      delete now.tiers;
      keystore.attachPki(realm, now);
      // The supersession a rebuild writes, on the Root's list.
      const root = Object.assign({}, keystore.pkiFor(pki.SERVICE_SCOPE));
      const lists = Object.assign({}, root.revoked || {});
      lists.p3test = [{ serialHex: oldIntermediate.serialHex,
                        reason: 'superseded',
                        revokedAt: new Date().toISOString() }];
      root.revoked = lists;
      delete root.tiers;
      keystore.attachPki(pki.SERVICE_SCOPE, root);
      return Promise.resolve();
    });
  t.check(threeB === 'rolledBack' &&
          pki.rawRowFor(realm).intermediate === fake,
          '3. a tier another row revoked does NOT come back: the ' +
          'replacement stays', threeB);
  // Back to the real tier, outside any unit, and the test entry off the
  // Root's list, so the rest of this file sees a whole branch.
  const repaired = Object.assign({}, pki.rawRowFor(realm),
                                 { intermediate: oldIntermediate });
  delete repaired.tiers;
  keystore.attachPki(realm, repaired);
  const root = Object.assign({}, keystore.pkiFor(pki.SERVICE_SCOPE));
  root.revoked = Object.assign({}, root.revoked || {});
  delete root.revoked.p3test;
  delete root.tiers;
  keystore.attachPki(pki.SERVICE_SCOPE, root);
  t.check(!!service, '3. the service row was there to supersede on');

  // 4. A real rebuild, then a failure.
  const was = pki.rawRowFor(realm).intermediate;
  const four = await failing(scope, '4 a rebuild', function () {
    return realms.run(realms.get(realm), function () {
      return pki.buildChain(realm);
    });
  });
  const nowRow = pki.rawRowFor(realm);
  t.check(four === 'rolledBack' && nowRow.intermediate !== was &&
          !!nowRow.issuing && !!nowRow.issuing[USE],
          '4. a rebuild superseded what it replaced, so its operation\'s ' +
          'failure keeps the new branch', four);
  const anchors = pki.trustAnchorsFor(realm) || [];
  t.check(anchors.length > 0,
          '4. and the realm still has a chain to the Root',
          String(anchors.length));

  // 6. Concurrency: an issuer on top of an open change.
  let releaseFirst = null;
  const gate = new Promise(function (resolve) {
    releaseFirst = resolve;
  });
  const firstDone = scope.unit('6 a change', async function () {
    const now = Object.assign({}, pki.rawRowFor(realm),
                              { p3marker: 'first' });
    delete now.tiers;
    keystore.attachPki(realm, now);
    await gate;
    throw new Error('6: the change fails');
  }).then(function () {
    return 'committed';
  }, function () {
    return 'rolledBack';
  });
  let second = null;
  let hasIssued = null;
  const issuedOnTop = new Promise(function (resolve) {
    hasIssued = resolve;
  });
  const secondDone = scope.unit('6 an issuer', async function () {
    try {
      second = await issueIn(pki, realm, 'p3-carol');
    } finally {
      hasIssued();
    }
  }).then(function () {
    return 'committed';
  }, function (e) {
    return e && e.status === HttpStatus.SERVICE_UNAVAILABLE ? 'refused' :
      'rolledBack';
  });
  // Issued on the open change, however long the signature takes.
  await issuedOnTop;
  releaseFirst();
  const outcomes = [await firstDone, await secondDone];
  const after6 = pki.rawRowFor(realm);
  t.check(outcomes[0] === 'rolledBack' && outcomes[1] === 'refused' &&
          second && !(after6.certs || {})[second.slot] &&
          after6.p3marker === undefined,
          '6. an issuer on top of a change that is rolled back is rolled ' +
          'back with it and answered 503, and its slot is gone',
          JSON.stringify(outcomes));

  // 8. One enrollment in flight, and then failing.
  const enrolled = async function (name) {
    const pair = require('crypto').generateKeyPairSync('ec',
      { namedCurve: 'P-256' });
    return pki.issueEnrolled(realm, ENROLLED, {
      profile: 'tls-client', subject: 'CN=' + name, identifier: name,
      subjectKind: 'person', days: 1,
      publicKeyPem: pair.publicKey.export({ type: 'spki', format: 'pem' }) });
  };
  let failNow = null;
  const failGate = new Promise(function (resolve) {
    failNow = resolve;
  });
  let doomed = null;
  let signed = null;
  const whenSigned = new Promise(function (resolve) {
    signed = resolve;
  });
  const failed = failing(scope, '8 an enrollment that fails',
    async function () {
      doomed = await enrolled('p3-doomed');
      signed();
      await failGate;
    });
  await whenSigned;
  const others = Array.from({ length: 10 }, function (_none, i) {
    let made = null;
    return scope.unit('8 another ' + i, async function () {
      made = await enrolled('p3-other' + i);
    }).then(function () {
      return made && made.ok ? made.serialHex : 'not issued';
    }, function (e) {
      return 'refused ' + (e && e.status);
    });
  });
  others.push(scope.unit('8 a revocation', async function () {
    await revocation.revoke(realm, USE, { serialHex: '8a8a8a',
      reason: 'superseded', subject: 'CN=p3', note: 'the test' });
  }).then(function () {
    return 'revoked';
  }, function (e) {
    return 'refused ' + (e && e.status);
  }));
  const early = await Promise.race([Promise.all(others),
    new Promise(function (resolve) {
      setTimeout(resolve, 5000, null);
    })]);
  failNow();
  const ended = await failed;
  const answers = await Promise.all(others);
  const register = issuedSerials(pki.rawRowFor(realm));
  t.check(!!early && ended === 'rolledBack' && answers[10] === 'revoked' &&
          answers.slice(0, 10).every(function (serial) {
            return register.indexOf(serialOf(serial)) >= 0;
          }) && register.indexOf(serialOf(doomed.serialHex)) >= 0 &&
          JSON.stringify(pki.rawRowFor(realm).revoked).toLowerCase()
            .indexOf('8a8a8a') >= 0,
          '8. an enrollment that fails neither holds nor rolls back the ' +
          'others of its realm, and every serial signed is recorded',
          JSON.stringify([!!early, ended, answers]));
  // What was signed and never answered for can still be revoked.
  const unanswered = (pki.rawRowFor(realm).issuedKeyPairs || []).find(
    function (one) {
      return serialOf(one.serialHex) === serialOf(doomed.serialHex);
    });
  await revocation.revoke(realm, ENROLLED, { serialHex: unanswered.serialHex,
    reason: 'keyCompromise', subject: unanswered.subject, note: 'the test' });
  t.check(unanswered.identifier === 'p3-doomed' && unanswered.notAfter &&
          unanswered.useCase === ENROLLED &&
          !!revocation.isRevoked(realm, ENROLLED, doomed.serialHex),
          '8. and the certificate of the one that failed is listed with ' +
          'whose it was, and can be revoked', JSON.stringify(unanswered));

  // 9. A hold on the Root's list and on the process branch's row.
  const HOLD = '9a9a9a';
  const ROOT_ROWS = [pki.SERVICE_SCOPE, pki.PROCESS_SCOPE];
  const holds = function (id) {
    return (((pki.rawRowFor(id) || {}).revoked || {}).root || []).some(
      function (one) {
        return serialOf(one.serialHex) === HOLD;
      });
  };
  t.check((await pki.ensureScope(pki.PROCESS_SCOPE)).ok,
          '9. the process branch has a row');
  ROOT_ROWS.forEach(function (id) {
    const row = pki.rawRowFor(id);
    row.revoked = Object.assign({}, row.revoked, {
      root: ((row.revoked || {}).root || []).concat([{ serialHex: HOLD,
        reason: 'certificateHold', reasonCode: 6, subject: 'CN=p3',
        revokedAt: '2026-01-02T03:04:05.000Z' }]) });
    pki.saveRow(id, row);
  });
  const nine = await failing(scope, '9 a release', function () {
    return Promise.resolve(revocation.release('', 'root', HOLD));
  });
  t.equal([nine].concat(ROOT_ROWS.map(holds)).join(), 'rolledBack,true,true',
          '9. a release whose operation is rolled back leaves the hold on ' +
          'both rows');
  const freed = await scope.unit('9 a release', function () {
    return Promise.resolve(revocation.release('', 'root', HOLD));
  });
  t.equal([freed.ok].concat(ROOT_ROWS.map(holds)).join(), 'true,false,false',
          '9. and one that commits takes it off both');
  log.debug("Leaving sections().");
}

async function realmCreation(t) {
  log.debug("Entering realmCreation().");
  const realms = require('../common/realms');
  const scope = require('../persistence/write_scope');
  const gone = 'p3-gone-' + nodeCrypto.randomBytes(3).toString('hex');
  const stays = 'p3-stays-' + nodeCrypto.randomBytes(3).toString('hex');
  const rolled = await failing(scope, '7 a realm create', function () {
    const made = realms.create({ id: gone, name: gone });
    return Promise.resolve(made);
  });
  t.check(rolled === 'rolledBack' && !realms.get(gone),
          '7. a realm created by an operation that is rolled back is ' +
          'removed again', rolled);
  const kept = await scope.unit('7 a realm create', function () {
    return Promise.resolve(realms.create({ id: stays, name: stays }));
  }).then(function () {
    return 'committed';
  }, function () {
    return 'rolledBack';
  });
  t.check(kept === 'committed' && !!realms.get(stays),
          '7. one whose operation commits stays', kept);
  if (realms.get(stays)) {
    realms.remove(stays);
  }
  log.debug("Leaving realmCreation().");
}

async function run(t) {
  log.debug("Entering run().");
  const pki = require('../common/pki');
  const keystore = require('../common/keystore');
  const realms = require('../common/realms');
  require('../persistence/persistence');
  const hadRoot = !!keystore.pkiFor(pki.SERVICE_SCOPE);
  const realm = 'p3-pki-' + nodeCrypto.randomBytes(3).toString('hex');
  realms.create({ id: realm, name: realm });
  try {
    await sections(t, realm);
    await realmCreation(t);
  } finally {
    // Whatever this file made, it removes: `run.js` runs every file in one
    // process, and a Root left behind is the Root `tests/pki.js` meets.
    keystore.attachPki(realm, null);
    if (realms.get(realm)) {
      realms.remove(realm);
    }
    if (!hadRoot && keystore.pkiFor(pki.SERVICE_SCOPE)) {
      keystore.attachPki(pki.SERVICE_SCOPE, null);
    }
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'unit_pki_atomicity',
  describe: 'a certificate authority\'s change is its operation\'s (#1590 ' +
            'P3): an issuance and a tier put back, a revocation and a ' +
            'serial kept, a rebuild past its supersession kept, a hierarchy ' +
            'built because it was needed kept, an issuer cascaded, and a ' +
            'realm created by a failed operation removed again',
  run: run
};
