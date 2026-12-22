// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: key_set_staged_rotation.js
//
// ===========================================================================
// A ROTATION OF A REALM'S KEY SET IS ALL OR NOTHING (#2781, found in the
// review of #2766).
//
// A signing rotation moved the refresh-token keys and then each grace
// group's units, each step a generation of its own, so a refusal part way
// left the earlier keys moved; the credential signers joined one family at
// a time. Now every key is made first, every step is applied to one copy,
// and the copy is offered (or joined) ONCE. Each section below refuses at
// one step and checks the set is the one the realm had, or races two
// rotations and checks each key moved once:
//
//   S  THE SIGNING ROTATION. The refresh-token keys cannot be made; a unit's
//      fresh key cannot be made (an emergency, whose revocations and ended
//      sessions still stand); the one offer is refused — each leaves every
//      key where it was and offers nothing (or one thing). Then a rotation
//      that is taken moves everything in one offer, and one whose next-key
//      mint fails afterwards still stands.
//   R  RACES. Another process replaces the set while the copy is made: the
//      rotation is built again on that set and moves only what it had not
//      moved. Two rotations asked at once move each key once.
//   C  THE CREDENTIAL SIGNERS. A family that cannot be made joins nothing,
//      and gives its claims back so the next run is not kept waiting; a run
//      that succeeds joins every family in one write; two at once rotate
//      each family once.
//   E  THE REQUEST-DECRYPTION KEYS. A key that cannot be made, and a
//      refused offer, replace nothing; two at once replace each kind once.
//
// In a child process over an ldif store, as `unit_job_items.js` H is: the
// rotations change the process's own key set.
// ===========================================================================

const childProcess = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'key_set_staged_rotation',
  level: process.env.LOG_LEVEL || 'info' });

// The number of assertions the child makes; the parent checks they all ran.
const EXPECTED = 19;

// The child.
async function childMain() {
  log.debug("Entering childMain().");
  const out = [];
  const check = function (ok, what, detail) {
    out.push({ ok: !!ok, what: what, detail: String(detail || '') });
  };
  try {
    require('../common/protocol_stack');
    const realms = require('../common/realms');
    const helpers = require('../common/helpers');
    const keystore = require('../common/keystore');
    const stsCrypto = require('../common/crypto');
    const errorCodes = require('../common/error_codes');
    const audit = require('../common/audit');
    const authn = require('../authn/authn');
    const credentialSigner = require('../common/credential_signer');
    const signing = require('../common/signing_rotation');
    await require('../persistence/persistence').start();
    const REALM = realms.DEFAULT_ID;
    await realms.run(realms.DEFAULT_REALM, async function () {
      await signingSections(check, { helpers, keystore, stsCrypto,
        errorCodes, audit, authn, signing, REALM });
      await credentialSections(check, { helpers, keystore, stsCrypto,
        credentialSigner, REALM });
      await encryptionSections(check, { helpers, keystore, stsCrypto,
        REALM });
    });
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    check(false, 'the child threw', e && e.stack);
  }
  fs.writeSync(1, '\nRESULT ' + JSON.stringify(out) + '\n');
  log.debug("Leaving childMain().");
  process.exit(0);
}

// Every proposal the keystore is asked for while `fn` runs, by its reason;
// `decide(why, real, args)` may answer one itself.
async function proposals(keystore, fn, decide) {
  log.debug("Entering proposals().");
  const real = keystore.proposeKeySet;
  const whys = [];
  keystore.proposeKeySet = function (_realm, _keys, why) {
    whys.push(String(why));
    const args = arguments;
    if (decide) {
      const own = decide(String(why), function () {
        return real.apply(keystore, args);
      }, args);
      if (own) {
        return own;
      }
    }
    return real.apply(keystore, args);
  };
  let threw = null;
  let answer = null;
  try {
    answer = await fn();
  } catch (e) {
    log.debug("Caught in proposals(): " + ((e && e.message) || e));
    threw = e;
  } finally {
    keystore.proposeKeySet = real;
  }
  log.debug("Leaving proposals(). " + whys.length + ".");
  return { whys: whys, threw: threw, answer: answer };
}

// A key-pair generator that refuses where `refuse(args, n)` says so.
async function refusingKeys(stsCrypto, refuse, fn) {
  log.debug("Entering refusingKeys().");
  const real = stsCrypto.generateKeyPairAsync;
  let n = 0;
  stsCrypto.generateKeyPairAsync = function () {
    n += 1;
    if (refuse(arguments, n)) {
      return Promise.reject(new Error('the test refused this key'));
    }
    return real.apply(stsCrypto, arguments);
  };
  try {
    const answer = await fn();
    log.debug("Leaving refusingKeys().");
    return answer;
  } finally {
    stsCrypto.generateKeyPairAsync = real;
  }
}

async function signingSections(check, m) {
  log.debug("Entering signingSections().");
  const { helpers, keystore, errorCodes, audit, authn, signing, REALM } = m;
  const keysNow = function () {
    return helpers.stsKeysFor.of(REALM);
  };
  // What a rotation changes: the refresh-token set, every unit's current
  // key, and the generation.
  const picture = function () {
    const keys = keysNow();
    return {
      refresh: helpers.refreshTokenKeysFor(keys).secretKid,
      units: helpers.signingUnitsOf(keys).map(function (u) {
        return u.unit + '=' + u.kid;
      }).join(','),
      unitNames: helpers.signingUnitsOf(keys).map(function (u) {
        return u.unit;
      }),
      generation: Number(keys.generations && keys.generations.generation)
    };
  };
  const same = function (a, b) {
    return a.refresh === b.refresh && a.units === b.units &&
           a.generation === b.generation;
  };
  // Every unit has a next key, so a plain rotation mints nothing first.
  await helpers.ensureNextGenerations(REALM, {});

  // S1. THE REFRESH-TOKEN KEYS CANNOT BE MADE.
  let before = picture();
  const makeRefresh = helpers.makeRefreshTokenEncryptionKeysAsync;
  helpers.makeRefreshTokenEncryptionKeysAsync = function () {
    return Promise.reject(new Error('the test refused the refresh keys'));
  };
  let seen = null;
  try {
    seen = await proposals(keystore, function () {
      return signing.rotate(REALM, { reason: 'the test' });
    });
  } finally {
    helpers.makeRefreshTokenEncryptionKeysAsync = makeRefresh;
  }
  check(seen.threw && errorCodes.codeOf(seen.threw) === 'STS-KEYS-0063' &&
        seen.whys.length === 0 && same(before, picture()),
        'S1. refresh-token keys that cannot be made: the rotation throws ' +
        'STS-KEYS-0063, offers nothing and moves nothing',
        JSON.stringify([String(seen.threw), seen.whys, before, picture()]));

  // S3. THE ONE OFFER IS REFUSED.
  before = picture();
  seen = await proposals(keystore, function () {
    return signing.rotate(REALM, { reason: 'the test' });
  }, function () {
    return Promise.resolve({ ok: false, reason: 'store',
                             why: 'the test' });
  });
  check(seen.threw && seen.whys.length === 1 &&
        /refresh-token keys/.test(seen.whys[0]) &&
        before.unitNames.every(function (unit) {
          return seen.whys[0].indexOf(unit) >= 0;
        }) && same(before, picture()),
        'S3. the refresh-token keys and every unit are ONE offer, and ' +
        'refused it moves nothing',
        JSON.stringify([seen.whys, before, picture()]));

  // S4. TAKEN: everything moves in that one offer.
  before = picture();
  seen = await proposals(keystore, function () {
    return signing.rotate(REALM, { reason: 'the test' });
  });
  let after = picture();
  const rotations = seen.whys.filter(function (why) {
    return /rotation of/.test(why);
  });
  check(!seen.threw && rotations.length === 1 &&
        after.refresh !== before.refresh &&
        before.units.split(',').every(function (one) {
          return after.units.split(',').indexOf(one) < 0;
        }),
        'S4. a rotation that is taken moves the refresh-token keys and ' +
        'every unit in one offer',
        JSON.stringify([String(seen.threw), seen.whys, before, after]));
  check(helpers.signingUnitsOf(keysNow()).every(function (u) {
    return helpers.standbyOf(keysNow(), u.unit).some(function (one) {
      return one.role === 'next';
    });
  }), 'S4. and every unit rotated has a next key again');

  // S5. THE NEXT-KEY MINT AFTER IT FAILS: the rotation stands.
  before = picture();
  seen = await proposals(keystore, function () {
    return signing.rotate(REALM, { reason: 'the test' });
  }, function (why) {
    return /next key minted/.test(why)
      ? Promise.resolve({ ok: false, reason: 'store', why: 'the test' })
      : null;
  });
  after = picture();
  check(!seen.threw && seen.answer && seen.answer.rotated.length > 1 &&
        after.refresh !== before.refresh && after.units !== before.units,
        'S5. a next-key mint refused after the rotation was taken does not ' +
        'make the rotation refused: its keys have moved',
        JSON.stringify([String(seen.threw), seen.whys, before, after]));
  // The mint the refusal skipped, made now.
  await helpers.ensureNextGenerations(REALM, {});

  // R1. ANOTHER PROCESS REPLACES THE SET WHILE THE COPY IS MADE: here, a
  // set whose refresh-token keys are a different set, one generation up.
  before = picture();
  const held = JSON.parse(JSON.stringify(keystore.sharedBlobFor(REALM)));
  const retired = held.generations.retiredRefresh;
  const theirs = retired[retired.length - 1];
  held.generations.generation = Number(held.generations.generation) + 1;
  held.refreshTokenEncKeys = theirs.keys;
  let raced = false;
  seen = await proposals(keystore, function () {
    return signing.rotate(REALM, { reason: 'the test' });
  }, function (why, real) {
    if (raced || !/rotation of/.test(why)) {
      return null;
    }
    raced = true;
    keystore.adoptShared(REALM, held);
    return real();
  });
  after = picture();
  const rotatedUnits = ((seen.answer && seen.answer.rotated) || [])
    .map(function (one) {
      return one.unit;
    });
  check(!seen.threw && raced && after.refresh === theirs.kid &&
        rotatedUnits.indexOf('refresh:enc') < 0 &&
        before.unitNames.every(function (unit) {
          return rotatedUnits.filter(function (one) {
            return one === unit;
          }).length === 1;
        }) && after.generation > held.generations.generation,
        'R1. a set another process installed while the copy was made: the ' +
        'rotation is built again on it, keeps its refresh-token keys, and ' +
        'moves every unit once',
        JSON.stringify([String(seen.threw), seen.whys, rotatedUnits,
                        theirs.kid, before, after]));

  // R2. TWO ROTATIONS ASKED AT ONCE move each key once.
  before = picture();
  const both = await Promise.all([
    signing.rotate(REALM, { reason: 'the test, first' }),
    signing.rotate(REALM, { reason: 'the test, second' })]);
  after = picture();
  const moved = both[0].rotated.concat(both[1].rotated).map(function (one) {
    return one.unit;
  });
  check(['refresh:enc'].concat(before.unitNames).every(function (unit) {
    return moved.filter(function (one) {
      return one === unit;
    }).length === 1;
  }) && after.refresh !== before.refresh,
        'R2. two rotations asked of the same keys at once move each key ' +
        'once',
        JSON.stringify([moved, before, after]));
  await helpers.ensureNextGenerations(REALM, {});

  // S2. AN EMERGENCY WHOSE SECOND FRESH KEY CANNOT BE MADE. Last of the
  // signing sections: it revokes the current certificates for real.
  before = picture();
  const ended = [];
  const endEvery = authn.endEverySessionIn;
  authn.endEverySessionIn = function (realmId) {
    ended.push(String(realmId));
    return [];
  };
  const rows = [];
  const record = audit.record;
  audit.record = function (row) {
    if (row && row.action === 'keys.rotate.emergency') {
      rows.push(row);
    }
    return record.apply(audit, arguments);
  };
  try {
    seen = await refusingKeys(m.stsCrypto, function (_args, n) {
      return n === 2;
    }, function () {
      return proposals(keystore, function () {
        return signing.rotate(REALM, { reason: 'the test',
                                       units: before.unitNames,
                                       emergency: true });
      });
    });
  } finally {
    authn.endEverySessionIn = endEvery;
    audit.record = record;
  }
  check(seen.threw && errorCodes.codeOf(seen.threw) === 'STS-KEYS-0063' &&
        seen.whys.length === 0 && same(before, picture()),
        'S2. an emergency whose second fresh key cannot be made offers ' +
        'nothing and moves nothing',
        JSON.stringify([String(seen.threw), seen.whys, before, picture()]));
  check(ended.length === 1 && rows.length === 1 &&
        rows[0].outcome === 'failure' &&
        rows[0].errorCode === 'STS-KEYS-0063' &&
        Array.isArray(rows[0].detail.compromised),
        'S2. and its revocations and ended sessions stand: every session ' +
        'ended, and the refusal recorded with what was revoked',
        JSON.stringify([ended, rows]));
  log.debug("Leaving signingSections().");
}

async function credentialSections(check, m) {
  log.debug("Entering credentialSections().");
  const { helpers, keystore, credentialSigner, REALM } = m;
  const specs = helpers.CURVE_KEY_SPECS;
  const keys = helpers.stsKeysFor.of(REALM);
  // Two key families, made as a credential would make them.
  await credentialSigner.signerForAsync(keys, 'ES256', { curveSpecs: specs });
  await credentialSigner.signerForAsync(keys, 'ES384', { curveSpecs: specs });
  const current = function () {
    return ['ES256', 'ES384'].map(function (family) {
      const one = credentialSigner.credentialFamilies(keys)
        .filter(function (row) {
          return row.familySlot === family;
        })[0];
      return one ? one.current.publicJwk.kid : '';
    });
  };
  const rowsOf = function (kids) {
    return [{ familySlot: 'ES256', fromKid: kids[0] },
            { familySlot: 'ES384', fromKid: kids[1] }];
  };
  const counting = async function (fn) {
    // The one door a join writes through since #3068.
    const join = keystore.joinCredentialSigners;
    let calls = 0;
    keystore.joinCredentialSigners = function () {
      calls += 1;
      return join.apply(keystore, arguments);
    };
    let threw = null;
    let answer = null;
    try {
      answer = await fn();
    } catch (e) {
      log.debug("Caught in counting(): " + ((e && e.message) || e));
      threw = e;
    } finally {
      keystore.joinCredentialSigners = join;
    }
    return { calls: calls, threw: threw, answer: answer };
  };
  let before = current();
  check(before[0] && before[1], 'C0. two credential-signer families',
        JSON.stringify(before));

  // C1. THE SECOND FAMILY CANNOT BE MADE.
  // The families are made in the order named: ES256, then ES384.
  let seen = await refusingKeys(m.stsCrypto, function (_args, n) {
    return n === 2;
  }, function () {
    return counting(function () {
      return credentialSigner.rotateFamiliesAsync(keys, rowsOf(before),
                                                  specs);
    });
  });
  check(seen.threw && seen.calls === 0 &&
        JSON.stringify(current()) === JSON.stringify(before),
        'C1. a family that cannot be made joins nothing: the first ' +
        'family\'s new key is not joined either',
        JSON.stringify([String(seen.threw), seen.calls, before, current()]));

  // C2. THE NEXT RUN, AT ONCE: one write for both.
  const started = Date.now();
  seen = await counting(function () {
    return credentialSigner.rotateFamiliesAsync(keys, rowsOf(before), specs);
  });
  let after = current();
  check(!seen.threw && seen.calls === 1 && seen.answer.rotated.length === 2 &&
        after[0] !== before[0] && after[1] !== before[1],
        'C2. the next run rotates both families and joins them in one write',
        JSON.stringify([String(seen.threw), seen.calls, before, after]));
  check(Date.now() - started < 10000,
        'C2. and is not kept waiting on the claims the refused run took',
        String(Date.now() - started) + 'ms');

  // C3. TWO RUNS FROM THE SAME KEYS AT ONCE.
  before = after;
  seen = await counting(function () {
    return Promise.all([
      credentialSigner.rotateFamiliesAsync(keys, rowsOf(before), specs),
      credentialSigner.rotateFamiliesAsync(keys, rowsOf(before), specs)]);
  });
  after = current();
  const rotated = seen.answer ? seen.answer[0].rotated
    .concat(seen.answer[1].rotated) : [];
  check(!seen.threw && seen.calls === 1 && rotated.length === 2 &&
        after[0] !== before[0] && after[1] !== before[1],
        'C3. two runs from the same keys at once rotate each family once',
        JSON.stringify([String(seen.threw), seen.calls, rotated]));
  log.debug("Leaving credentialSections().");
}

async function encryptionSections(check, m) {
  log.debug("Entering encryptionSections().");
  const { helpers, keystore, REALM } = m;
  const DAY_MS = 86400000;
  const keys = function () {
    return helpers.stsKeysFor.of(REALM);
  };
  helpers.requestObjectKeysFor(keys());
  helpers.requestEncryptionKeyFor(keys());
  const kids = function () {
    return helpers.encryptionKeysHeld(keys()).filter(function (one) {
      return one.kind === 'ro' || one.kind === 'vci';
    }).map(function (one) {
      return one.kind + '=' + one.kid;
    }).sort().join(',');
  };
  let before = kids();
  check(/ro=/.test(before) && /vci=/.test(before),
        'E0. the request object and OpenID4VCI keys are held', before);

  // E1. THE SECOND KEY CANNOT BE MADE.
  let seen = await refusingKeys(m.stsCrypto, function (_args, n) {
    return n === 2;
  }, function () {
    return proposals(keystore, function () {
      return helpers.rotateEncryptionKeys(REALM, ['ro', 'vci'], DAY_MS,
                                          'the test');
    });
  });
  check(seen.threw && seen.whys.length === 0 && kids() === before,
        'E1. a request-decryption key that cannot be made replaces none ' +
        'of them', JSON.stringify([String(seen.threw), seen.whys, kids()]));

  // E2. THE OFFER IS REFUSED.
  seen = await proposals(keystore, function () {
    return helpers.rotateEncryptionKeys(REALM, ['ro', 'vci'], DAY_MS,
                                        'the test');
  }, function () {
    return Promise.resolve({ ok: false, reason: 'store', why: 'the test' });
  });
  check(seen.answer && seen.answer.ok === false && seen.whys.length === 1 &&
        kids() === before,
        'E2. both kinds are one offer, and refused it replaces neither',
        JSON.stringify([seen.answer, seen.whys, kids()]));

  // E3. TWO AT ONCE.
  const both = await Promise.all([
    helpers.rotateEncryptionKeys(REALM, ['ro', 'vci'], DAY_MS, 'first'),
    helpers.rotateEncryptionKeys(REALM, ['ro', 'vci'], DAY_MS, 'second')]);
  const replaced = both[0].rotated.concat(both[1].rotated).map(function (r) {
    return r.kind;
  }).sort().join(',');
  const after = kids();
  check(both[0].ok && both[1].ok && replaced === 'ro,vci' &&
        after.split(',').every(function (one) {
          return before.split(',').indexOf(one) < 0;
        }),
        'E3. two rotations asked of the same keys at once replace each ' +
        'kind once', JSON.stringify([replaced, before, after]));
  const retired = helpers.retiredEncryptionKeysFor('ro', keys());
  check(retired.some(function (one) {
    return before.indexOf('ro=' + one.rsa.publicJwk.kid) >= 0;
  }), 'E3. and the key replaced is retired, still decrypting');
  log.debug("Leaving encryptionSections().");
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-kssr-'));
  const child = childProcess.spawnSync(process.execPath, [__filename], {
    env: Object.assign({}, process.env, { KEY_SET_STAGED_CHILD: '1',
      STS_PERSISTENCE_MODE: 'ldif', STS_PERSISTENCE_DATA_DIR: dir,
      STS_PERSISTENCE_WRITE_DELAY: '0' }),
    encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 300000 });
  fs.rmSync(dir, { recursive: true, force: true });
  const line = /RESULT (.*)/.exec(child.stdout || '');
  const rows = line ? JSON.parse(line[1]) : [];
  rows.forEach(function (row) {
    t.check(row.ok, row.what, row.detail);
  });
  t.equal(rows.length, EXPECTED, 'every assertion of the child ran',
          String(child.stderr || '').slice(-500));
  log.debug("Leaving run().");
}

module.exports = {
  name: 'key_set_staged_rotation',
  describe: 'a rotation of a realm\'s key set is all or nothing (#2781): ' +
            'the signing, credential-signer and request-decryption ' +
            'rotations refused at each step move nothing, and two at once ' +
            'move each key once',
  run: run
};

if (process.env.KEY_SET_STAGED_CHILD === '1') {
  childMain();
}
