// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: pki_hsm_key_destroy.js
//
// ===========================================================================
// A SUPERSEDED CA KEY IN THE HSM IS DESTROYED AFTER A GRACE PERIOD (#2354):
// `common/pki.js`'s register (`hsmCaKeys` on the service row),
// `sweepHsmCaKeys()` and `destroySupersededHsmCaKey()`, the
// `pki.hsm-key-destroy` job in `common/key_renewal.ts`, `crypto.js`'s
// `destroyHsmKeyAsync()` and `pki_merge.js`'s `mergeHsmCaKeys()`.
//
// In a CHILD PROCESS per token (the keystore and the hierarchy are the
// process's), the protocol stack loaded and the keystore persisting into a
// store held in memory, CA keys made in the token from the start:
//
//   * `fake`: keys.signingKeyToken on the fake binding
//     (`tests/tools/fake-pkcs11.js`);
//   * `softhsm`: the same on SoftHSM2, where the image has it (SKIPPED, not
//     passed, where it does not).
//
// Asserted, on each:
//   A. every CA key made in the token is in the register as it is made,
//      and three branches built AT ONCE each enter all of theirs.
//   B. a reissued Issuing CA's old key is found superseded by the sweep,
//      waits for its grace AND its certificate's expiry, is reported in
//      `tree.caKeys.pendingDestruction` with its object label, and is
//      refused before then (STS-PKI-0332) with its objects still there.
//   C. past both, the job destroys it — every object under its CKA_ID —
//      and nothing else: every key a CA holds is still in the token and a
//      CRL is still signed by the new Issuing CA.
//   D. a key a CA holds is refused even when its entry says it is due
//      (STS-PKI-0332), and kept.
//   E. a cleared branch (what a removed realm leaves) is superseded whole.
//   F. a key whose token cannot be reached fails (STS-PKI-0331): the entry
//      records the error and the run fails with its code; the next run
//      tries again.
//   G. `pki.hsmKeyDestroyGraceDays` 0 destroys nothing and turns the job
//      off, saying why.
// And in this process:
//   H. the register's merge: a stale copy or a rolled-back row that lacks
//      an entry cannot remove it, a destroyed entry may go, two nodes'
//      additions from one base are both kept, and two copies of one entry
//      are combined field by field.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'pki_hsm_key_destroy',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function childMain() {
  const ROOT = process.env.HK_ROOT;
  const OUT = process.env.HK_OUT;
  const DIR = process.env.HK_DIR;
  const WHICH = process.env.HK_WHICH;
  const fs = require('fs');
  const nodeCrypto = require('crypto');
  const childProcess = require('child_process');
  const findings = [];
  const tag = WHICH + ': ';
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: tag + what,
                    detail: detail === undefined ? '' : String(detail) });
  }

  const rows = new Map();
  const store = {
    loadKeys: function () {
      return Promise.resolve(Array.from(rows.entries()).map(function (p) {
        return { realm: p[0], material: p[1] };
      }));
    },
    loadKey: function (key) {
      return Promise.resolve(rows.has(key) ? rows.get(key) : null);
    },
    saveKeys: function (key, text) {
      rows.set(key, text);
      return Promise.resolve();
    },
    deleteKeys: function (key) {
      rows.delete(key);
      return Promise.resolve();
    },
    mergeKeys: function (key, text, merge) {
      return Promise.resolve().then(function () {
        const current = rows.has(key) ? rows.get(key) : null;
        const next = current === null ? text : merge(current);
        if (next !== null && next !== undefined) {
          rows.set(key, next);
        }
        return { material: rows.get(key) };
      });
    }
  };

  const pinFile = DIR + '/pin';
  const kekFile = DIR + '/kek';
  fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                   { mode: 0o600 });
  fs.writeFileSync(pinFile, '4321');
  process.env.STS_KEYS_SOURCE = 'persisted';
  process.env.STS_KEYS_KEK_PROVIDER = 'file';
  process.env.STS_KEYS_KEK_FILE = kekFile;
  process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS = 'true';
  process.env.STS_KEYS_PKCS11_PIN_PROVIDER = 'file';
  process.env.STS_KEYS_PKCS11_PIN_REF = pinFile;

  let binding = null;
  if (WHICH === 'softhsm') {
    const conf = DIR + '/softhsm2.conf';
    fs.mkdirSync(DIR + '/tokens');
    fs.writeFileSync(conf, 'directories.tokendir = ' + DIR + '/tokens\n' +
                     'objectstore.backend = file\n');
    process.env.SOFTHSM2_CONF = conf;
    childProcess.execFileSync('softhsm2-util', ['--init-token', '--free',
      '--label', 'signing', '--so-pin', '5678', '--pin', '4321'],
      { stdio: 'ignore', env: process.env });
    binding = require(process.env.HK_PKCS11JS);
    process.env.STS_KEYS_PKCS11_MODULE = process.env.HK_SOFTHSM_MODULE;
  } else {
    binding = require(ROOT + '/tests/tools/fake-pkcs11.js').fakeBinding({
      tokens: [{ label: 'signing', pin: '4321' }] });
    process.env.STS_KEYS_PKCS11_MODULE = '/fake/libfake-pkcs11.so';
  }
  process.env.STS_KEYS_SIGNING_KEY_TOKEN = 'pkcs11:token=signing';

  const DAY = 86400000;
  const CKA_ID = 0x102;

  (async function () {
    const secrets = require(ROOT + '/common/secrets');
    secrets.setSdkLoader(function (name) {
      if (name === 'pkcs11js') {
        return binding;
      }
      throw new Error('Cannot find module \'' + name + '\'');
    });
    require(ROOT + '/common/protocol_stack');
    const keystore = require(ROOT + '/common/keystore');
    const helpers = require(ROOT + '/common/helpers');
    const config = require(ROOT + '/common/config');
    const pki = require(ROOT + '/common/pki');
    const revocation = require(ROOT + '/common/pki_revocation');
    const stsCrypto = require(ROOT + '/common/crypto');
    const errorCodes = require(ROOT + '/common/error_codes');
    const keyRenewal = require(ROOT + '/common/key_renewal');
    keystore.setStore(store);
    await keystore.start();
    const started = await pki.start({
      realmIds: [''],
      keySetFor: function (id) {
        return helpers.stsKeysFor.of(id);
      }
    });
    const token = secrets.heldSigningToken().token;
    const objectsOf = function (id) {
      const ids = String(id).split('+');
      return ids.reduce(function (n, one) {
        return n + token.find([{ type: CKA_ID,
                                 value: Buffer.from(one, 'hex') }]).length;
      }, 0);
    };
    const register = function () {
      return (pki.serviceRow() || {}).hsmCaKeys || {};
    };
    const idOf = function (tier) {
      const ref = stsCrypto.hsmRefOf(tier.privateKeyPem);
      return ref ? String(ref.id) : '';
    };
    const stateOf = function (id, nowMs) {
      const one = pki.hsmCaKeyPlan(nowMs).keys.filter(function (k) {
        return k.id === id;
      })[0];
      return one || null;
    };

    // ------------------------------------------------------------ A
    const current = pki.currentHsmCaKeys();
    const missing = Array.from(current.keys()).filter(function (id) {
      return !register()[id];
    });
    note(started.ok && current.size >= 4 && missing.length === 0,
         'A1. every CA key made in the token is in the register as it is ' +
         'made', current.size + ' key(s) held, ' + missing.length +
         ' missing');
    const built = await Promise.all(['hk-one', 'hk-two', 'hk-three']
      .map(function (id) {
        return pki.buildScope(id, {});
      }));
    const afterBuilds = pki.currentHsmCaKeys();
    const unentered = Array.from(afterBuilds.keys()).filter(function (id) {
      return !register()[id];
    });
    note(built.every(function (one) {
      return one && one.ok;
    }) && afterBuilds.size >= current.size + 6 && unentered.length === 0,
         'A2. three branches built at once each enter every key they make',
         afterBuilds.size + ' key(s) held, ' + unentered.length +
         ' not entered: ' + JSON.stringify(built.map(function (one) {
           return one && one.errors;
         })));

    // ------------------------------------------------------------ B
    const oldJose = pki.rawRowFor('').issuing.jose;
    const oldId = idOf(oldJose);
    const reissued = await pki.reissueUseCase('', 'jose');
    const now = Date.now();
    const swept = pki.sweepHsmCaKeys(now);
    const waiting = stateOf(oldId, now);
    note(reissued && reissued.ok && oldId && waiting &&
         waiting.state === 'waiting' && swept.due.indexOf(oldId) < 0,
         'B1. a reissued Issuing CA\'s old key is superseded and waits',
         JSON.stringify(waiting));
    const notAfterMs = new Date(oldJose.notAfter).getTime();
    note(waiting && new Date(waiting.destroyAfter).getTime() ===
         Math.max(new Date(waiting.supersededAt).getTime() + 30 * DAY,
                  notAfterMs) &&
         waiting.notAfter === new Date(notAfterMs).toISOString(),
         'B2. it waits for the later of its grace and its certificate\'s ' +
         'expiry', JSON.stringify(waiting));
    const view = pki.describeTree(['']).caKeys;
    const listed = (view.pendingDestruction || []).filter(function (one) {
      return one.objectLabel === 'sts-ca-default-issuing-jose';
    });
    note(view.destroyGraceDays === 30 && listed.length === 1 &&
         listed[0].destroyAfter === waiting.destroyAfter,
         'B3. the PKI view lists it, with its object label and when it goes',
         JSON.stringify(view.pendingDestruction));
    const early = await pki.destroySupersededHsmCaKey(oldId, now);
    note(early.ok === false && errorCodes.codeOf(early) === 'STS-PKI-0332' &&
         objectsOf(oldId) === 2,
         'B4. before then it is refused (STS-PKI-0332) and both halves stay',
         JSON.stringify(early.errors) + ' objects=' + objectsOf(oldId));

    // ------------------------------------------------------------ C
    const later = notAfterMs + DAY;
    const heldBefore = pki.currentHsmCaKeys();
    const ran = await keyRenewal.destroySupersededHsmKeys({
      nowMs: function () {
        return later;
      }
    });
    const gone = (ran.destroyed || []).filter(function (one) {
      return one.id === oldId;
    })[0];
    note(gone && gone.objects === 2 && objectsOf(oldId) === 0 &&
         stateOf(oldId, later).state === 'destroyed',
         'C1. past both, the job destroys every object under its CKA_ID',
         JSON.stringify(ran));
    const lost = Array.from(heldBefore.keys()).filter(function (id) {
      return objectsOf(id) !== 2;
    });
    note(lost.length === 0 && (ran.destroyed || []).every(function (one) {
      return !heldBefore.has(one.id);
    }), 'C2. and nothing a CA holds: every current key is still in the ' +
        'token', lost.join(', '));
    const crl = await revocation.buildCrl('', 'jose');
    note(crl && crl.ok, 'C3. the new Issuing CA still signs its CRL',
         JSON.stringify(crl && crl.errors));

    // ------------------------------------------------------------ D
    const heldId = idOf(pki.rawRowFor('').issuing.jose);
    const forged = Object.assign({}, register());
    forged[heldId] = Object.assign({}, forged[heldId], {
      supersededAt: 1, notAfter: '2000-01-01T00:00:00.000Z' });
    keystore.attachPki(pki.SERVICE_SCOPE, Object.assign({},
      pki.serviceRow(), { hsmCaKeys: forged }));
    const refused = await pki.destroySupersededHsmCaKey(heldId, later);
    note(refused.ok === false &&
         errorCodes.codeOf(refused) === 'STS-PKI-0332' &&
         objectsOf(heldId) === 2,
         'D1. a key a CA holds is refused (STS-PKI-0332) and kept, whatever ' +
         'its entry says', JSON.stringify(refused.errors));
    pki.sweepHsmCaKeys(later);
    note(stateOf(heldId, later).state === 'current',
         'D2. and the sweep sets it current again',
         JSON.stringify(stateOf(heldId, later)));

    // ------------------------------------------------------------ E
    const branch = pki.rawRowFor('hk-three');
    const branchIds = [idOf(branch.intermediate)].concat(
      Object.keys(branch.issuing).map(function (id) {
        return idOf(branch.issuing[id]);
      })).filter(Boolean);
    pki.clearChain('hk-three');
    pki.sweepHsmCaKeys(later);
    note(branchIds.length >= 2 && branchIds.every(function (id) {
      const one = stateOf(id, later);
      return one && one.state !== 'current';
    }), 'E1. a cleared branch is superseded whole',
         branchIds.length + ' key(s)');

    // ------------------------------------------------------------ F
    const victim = branchIds[0];
    const broken = Object.assign({}, register());
    const ref = stsCrypto.hsmRefOf(broken[victim].ref);
    ref.token = 'pkcs11:token=nosuch';
    broken[victim] = Object.assign({}, broken[victim], {
      ref: 'pkcs11-key:v1:' + Buffer.from(JSON.stringify(ref))
        .toString('base64url') });
    keystore.attachPki(pki.SERVICE_SCOPE, Object.assign({},
      pki.serviceRow(), { hsmCaKeys: broken }));
    const farther = later + 400 * DAY * 10;
    let threw = null;
    try {
      await keyRenewal.destroySupersededHsmKeys({
        nowMs: function () {
          return farther;
        }
      });
    } catch (e) {
      threw = e;
    }
    const failedEntry = register()[victim];
    note(threw && errorCodes.codeOf(threw) === 'STS-PKI-0331' &&
         failedEntry && !(Number(failedEntry.destroyedAt) > 0) &&
         failedEntry.failures === 1 && /nosuch|not opened/.test(
           failedEntry.lastError) && objectsOf(victim) === 2,
         'F1. a key whose token cannot be reached fails the run ' +
         '(STS-PKI-0331), is kept, and the entry records why',
         (threw && threw.message) + ' ' + JSON.stringify(failedEntry));
    const others = branchIds.slice(1);
    note(others.every(function (id) {
      return objectsOf(id) === 0;
    }), 'F2. the other keys due in that run are destroyed all the same',
         others.map(objectsOf).join(','));

    // ------------------------------------------------------------ G
    config.setOverride('pki.hsmKeyDestroyGraceDays', 0);
    const offWhy = keyRenewal.hsmDestroyOffReason();
    const none = pki.sweepHsmCaKeys(farther * 2);
    note(/hsmKeyDestroyGraceDays is 0/.test(offWhy) && none.due.length === 0,
         'G1. a grace of 0 destroys nothing and turns the job off',
         offWhy + ' due=' + none.due.length);
  })().catch(function (e) {
    note(false, 'the child ran to the end', e && e.stack);
  }).then(function () {
    fs.writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function runChild(which) {
  log.debug("Entering runChild(). " + which);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-hkdestroy-'));
  const out = path.join(dir, 'findings.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_(?!TEST_)|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + childMain.toString() + ')()'], {
      env: Object.assign(clean, {
        LOG_LEVEL: 'fatal', HK_ROOT: ROOT, HK_OUT: out, HK_DIR: dir,
        HK_WHICH: which,
        HK_PKCS11JS: process.env.STS_TEST_PKCS11JS ||
                     '/opt/pkcs11js/node_modules/pkcs11js',
        HK_SOFTHSM_MODULE: process.env.STS_TEST_SOFTHSM_MODULE ||
                           '/usr/lib/softhsm/libsofthsm2.so' }),
      encoding: 'utf8', timeout: 600000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in runChild(): " + ((e && e.message) || e));
    findings = null;
  }
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch (e) {
    log.debug("Caught in runChild(): " + ((e && e.message) || e));
  }
  log.debug("Leaving runChild().");
  return { findings: findings, result: result };
}

// Whether this image has SoftHSM2 and the binding.
function softHsmHere() {
  log.debug("Entering softHsmHere().");
  const module = process.env.STS_TEST_SOFTHSM_MODULE ||
                 '/usr/lib/softhsm/libsofthsm2.so';
  const binding = process.env.STS_TEST_PKCS11JS ||
                  '/opt/pkcs11js/node_modules/pkcs11js';
  let util = false;
  try {
    childProcess.execFileSync('softhsm2-util', ['--version'],
                              { stdio: 'ignore' });
    util = true;
  } catch (e) {
    log.debug("Caught in softHsmHere(): " + ((e && e.message) || e));
    util = false;
  }
  log.debug("Leaving softHsmHere().");
  return util && fs.existsSync(module) && fs.existsSync(binding);
}

// H. The register's merge, three copies of the service row at a time.
function mergeCases(t) {
  log.debug("Entering mergeCases().");
  const pkiMerge = require('../common/pki_merge');
  const entry = function (extra) {
    return Object.assign({ ref: 'pkcs11-key:v1:x', label: 'X CA',
                           seenAt: 100, currentAt: 100, supersededAt: 0,
                           destroyedAt: 0, checkedAt: 100, failures: 0,
                           lastError: '',
                           notAfter: '2030-01-01T00:00:00.000Z' },
                         extra || {});
  };
  const base = { aa: entry() };
  const stale = pkiMerge.mergeHsmCaKeys(base, {}, base);
  t.check(!!stale.aa, 'H1. a copy that lacks an entry does not remove it',
          JSON.stringify(stale));
  const destroyed = { aa: entry({ destroyedAt: 500, checkedAt: 500 }) };
  const pruned = pkiMerge.mergeHsmCaKeys(destroyed, {}, destroyed);
  t.check(!pruned.aa, 'H2. an entry that records its destruction may go',
          JSON.stringify(pruned));
  const both = pkiMerge.mergeHsmCaKeys(base,
    { aa: base.aa, bb: entry({ label: 'B CA' }) },
    { aa: base.aa, cc: entry({ label: 'C CA' }) });
  t.check(!!(both.aa && both.bb && both.cc),
          'H3. two nodes\' additions from one base are both kept',
          Object.keys(both).join(','));
  const combined = pkiMerge.mergeHsmCaKeys(base,
    { aa: entry({ notAfter: '2035-01-01T00:00:00.000Z', currentAt: 300,
                  checkedAt: 300, supersededAt: 0 }) },
    { aa: entry({ checkedAt: 200, supersededAt: 200, failures: 1,
                  lastError: 'x' }) });
  t.check(combined.aa.notAfter === '2035-01-01T00:00:00.000Z' &&
          combined.aa.currentAt === 300 && combined.aa.supersededAt === 0 &&
          combined.aa.failures === 0 && combined.aa.checkedAt === 300,
          'H4. two copies of one entry are combined: the later notAfter, ' +
          'and the notes of the copy checked last',
          JSON.stringify(combined.aa));
  const row = pkiMerge.merge({ hsmCaKeys: base },
    { hsmCaKeys: {} }, { hsmCaKeys: base, root: { serialHex: '01' } });
  t.check(!!(row.row.hsmCaKeys && row.row.hsmCaKeys.aa),
          'H5. the row merge keeps the register by its own rule',
          JSON.stringify(row.row.hsmCaKeys));
  log.debug("Leaving mergeCases().");
}

function run(t) {
  log.debug("Entering run().");
  mergeCases(t);
  const cases = ['fake'].concat(softHsmHere() ? ['softhsm'] : []);
  cases.forEach(function (which) {
    const got = runChild(which);
    if (t.check(Array.isArray(got.findings), which + ': the child process ' +
                'reported its findings',
                'exit ' + got.result.status + ' ' +
                String(got.result.stderr || '').slice(-1500))) {
      got.findings.forEach(function (one) {
        t.check(one.ok, one.what, one.detail);
      });
    }
  });
  if (cases.indexOf('softhsm') < 0) {
    t.check(true, 'SKIPPED, NOT PASSED: no SoftHSM2 here, so the ' +
                  'destruction was held only to the fake module');
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'pki_hsm_key_destroy',
  describe: 'a superseded certificate authority key in the HSM destroyed ' +
            'after a grace period (#2354): entered in the register when ' +
            'made, superseded when no CA holds it, kept until its grace ' +
            'and its certificate have run out, destroyed whole by the ' +
            'pki.hsm-key-destroy job and audited, a held key refused, a ' +
            'failure retried, and the register merged across nodes — ' +
            'against a fake module and SoftHSM2',
  run: run
};
