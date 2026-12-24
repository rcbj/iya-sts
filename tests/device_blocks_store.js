// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: device_blocks_store.js
//
// ===========================================================================
// THE BLOCKED DEVICES, READ THROUGH THE STORE (#3147).
//
// `tests/device_blocks.js` runs with no store, where a read cannot fail and
// there is one process. Here `common/device_blocks.ts` is asked over the
// real on-demand map (`common/realms.js`) and the real reader
// (`persistence_minted.js`'s `onDemandRead()` and `onDemandByIndex()`), with
// a stand-in for the connection beneath them, which this test makes fail:
//
//   S1. a key and a device nobody reported are not refused, and NOTHING IS
//       READ to say so, with the store stalled or not;
//   S2. a reported one whose read FAILS is refused, a key and a device
//       (STS-HWTOKEN-0019), and so do the sign-in doors that ask;
//   S3. a row that will not open refuses, and so does having no connection;
//   S4. the failure over, the answer is the store's: blocked, read once and
//       then held;
//   S5. a report ANOTHER NODE wrote refuses once its key arrives here,
//       though this process had been told no;
//   S6. a device released is not refused, and is again once another node
//       reports it again;
//   S7. an ordinary on-demand store still answers absent for a failed read;
//   S8. the devices reported lost before 1.3.0 are blocked by one pass of the
//       register, a page at a time: a failed commit leaves the cursor where
//       it was, the next run goes on from there, a finished pass reads
//       nothing, and one an administrator unblocked is not blocked again.
//
// In a child process: it installs a reader for the whole process.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'device_blocks_store',
  level: process.env.LOG_LEVEL || 'info' });

// Runs in the child. Stringified, so it may use nothing from this file's scope.
function child() {
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  const OUT = process.env.DBS_OUT;
  const ROOT = process.env.DBS_ROOT;
  (async function () {
    const nodeCrypto = require('crypto');
    const nodeFs = require('fs');
    const dir = nodeFs.mkdtempSync(require('path').join(
      require('os').tmpdir(), 'dbs-'));
    const kekFile = require('path').join(dir, 'kek');
    nodeFs.writeFileSync(kekFile,
                         nodeCrypto.randomBytes(32).toString('base64'),
                         { encoding: 'utf8', mode: 0o600 });
    process.env.STS_KEYS_SOURCE = 'persisted';
    process.env.STS_KEYS_KEK_PROVIDER = 'file';
    process.env.STS_SECRETS_ALLOW_LOCAL_SECRETS = 'true';
    process.env.STS_KEYS_KEK_FILE = kekFile;
    const realms = require(ROOT + '/common/realms');
    const config = require(ROOT + '/common/config');
    const errorCodes = require(ROOT + '/common/error_codes');
    const keystore = require(ROOT + '/common/keystore');
    const minted = require(ROOT + '/persistence/persistence_minted');
    const blocks = require(ROOT + '/common/device_blocks');
    const credentials = require(ROOT + '/common/credentials');
    const piv = require(ROOT + '/common/piv_attestation');
    const plain = realms.map({ persist: 'test.dbs.plain',
                               onDemand: { maxEntries: 5 } });
    keystore.reset();
    keystore.setStore({
      loadKeys: function () {
        return Promise.resolve([]);
      },
      saveKeys: function () {
        return Promise.resolve();
      },
      deleteKeys: function () {
        return Promise.resolve();
      }
    });
    await keystore.start();
    config.setOverride('global.mode', 'product');
    const none = function () {
      return Promise.resolve([]);
    };
    minted.reset();
    minted.setDriver({ origin: function () {
      return 'process-a';
    }, loadMinted: none, saveMinted: none, readMinted: none,
      purgeMinted: none, purgeExpiredMinted: none }, 'postgres');
    const HANDLE = 'hardware_tokens.blocks';
    realms.setOnDemandReader({
      active: function (handle) {
        return handle === HANDLE || handle === 'test.dbs.plain';
      },
      read: minted.onDemandRead, byIndex: minted.onDemandByIndex,
      digestOf: minted.keyColumnOf,
      journalled: function () {
        return false;
      }
    });

    // The store: rows by name, how it fails, and what was asked of it. A
    // row another node writes arrives here as its key's digest.
    const stored = new Map();
    let failing = false;
    let spoiled = false;
    let reads = 0;
    const handle = realms.handleFor(HANDLE);
    const arrives = function (key, row) {
      stored.set(key, row);
      handle.residentAdd('default', minted.keyColumnOf(HANDLE, 'default',
                                                       key));
    };
    const bridge = {
      query: function (name, args) {
        reads += 1;
        if (failing) {
          throw new Error('the store did not answer in time');
        }
        const hit = Array.from(stored.keys()).filter(function (key) {
          return minted.keyColumnOf(HANDLE, 'default', key) === args[2];
        })[0];
        return hit ? { body: spoiled ? 'not a sealed body'
          : keystore.seal(JSON.stringify(stored.get(hit)), 'minted-rows') }
          : null;
      }
    };
    minted.setDemandBridge(bridge);

    const code = function (answer) {
      return answer ? String(errorCodes.codeOf(answer) || '?') : '';
    };
    const askKey = function (id) {
      return code(blocks.refusalFor({
        keys: blocks.DeviceBlocks.fidoKeys(id) }));
    };
    const askDevice = function () {
      return code(blocks.refusalFor({ vendor: 'Example Keys Ltd.',
                                      serial: 'S1' }));
    };
    const UNREAD = 'STS-HWTOKEN-0019';
    const BLOCKED = 'STS-HWTOKEN-0018';

    const before = [askKey('one'), askDevice()];
    failing = true;
    const stalled = [askKey('one'), askDevice()];
    note(before.concat(stalled).join('') === '' && reads === 0,
         'S1. NOT BLOCKED IS ANSWERED WITH NO READ, a stalled store or not',
         before.concat(stalled).join(' ') + ' reads=' + reads);

    const made = Buffer.from((await require(
      ROOT + '/tests/webauthn_attestation_kit').root('Example Card', 'ec'))
      .pem.replace(/-----[^-]+-----|\s/g, ''), 'base64');
    const at = '2026-12-22T10:00:00.000Z';
    const blockedRow = { status: 'blocked', reason: 'stolen', at: at };
    const certKey = 'k:' + blocks.DeviceBlocks.certificateKeys(made)[0];
    const device = { vendor: 'example-keys-ltd', aaguids: [],
                     reason: 'lost', status: 'blocked', at: at };
    arrives('k:fido:one', blockedRow);
    arrives(certKey, blockedRow);
    arrives('d:S1', { serial: 'S1', devices: [device] });
    const askCertificate = function () {
      return code(piv.signInRefusal('01', 'ab', made));
    };
    note(askKey('one') === UNREAD && askDevice() === UNREAD &&
         askKey('two') === '',
         'S2. A REPORTED KEY OR DEVICE WHOSE READ FAILS IS REFUSED',
         [askKey('one'), askDevice(), askKey('two')].join(' '));
    note(code(credentials.Credentials.lostDeviceRefusal({
      credentialId: 'one', attestation: null })) === UNREAD &&
         askCertificate() === UNREAD,
         'S2b. at a passkey\'s and a certificate\'s sign-in too',
         askCertificate());

    // Past the few seconds a failed read is not asked again for.
    const realNow = Date.now;
    let ahead = 0;
    Date.now = function () {
      return realNow() + ahead;
    };
    const later = function () {
      ahead += 6000;
    };
    later();
    failing = false;
    spoiled = true;
    const unopened = [askKey('one'), askDevice()];
    later();
    minted.setDemandBridge(null);
    const unconnected = [askKey('one'), askDevice()];
    minted.setDemandBridge(bridge);
    note(unopened.concat(unconnected).every(function (one) {
      return one === UNREAD;
    }), 'S3. a row that will not open refuses, and so does no connection',
         unopened.concat(unconnected).join(' '));

    spoiled = false;
    later();
    const recovered = [askKey('one'), askDevice(), askCertificate()];
    Date.now = realNow;
    reads = 0;
    note(recovered.every(function (one) {
      return one === BLOCKED;
    }) && askKey('one') === BLOCKED && askDevice() === BLOCKED &&
         reads === 0,
         'S4. the failure over, each is blocked, read once and then held',
         recovered.join(' ') + ' reads=' + reads);

    const told = askKey('three');
    arrives('k:fido:three', blockedRow);
    note(told === '' && askKey('three') === BLOCKED,
         'S5. A REPORT FROM ANOTHER NODE refuses once its key arrives, ' +
         'though this process had been told no', askKey('three'));

    const change = function (status, when) {
      const row = { serial: 'S1', devices: [Object.assign({}, device,
        { status: status, at: when })] };
      stored.set('d:S1', row);
      handle.restore('default', 'd:S1', row);
    };
    change('released', at);
    const released = askDevice();
    change('blocked', '2026-12-22T12:00:00.000Z');
    note(released === '' && askDevice() === BLOCKED,
         'S6. a device released is not refused, and is once another node ' +
         'reports it again', released + ' ' + askDevice());

    failing = true;
    let answer = 'threw';
    try {
      answer = plain.get('anything');
    } catch (e) {
      answer = 'threw ' + ((e && e.message) || e);
    }
    note(answer === undefined,
         'S7. an ordinary on-demand store still answers absent', answer);
    failing = false;

    // S8, over the real register, held whole: its own pages of `pageFrom()`.
    const tokens = require(ROOT + '/common/hardware_tokens');
    const Properties = require(ROOT + '/common/properties');
    const register = realms.handleFor('hardware_tokens.register');
    const progress = realms.handleFor('hardware_tokens.oldLosses');
    const lostAt = '2026-11-01T10:00:00.000Z';
    const per = Properties.PAGE_FROM_ROWS;
    const total = per * 2 + 10;
    const nameOf = function (i) {
      return 'old' + String(i).padStart(6, '0');
    };
    // The first and the last of the register's keys are lost, one more is
    // lost and unblocked, and the rest are active.
    const lostOnes = [0, per + 1, total - 1];
    const FREED = per + 2;
    for (let i = 0; i < total; i++) {
      const serial = nameOf(i);
      const row = { vendor: 'example-keys', serial: serial, holder: 'nobody',
        evidence: [], status: 'active', lost: null,
        registeredAt: '2026-10-01T10:00:00.000Z',
        credentials: [{ kind: 'fido', ref: 'cred-' + serial,
                        holder: 'nobody', addedAt: lostAt }] };
      if (lostOnes.indexOf(i) >= 0 || i === FREED) {
        // As 1.2.0 wrote it: no reason, and each credential retired.
        row.status = 'lost';
        row.lost = { at: lostAt, by: 'admin', via: 'console', retired: [] };
        row.credentials[0].retired = { at: lostAt, ok: true, code: '' };
      }
      if (i === FREED) {
        row.lost.released = { at: '2026-12-01T10:00:00.000Z', by: 'admin',
                              via: 'console', reason: 'found' };
      }
      register.restore('default', 'example-keys/' + serial, row);
    }
    const Cls = tokens.HardwareTokens;
    let commits = 0;
    let failAt = 2;
    const job = new Cls(Object.assign(Cls.defaultDeps(), {
      committed: async function () {
        commits += 1;
        if (commits === failAt) {
          throw new Error('the store failed');
        }
      } }));
    const deviceOf = function (i) {
      return code(blocks.refusalFor({ vendor: 'example-keys',
                                      serial: nameOf(i) }));
    };
    const keyOf = function (i) {
      return askKey('cred-' + nameOf(i));
    };
    // A run's answer, or what it threw.
    const runOf = async function (one, opts) {
      try {
        return await one.blockOldLosses(opts);
      } catch (e) {
        return e;
      }
    };
    const cursorNow = function () {
      const row = progress.partition('default').get('progress') || {};
      return row.done ? 'done' : String(row.cursor || '');
    };
    const none0 = lostOnes.map(deviceOf).join('');
    const first = await runOf(job);
    const stoppedAt = cursorNow();
    note(none0 === '' && first instanceof Error &&
         code(first) === 'STS-HWTOKEN-0025' &&
         stoppedAt === 'example-keys/' + nameOf(per - 1) &&
         deviceOf(0) === BLOCKED && deviceOf(total - 1) === '',
         'S8a. A COMMIT THAT FAILS FAILS THE RUN and leaves the cursor at ' +
         'the last page finished', code(first) + ' ' + stoppedAt);
    failAt = 0;
    const second = await job.blockOldLosses();
    note(second.ok && second.done && second.read === total - per &&
         lostOnes.every(function (i) {
           return deviceOf(i) === BLOCKED && keyOf(i) === BLOCKED;
         }), 'S8b. the next run goes on from there, and every lost device ' +
         'and the key on it is refused', JSON.stringify(second));
    note(deviceOf(FREED) === '' && keyOf(FREED) === BLOCKED &&
         deviceOf(1) === '' && keyOf(1) === '',
         'S8c. one an administrator unblocked is not blocked again, its ' +
         'old key is, and a device in use is neither',
         [deviceOf(FREED), keyOf(FREED), deviceOf(1), keyOf(1)].join(' '));
    const third = await job.blockOldLosses();
    note(third.ok && third.done && third.read === 0,
         'S8d. a finished pass reads nothing', JSON.stringify(third));
    // Unblocked since, then the pass made again by hand.
    blocks.release('example-keys', nameOf(0), lostAt);
    const again = await job.blockOldLosses({ again: true });
    note(again.done && again.read === total && deviceOf(0) === '' &&
         keyOf(0) === BLOCKED && deviceOf(total - 1) === BLOCKED,
         'S8e. MADE AGAIN IT CHANGES NOTHING: a device unblocked since ' +
         'stays unblocked', JSON.stringify(again) + ' ' + deviceOf(0));
    const lapsed = await job.blockOldLosses({ again: true,
      stillOwner: function () {
        return false;
      } });
    note(lapsed.ok && !lapsed.done && lapsed.read === 0,
         'S8f. a run that no longer owns the job reads no page',
         JSON.stringify(lapsed));
    let clock = Date.now();
    const slow = new Cls(Object.assign(Cls.defaultDeps(), {
      now: function () {
        clock += Properties.OLD_LOSS_BUDGET_MS / 2 + 1;
        return clock;
      },
      committed: async function () {} }));
    const part = await slow.blockOldLosses({ again: true });
    note(part.ok && !part.done && part.read === per,
         'S8g. a run stops at its time budget and says it is not done',
         JSON.stringify(part));
    // The service's own wait: a save that failed is an answer, not a throw.
    const persistence = require(ROOT + '/persistence/persistence');
    const through = persistence.commitThrough;
    const real = new Cls(Cls.defaultDeps());
    persistence.commitThrough = async function () {
      return [null, { error: 'the save failed' }];
    };
    const unsaved = await runOf(real);
    const stayed = cursorNow();
    persistence.commitThrough = async function () {
      return [null, null];
    };
    const saved = await real.blockOldLosses();
    persistence.commitThrough = through;
    note(code(unsaved) === 'STS-HWTOKEN-0025' &&
         stayed === 'example-keys/' + nameOf(per - 1) && saved.done,
         'S8h. A SAVE THE STORE ANSWERS AS FAILED does not move the cursor',
         [code(unsaved), stayed, JSON.stringify(saved)].join(' '));
    // #3168: a device two people held before 1.3.0, on a store where the
    // losses' pass finished on a build that knew no shared devices.
    const marks = progress.partition('default');
    const both = 'example-keys/' + nameOf(per + 5);
    const two = JSON.parse(JSON.stringify(
      register.partition('default').get(both)));
    two.credentials.push({ kind: 'fido', ref: 'cred-second',
                           holder: 'somebody', addedAt: lostAt });
    register.restore('default', both, two);
    const revOf = function () {
      return Number(register.partition('default').get(both).rev) || 0;
    };
    const revBefore = revOf();
    marks.delete('shared');
    const owed = !tokens.oldLossesDone() && !!marks.get('progress').done;
    let calls = 0;
    const lister = new Cls(Object.assign(Cls.defaultDeps(), {
      committed: async function () {
        calls += 1;
        if (calls === 1) {
          throw new Error('the store failed');
        }
      } }));
    const lost1 = await runOf(lister);
    const at1 = String((marks.get('shared') || {}).cursor || '');
    const listed = await lister.blockOldLosses();
    note(owed && code(lost1) === 'STS-HWTOKEN-0025' &&
         at1 === 'example-keys/' + nameOf(per - 1) && listed.done &&
         listed.read === 0 && listed.shared === 1 && calls === 2 &&
         revOf() > revBefore && tokens.oldLossesDone(),
         'S8i. A DEVICE SHARED BEFORE 1.3.0 IS LISTED WHERE THE LOSSES\' ' +
         'PASS HAD FINISHED, and its cursor waits for the commit',
         [owed, code(lost1), at1, JSON.stringify(listed), calls,
          revBefore, revOf()].join(' '));
    nodeFs.rmSync(dir, { recursive: true, force: true });
  })().catch(function (e) {
    note(false, 'the child threw', (e && e.stack) || e);
  }).then(function () {
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function run(t) {
  log.debug("Entering run().");
  const root = path.join(__dirname, '..');
  const out = path.join(os.tmpdir(), 'sts-dbs-' + process.pid + '-' +
                                     Date.now() + '.json');
  const env = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|CONFIG_FILE$)/.test(key)) {
      env[key] = process.env[key];
    }
  });
  Object.assign(env, { DBS_OUT: out, DBS_ROOT: root, LOG_LEVEL: 'fatal',
                       STS_LOG_LEVEL: 'fatal' });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + child.toString() + ')()'], {
      cwd: root, env: env, encoding: 'utf8', timeout: 180000 });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
    fs.rmSync(out, { force: true });
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    findings = null;
  }
  if (t.check(Array.isArray(findings),
              'the child process reported its findings',
              'status=' + result.status + ' ' +
              String(result.stderr || '').slice(-2000))) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug("Leaving run().");
}

module.exports = {
  name: 'device_blocks_store',
  describe: '#3147: a blocked device is read from the store, and a store ' +
            'that cannot be read refuses',
  run: run
};
