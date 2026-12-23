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
//   S8. the change follower says it is behind once its pulls have failed for
//       a minute, and not once one completes.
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

    failing = false;
    spoiled = true;
    const unopened = [askKey('one'), askDevice()];
    minted.setDemandBridge(null);
    const unconnected = [askKey('one'), askDevice()];
    minted.setDemandBridge(bridge);
    note(unopened.concat(unconnected).every(function (one) {
      return one === UNREAD;
    }), 'S3. a row that will not open refuses, and so does no connection',
         unopened.concat(unconnected).join(' '));

    spoiled = false;
    const recovered = [askKey('one'), askDevice(), askCertificate()];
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
    // S8. The follower this process hears the others through.
    let deafened = true;
    const follower = require(ROOT + '/persistence/persistence_replication')
      .createReplication('dbs');
    await follower.start({
      latestChangeSeq: function () {
        return Promise.resolve(1);
      },
      changesSince: function () {
        return deafened ? Promise.reject(new Error('the store is away'))
                        : Promise.resolve([]);
      }
    }, {});
    const clock = Date.now;
    const limit = 60000;
    const fresh = follower.isBehind(limit);
    Date.now = function () {
      return clock() + 61000;
    };
    await follower.syncNow();
    const deaf = follower.isBehind(limit);
    deafened = false;
    await follower.syncNow();
    const caughtUp = follower.isBehind(limit);
    Date.now = clock;
    await follower.stop();
    note(!fresh && deaf && !caughtUp,
         'S8. A FOLLOWER WHOSE PULLS FAIL is behind after a minute, and is ' +
         'not once one completes', [fresh, deaf, caughtUp].join(' '));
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
