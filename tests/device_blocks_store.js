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
//   S1. a key and a device the store does not hold are not refused;
//   S2. a read that FAILS refuses, for a key and for a device
//       (STS-HWTOKEN-0019), and so do the sign-in doors that ask;
//   S3. a row that will not open refuses, and so does having no connection;
//   S4. the failure over, the answer is the store's again;
//   S5. a report ANOTHER NODE has just written refuses at the next question,
//       though this process had asked and been told no;
//   S6. and a device this process holds as released is refused once another
//       node reports it again;
//   S7. an ordinary on-demand store still answers absent for a failed read.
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
      journalled: function () {
        return false;
      }
    });

    // The store: rows by name, what one is filed under, and how it fails.
    const stored = new Map();
    let failing = false;
    let spoiled = false;
    const body = function (row) {
      return spoiled ? 'not a sealed body'
        : keystore.seal(JSON.stringify(row), 'minted-rows');
    };
    const bridge = {
      query: function (name, args) {
        if (failing) {
          throw new Error('the store did not answer in time');
        }
        if (name === 'minted.read') {
          const hit = Array.from(stored.keys()).filter(function (key) {
            return minted.keyColumnOf(HANDLE, 'default', key) === args[2];
          })[0];
          return hit ? { body: body(stored.get(hit)) } : null;
        }
        // One device is in this store, so every index question is its.
        return Array.from(stored.keys()).filter(function (key) {
          return key.indexOf('d:') === 0;
        }).map(function (key) {
          return { key: key, keySealed: '', body: body(stored.get(key)) };
        });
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

    note(askKey('one') === '' && askDevice() === '',
         'S1. a key and a device the store does not hold are not refused',
         askKey('one') + ' ' + askDevice());

    failing = true;
    note(askKey('one') === UNREAD && askKey('two') === UNREAD &&
         askDevice() === UNREAD,
         'S2. A READ THAT FAILS REFUSES, for a key asked about before, for ' +
         'one that was not, and for a device',
         [askKey('one'), askKey('two'), askDevice()].join(' '));
    const pair = nodeCrypto.generateKeyPairSync('ec',
      { namedCurve: 'prime256v1' });
    note(code(credentials.Credentials.lostDeviceRefusal({
      credentialId: 'one', attestation: null })) === UNREAD &&
         blocks.DeviceBlocks.spkiKeys(pair.publicKey.export({ type: 'spki',
           format: 'pem' })).length === 1 &&
         code(blocks.refusalFor({ keys: blocks.DeviceBlocks.spkiKeys(
           pair.publicKey.export({ type: 'spki', format: 'pem' })) })) ===
             UNREAD && typeof piv.signInRefusal === 'function',
         'S2b. a passkey sign-in and a certificate\'s key are refused by it');

    failing = false;
    spoiled = true;
    stored.set('k:fido:one', { status: 'blocked', reason: 'lost', at: 'x' });
    stored.set('d:example-keys-ltd/S1', { vendor: 'example-keys-ltd',
      serial: 'S1', aaguids: [], reason: 'lost', status: 'blocked',
      at: '2026-12-22T10:00:00.000Z' });
    const unopened = [askKey('one'), askDevice()];
    minted.setDemandBridge(null);
    const unconnected = [askKey('one'), askDevice()];
    minted.setDemandBridge(bridge);
    note(unopened.concat(unconnected).every(function (one) {
      return one === UNREAD;
    }), 'S3. a row that will not open refuses, and so does no connection',
         unopened.concat(unconnected).join(' '));

    spoiled = false;
    stored.clear();
    note(askKey('one') === '' && askDevice() === '',
         'S4. the failure over, the answer is the store\'s again',
         askKey('one') + ' ' + askDevice());

    stored.set('k:fido:one', { status: 'blocked', reason: 'stolen',
                               at: '2026-12-22T10:00:00.000Z' });
    note(askKey('one') === BLOCKED,
         'S5. A REPORT ANOTHER NODE JUST WROTE refuses at the next question, ' +
         'though this process had been told no', askKey('one'));

    const device = { vendor: 'example-keys-ltd', serial: 'S1', aaguids: [],
      reason: 'lost', status: 'released', at: '2026-12-22T10:00:00.000Z',
      releasedAt: '2026-12-22T11:00:00.000Z' };
    stored.set('d:example-keys-ltd/S1', device);
    const released = askDevice();
    stored.set('d:example-keys-ltd/S1', Object.assign({}, device, {
      status: 'blocked', at: '2026-12-22T12:00:00.000Z' }));
    note(released === '' && askDevice() === BLOCKED,
         'S6. a device this process holds as released is refused once ' +
         'another node reports it again', released + ' ' + askDevice());

    failing = true;
    let answer = 'threw';
    try {
      answer = plain.get('anything');
    } catch (e) {
      answer = 'threw ' + ((e && e.message) || e);
    }
    note(answer === undefined,
         'S7. an ordinary on-demand store still answers absent', answer);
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
