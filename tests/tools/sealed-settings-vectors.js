// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sealed-settings-vectors.js
//
// ---------------------------------------------------------------------------
// THE SECRET SETTINGS OF A STORE (#444, phase 2c): what
// `persistence/sealed_settings.js` hands a driver for the service and for
// two realms, with the data-key rows it was sealed under, for the Rust crate
// `sts-store` to open; and, the other way, the rows a Rust process stored,
// opened here through the same module.
//
// Each half runs in a CHILD PROCESS, because the keystore is the process's
// and it is started with a key-encryption key of its own. The files hold
// that key, and are never committed.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const childProcess = require('child_process');

const SECRET = 'scim.digestPassword';

/** A key store over a Map. */
function keyStore(rows) {
  return {
    loadKeys: function () {
      return Promise.resolve(Array.from(rows, function (e) {
        return { realm: e[0], material: e[1] };
      }));
    },
    saveKeys: function (realm, material) {
      rows.set(realm, material);
      return Promise.resolve();
    }
  };
}

/** A settings driver that keeps what it is handed. */
function settingsDriver(held) {
  return {
    saveOverrides: function (map, delta) {
      held.overrides = map;
      held.overridesDelta = delta;
      return Promise.resolve();
    },
    loadOverrides: function () {
      return Promise.resolve(held.overrides);
    },
    saveRealms: function (rows, delta) {
      held.realms = rows;
      held.realmsDelta = delta;
      return Promise.resolve();
    },
    loadRealms: function () {
      return Promise.resolve(held.realms);
    }
  };
}

function realm(id, value) {
  const overrides = { 'scim.maxResults': 50 };
  overrides[SECRET] = value;
  return { id: id, name: id, description: '', createdAt: 1,
           overrides: overrides };
}

async function childMain(ROOT, mode, answerFile, inFile) {
  const keystore = require(path.join(ROOT, 'common', 'keystore.js'));
  const sealed = require(path.join(ROOT, 'persistence',
                                   'sealed_settings.js'));
  const given = inFile ? JSON.parse(fs.readFileSync(inFile, 'utf8')) : null;
  const rows = new Map((given ? given.keys : []).map(function (r) {
    return [r.realm, r.material];
  }));
  keystore.setStore(keyStore(rows));
  await keystore.start();
  const held = given || {};
  const driver = sealed.wrap(settingsDriver(held));
  let answer = null;
  if (mode === 'build') {
    const live = { 'scim.maxResults': 50 };
    live[SECRET] = 'the service\'s é';
    await driver.saveOverrides(live, { set: live, cleared: [], live: live });
    const all = [realm('acme', 'acme\'s'), realm('other', '')];
    await driver.saveRealms(all, null);
    await keystore.settleDeks();
    answer = { secretKeys: Array.from(sealed.secretSettingKeys()),
               stored: { overrides: held.overrides, realms: held.realms },
               read: { overrides: live, realms: all },
               keys: Array.from(rows, function (e) {
                 return { realm: e[0], material: e[1] };
               }) };
  } else {
    answer = { overrides: await driver.loadOverrides(),
               realms: await driver.loadRealms() };
  }
  fs.writeFileSync(answerFile, JSON.stringify(answer));
}

function child(ROOT, mode, kekFile, answerFile, inFile) {
  childProcess.execFileSync(process.execPath,
    [__filename, ROOT, mode, answerFile].concat(inFile ? [inFile] : []),
    { env: Object.assign({}, process.env, {
      STS_LOG_LEVEL: 'fatal', STS_KEYS_SOURCE: 'persisted',
      STS_KEYS_KEK_PROVIDER: 'file', STS_KEYS_KEK_FILE: kekFile,
      STS_SECRETS_ALLOW_LOCAL_SECRETS: 'true' }),
      stdio: ['ignore', 'ignore', 'inherit'] });
  const answer = JSON.parse(fs.readFileSync(answerFile, 'utf8'));
  fs.unlinkSync(answerFile);
  return answer;
}

/**
 * The Node half.
 *
 * @param {string} ROOT - the compiled tree
 * @param {string} OUT - the vector directory
 * @returns {any} sealed-settings-node.json
 */
function build(ROOT, OUT) {
  const kekFile = path.join(OUT, 'sealed-settings-kek.txt');
  fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64') +
                            '\n', { mode: 0o600 });
  const answer = child(ROOT, 'build', kekFile,
                       path.join(OUT, 'sealed-settings.answer.json'));
  answer.kekFile = path.basename(kekFile);
  return answer;
}

/**
 * What a Rust process stored, opened by Node.
 *
 * @param {string} ROOT - the compiled tree
 * @param {string} OUT - the vector directory
 * @param {Function} check - `(ok, what, detail)`
 */
function checkRust(ROOT, OUT, check) {
  const file = path.join(OUT, 'sealed-settings-rust.json');
  const v = JSON.parse(fs.readFileSync(file, 'utf8'));
  const got = child(ROOT, 'open', path.join(OUT, v.kekFile),
                    file + '.answer.json', file);
  check(got.overrides[SECRET] === v.expected.service,
        'Node opens the service\'s secret setting sealed by Rust', '');
  got.realms.forEach(function (row) {
    check(row.overrides[SECRET] === v.expected.realms[row.id],
          'Node opens the "' + row.id + '" realm\'s, sealed by Rust', '');
  });
  check(got.realms.length === Object.keys(v.expected.realms).length,
        'and every realm Rust stored was there', got.realms.length);
}

if (require.main === module) {
  childMain(process.argv[2], process.argv[3], process.argv[4],
            process.argv[5]).then(function () {
    process.exit(0);
  }, function (e) {
    console.error(e);
    process.exit(1);
  });
}

module.exports = { build: build, checkRust: checkRust };
