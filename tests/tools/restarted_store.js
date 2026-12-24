// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: restarted_store.js
//
// ---------------------------------------------------------------------------
// ONE SERVICE STOPPED AND STARTED AGAIN ON THE SAME STORE, for a test of what
// a restart keeps. The real `persistence_minted.js` and `keystore.js` over
// the real postgres driver and `cluster_lww_stores.js`'s database double.
//
// Each life is a process of its own, because what a restart loses is what a
// process held. `runLives()` is the parent's half; `childMain()` the child's,
// with one function a life. What a database and a key volume keep is written
// to one folder at `stop()` and read at the next life's opening. A life loads
// the service itself and then calls `start()`, in `server.js`'s order.
// ---------------------------------------------------------------------------

const childProcess = require('child_process');
const fs = require('fs');
const nodeCrypto = require('crypto');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'restarted_store',
  level: process.env.LOG_LEVEL || 'info' });

const DIR = 'RESTARTED_STORE_DIR';
const LIFE = 'RESTARTED_STORE_LIFE';
const KEPT = 'kept.json';
const CHILD_TIMEOUT_MS = 120000;
const CHILD_DEADLINE_MS = 100000;

// The key-encryption key, made in the first life and read in the others, and
// the key rows.
async function openKeys(dir, keys) {
  log.debug("Entering openKeys().");
  const keystore = require('../../common/keystore');
  const kekFile = path.join(dir, 'kek');
  if (!fs.existsSync(kekFile)) {
    fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                     { encoding: 'utf8', mode: 0o600 });
  }
  Object.assign(process.env, { STS_KEYS_SOURCE: 'persisted',
    STS_KEYS_KEK_PROVIDER: 'file', STS_KEYS_KEK_FILE: kekFile,
    STS_SECRETS_ALLOW_LOCAL_SECRETS: 'true' });
  keystore.reset();
  keystore.setStore({
    loadKeys: function () {
      return Promise.resolve(Array.from(keys).map(function (one) {
        return { realm: one[0], material: one[1] };
      }));
    },
    saveKeys: function (id, material) {
      keys.set(id, material);
      return Promise.resolve();
    },
    deleteKeys: function (id) {
      keys.delete(id);
      return Promise.resolve();
    }
  });
  await keystore.start();
  log.debug("Leaving openKeys().");
}

async function open(dir) {
  log.debug("Entering open().");
  const file = path.join(dir, KEPT);
  const kept = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8'))
    : { keys: [], minted: [] };
  const keys = new Map(kept.keys);
  const lww = require('../cluster_lww_stores');
  const db = lww.fakeDatabase();
  kept.minted.forEach(function (one) {
    db.minted.set(one[0], one[1]);
  });
  require('./store_double').install(lww.fakePg(db));
  await openKeys(dir, keys);
  const config = require('../../common/config');
  const minted = require('../../persistence/persistence_minted');
  config.setOverride('global.mode', 'product');
  config.setOverride('persistence.minted', true);
  minted.reset();
  const quiet = function () {};
  const driver = require('../../persistence/persistence_postgres').create({
    url: 'postgres://sts_app@localhost:5432/sts',
    log: { debug: quiet, info: quiet, warn: quiet, error: quiet } });
  // The read of a start, which the double does not play.
  driver.loadMinted = function () {
    return Promise.resolve(Array.from(db.minted.values()).map(function (row) {
      return { handle: row.handle, realm: row.realm, key: row.key,
        keySealed: row.keySealed || row.key_sealed || '', body: row.body,
        writtenAt: Number(row.written_ms) || Date.now(),
        expiresAt: row.expiresAt || row.expires_at || null };
    }));
  };
  minted.setDriver(driver, 'postgres');
  log.debug("Leaving open().");
  return {
    // How many rows of a store the database holds.
    kept: function (handle) {
      return Array.from(db.minted.values()).filter(function (row) {
        return row.handle === handle;
      }).length;
    },
    // What `server.js` does once every module is loaded.
    start: function () {
      return minted.restore();
    },
    stop: async function () {
      log.debug("Entering stop().");
      await minted.flush();
      fs.writeFileSync(file, JSON.stringify({ keys: Array.from(keys),
        minted: Array.from(db.minted) }), { encoding: 'utf8', mode: 0o600 });
      log.debug("Leaving stop().");
    }
  };
}

/**
 * The child's half: runs this life's function and reports what it checked.
 *
 * @param lives - one `async (t, store)` a life
 */
async function childMain(lives) {
  log.debug("Entering childMain().");
  delete process.env.CONFIG_FILE;
  const dir = process.env[DIR];
  const life = Number(process.env[LIFE]);
  const seen = [];
  const t = {
    check: function (ok, what, detail) {
      seen.push({ ok: !!ok, what: what, detail: detail || '' });
    },
    equal: function (got, wanted, what) {
      t.check(got === wanted, what, 'expected ' + wanted + ', got ' + got);
    }
  };
  const report = function (threw) {
    log.debug("Entering report().");
    fs.writeFileSync(path.join(dir, 'out' + life + '.json'),
                     JSON.stringify({ seen: seen, threw: threw }));
    log.debug("Leaving report().");
    process.exit(0);
  };
  // Held while the child works, so an await that never settles is reported.
  setTimeout(function () {
    report('stopped waiting; the last check reached was: ' +
           (seen.length ? seen[seen.length - 1].what : 'nothing'));
  }, CHILD_DEADLINE_MS);
  let threw = '';
  try {
    await lives[life](t, await open(dir));
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    threw = (e && e.stack) || String(e);
  }
  log.debug("Leaving childMain().");
  report(threw);
}

/**
 * The parent's half: `file` run once a life, over one folder.
 *
 * @param t - the runner's assertions
 * @param file - the test's own file
 * @param lives - how many lives it has
 * @param count - how many checks they make together
 */
function runLives(t, file, lives, count) {
  log.debug("Entering runLives().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-restarted-'));
  let made = 0;
  try {
    for (let life = 0; life < lives; life += 1) {
      const child = childProcess.spawnSync(process.execPath, [file],
        { cwd: path.join(__dirname, '..', '..'), encoding: 'utf8',
          timeout: CHILD_TIMEOUT_MS,
          env: Object.assign({}, process.env, { LOG_LEVEL: 'fatal',
            [DIR]: dir, [LIFE]: String(life) }) });
      const out = path.join(dir, 'out' + life + '.json');
      const result = fs.existsSync(out)
        ? JSON.parse(fs.readFileSync(out, 'utf8'))
        : { seen: [], threw: 'nothing reported, status ' + child.status +
            ': ' + String(child.stderr || '').slice(-2000) };
      result.seen.forEach(function (one) {
        t.check(one.ok, one.what, one.detail);
      });
      made += result.seen.length;
      if (result.threw) {
        t.bad('life ' + life + ' threw', result.threw);
      }
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  t.check(made === count, 'every assertion of every life ran', String(made));
  log.debug("Leaving runLives().");
}

module.exports = {
  LIFE: LIFE,
  childMain: childMain,
  runLives: runLives
};
