// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: two_node_store.js
//
// ---------------------------------------------------------------------------
// THIS PROCESS AND ANOTHER NODE OVER ONE STORE OF MINTED ROWS, for a test of
// what two nodes' copies of one row become (#1590). The real
// `persistence_minted.js` over the real postgres driver and
// `cluster_lww_stores.js`'s database double; the other node is what the test
// writes into the stored row, and `arrives()` is its change-log row reaching
// this process.
//
// A process has one persistence, so such a test runs its body in a child:
// `runInChild()` is the parent's half and `childMain()` the child's.
// ---------------------------------------------------------------------------

const childProcess = require('child_process');
const fs = require('fs');
const nodeCrypto = require('crypto');
const os = require('os');
const path = require('path');

const log = require('bunyan').createLogger({ name: 'two_node_store',
  level: process.env.LOG_LEVEL || 'info' });

const OUT = 'TWO_NODE_STORE_OUT';
const CHILD_TIMEOUT_MS = 120000;
const CHILD_DEADLINE_MS = 100000;

async function arm(dir) {
  log.debug("Entering arm().");
  const keystore = require('../../common/keystore');
  const kekFile = path.join(dir, 'kek');
  fs.writeFileSync(kekFile, nodeCrypto.randomBytes(32).toString('base64'),
                   { encoding: 'utf8', mode: 0o600 });
  Object.assign(process.env, { STS_KEYS_SOURCE: 'persisted',
    STS_KEYS_KEK_PROVIDER: 'file', STS_KEYS_KEK_FILE: kekFile,
    STS_SECRETS_ALLOW_LOCAL_SECRETS: 'true' });
  keystore.reset();
  keystore.setStore({
    loadKeys: function () { return Promise.resolve([]); },
    saveKeys: function () { return Promise.resolve(); },
    deleteKeys: function () { return Promise.resolve(); }
  });
  await keystore.start();
  log.debug("Leaving arm().");
  return keystore;
}

// The store, armed: `{ minted, stored, write, arrives }`.
async function open(dir) {
  log.debug("Entering open().");
  const lww = require('../cluster_lww_stores');
  const db = lww.fakeDatabase();
  require('./store_double').install(lww.fakePg(db));
  const keystore = await arm(dir);
  const config = require('../../common/config');
  const minted = require('../../persistence/persistence_minted');
  config.setOverride('global.mode', 'product');
  config.setOverride('persistence.minted', true);
  minted.reset();
  const driver = require('../../persistence/persistence_postgres').create({
    url: 'postgres://sts_app@localhost:5432/sts',
    log: { debug: function () {}, info: function () {}, warn: function () {},
           error: function () {} } });
  const find = function (handle, column) {
    return Array.from(db.minted.values()).find(function (row) {
      return row.handle === handle && row.key === column;
    });
  };
  const plain = function (half) {
    return Buffer.from(half, 'base64url').toString('utf8');
  };
  const rowOf = function (handle, key) {
    return find(handle, minted.keyColumnOf(handle, 'default', key));
  };
  // The double answers only the reads its own sections make.
  driver.readMinted = function (handle, realm, key) {
    return Promise.resolve(find(handle, key) || null);
  };
  minted.setDriver(driver, 'postgres');
  log.debug("Leaving open().");
  return {
    minted: minted,
    // Every row this process wrote, opened, for another process to take.
    dump: function () {
      const out = new Map();
      db.log.filter(function (one) {
        // A counter's row is each process's own, and logged as such.
        return one.kind === 'minted' || one.kind === 'minted-own';
      }).forEach(function (one) {
        const at = one.key.indexOf('.');
        const handle = plain(one.key.slice(0, at));
        const half = one.key.slice(at + 1);
        // A name is sealed under this process's key.
        const name = half.indexOf('$') < 0 ? plain(half)
          : keystore.open(half, 'minted-key');
        const row = find(handle, minted.keyColumnOf(handle, one.realm, name));
        if (row) {
          out.set([handle, one.realm, name].join('\n'), {
            handle: handle, realm: one.realm, name: name, origin: one.origin,
            kind: one.kind,
            body: keystore.open(row.body, 'minted-rows') });
        }
      });
      return Array.from(out.values());
    },
    // What another process wrote: into the store, and its change-log rows
    // reaching this process.
    take: async function (rows) {
      for (const one of rows) {
        const column = minted.keyColumnOf(one.handle, one.realm, one.name);
        db.minted.set([one.handle, one.realm, column].join('\n'), {
          handle: one.handle, realm: one.realm, key: column,
          body: keystore.seal(one.body, 'minted-rows') });
        await minted.applyChange({ realm: one.realm, origin: one.origin,
          kind: one.kind,
          key: Buffer.from(one.handle).toString('base64url') +
            '.' + Buffer.from(one.name).toString('base64url') });
      }
    },
    // The row as the store holds it, opened.
    stored: function (handle, key) {
      return JSON.parse(keystore.open(rowOf(handle, key).body,
                                      'minted-rows'));
    },
    // What the other node commits: the whole row, as given.
    write: function (handle, key, value) {
      if (!rowOf(handle, key)) {
        // A row the other node made: any row of the handle, under its key.
        const like = Array.from(db.minted.values()).find(function (row) {
          return row.handle === handle;
        });
        const column = minted.keyColumnOf(handle, 'default', key);
        db.minted.set('other-node ' + handle + ' ' + column,
          Object.assign({}, like, { key: column }));
      }
      rowOf(handle, key).body = keystore.seal(JSON.stringify(value),
                                              'minted-rows');
    },
    arrives: function (handle, key) {
      return minted.applyChange({ realm: 'default', origin: 'node-a',
        kind: 'minted', key: Buffer.from(handle).toString('base64url') + '.' +
          Buffer.from(key).toString('base64url') });
    }
  };
}

// The child's half: runs `body(t, store)` and reports what it checked.
async function childMain(body) {
  log.debug("Entering childMain().");
  delete process.env.CONFIG_FILE;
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
    fs.writeFileSync(process.env[OUT],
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
    await body(t, await open(path.dirname(process.env[OUT])));
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    threw = (e && e.stack) || String(e);
  }
  log.debug("Leaving childMain().");
  report(threw);
}

// The parent's half: `file` run as a child, its checks made `t`'s, and
// `count` of them expected. `more` is added to its environment.
function runInChild(t, file, count, more) {
  log.debug("Entering runInChild().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-two-node-'));
  const env = Object.assign({}, process.env, { LOG_LEVEL: 'fatal' },
                            more || {});
  env[OUT] = path.join(dir, 'out.json');
  const child = childProcess.spawnSync(process.execPath, [file],
    { cwd: path.join(__dirname, '..', '..'), env: env, encoding: 'utf8',
      timeout: CHILD_TIMEOUT_MS });
  let result = null;
  try {
    result = JSON.parse(fs.readFileSync(env[OUT], 'utf8'));
  } catch (e) {
    log.debug("Caught in runInChild(): " + ((e && e.message) || e));
    t.bad('the child reported nothing', 'status ' + child.status + ': ' +
          String(child.stderr || '').slice(-2000));
    log.debug("Leaving runInChild(). Nothing.");
    return;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  result.seen.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  if (result.threw) {
    t.bad('the child threw', result.threw);
  }
  t.check(result.seen.length === count, 'every assertion of the child ran',
          String(result.seen.length));
  log.debug("Leaving runInChild().");
}

module.exports = {
  OUT: OUT,
  childMain: childMain,
  runInChild: runInChild
};
