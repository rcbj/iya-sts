// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: operation_atomicity.js
//
// ===========================================================================
// ONE DIRECTORY OPERATION STANDS OR FALLS TOGETHER (ASVS 5.0.0 2.3.3,
// #2454).
//
// A permanent data error in one request's rows writes none of them and
// puts the directory back. Another request's row in the same flush is
// written. This file is a child process because tests/run.js loads every
// test into one process, and starting the store here would be that
// process's start.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({
  name: 'operation_atomicity',
  level: process.env.LOG_LEVEL || 'info' });

const CHILD_FLAG = 'STS_OPERATION_ATOMICITY_CHILD';

function recordingHarness() {
  log.debug("Entering recordingHarness().");
  const seen = [];
  function check(condition, what, detail) {
    log.debug("Entering check().");
    seen.push({ ok: !!condition, what: what,
                detail: detail === undefined ? '' : String(detail) });
    log.debug("Leaving check().");
    return !!condition;
  }
  log.debug("Leaving recordingHarness().");
  return { log: log, seen: seen, check: check };
}

async function theDirectory(t, dir) {
  log.debug("Entering theDirectory().");
  process.env.STS_PERSISTENCE_MODE = 'ldif';
  process.env.STS_PERSISTENCE_DATA_DIR = dir;
  process.env.STS_PERSISTENCE_WRITE_DELAY = '0';
  const persistence = require('../persistence/persistence');
  const ldif = require('../persistence/persistence_ldif');
  const writeScope = require('../persistence/write_scope');
  const saves = [];
  const create = ldif.create;
  ldif.create = function (options) {
    log.debug("Entering the wrapped ldif create().");
    const driver = create(options);
    const save = driver.saveDirectory;
    driver.saveDirectory = function (change) {
      log.debug("Entering the wrapped saveDirectory().");
      const keys = (change.upserts || []).concat(change.deletes || [])
        .map(function (row) {
          return String(row.key);
        });
      const poison = keys.some(function (key) {
        return key.indexOf('wedge') >= 0;
      });
      if (poison) {
        saves.push({ keys: keys, ok: false });
        const err = new Error('invalid input syntax');
        err.code = '22P02';
        log.debug("Leaving the wrapped saveDirectory(). Poison.");
        return Promise.reject(err);
      }
      // A slice taken while isolating has no snapshot. The ldif driver
      // rewrites the realm's file from `all`, so hand it the rows memory
      // holds now — the refused operation has already been put back.
      let payload = change;
      if (!change.all) {
        const realmRows = new Map();
        rows.forEach(function (entry, key) {
          realmRows.set(key, entry);
        });
        const live = new Map();
        live.set('default', realmRows);
        payload = Object.assign({}, change, { all: live });
      }
      log.debug("Leaving the wrapped saveDirectory().");
      return save.call(driver, payload).then(function (result) {
        saves.push({ keys: keys, ok: true });
        return result;
      });
    };
    log.debug("Leaving the wrapped ldif create().");
    return driver;
  };
  const rows = new Map();
  persistence.setDirectory({
    realmEntries: function (realmId) {
      log.debug("Entering realmEntries().");
      const out = realmId === 'default'
        ? Array.from(rows.entries()).map(function (pair) {
          return { key: pair[0], entry: pair[1] };
        })
        : [];
      log.debug("Leaving realmEntries().");
      return out;
    },
    entryAt: function (realmId, key) {
      log.debug("Entering entryAt().");
      const entry = realmId === 'default' ? (rows.get(key) || null) : null;
      log.debug("Leaving entryAt().");
      return entry;
    },
    restoreLocal: function (realmId, key, json) {
      log.debug("Entering restoreLocal().");
      if (json === null || json === undefined) {
        rows.delete(key);
      } else if (typeof json === 'string') {
        rows.set(key, JSON.parse(json));
      } else {
        // The production door copies attribute arrays again. This stub
        // installs the image: put() replaces the entry whole, so the
        // image's arrays are not the live ones.
        rows.set(key, json);
      }
      log.debug("Leaving restoreLocal().");
    },
    replaceRealm: function () {
      log.debug("Entering replaceRealm().");
      log.debug("Leaving replaceRealm().");
    }
  });
  await persistence.start();
  function put(name) {
    log.debug("Entering put().");
    const dn = 'uid=' + name + ',ou=users,dc=example,dc=com';
    rows.set(dn, {
      dn: dn, attributes: { uid: [name], cn: [name] }
    });
    persistence.directoryChanged(dn);
    log.debug("Leaving put().");
    return dn;
  }
  // Written before any record, then changed inside the one that fails.
  // The before-image of that change is the frozen entry, not a string.
  const keptDn = put('kept');
  const guilty = writeScope.record();
  const innocent = writeScope.record();
  const good = writeScope.run(guilty, function () {
    return put('good');
  });
  const wedge = writeScope.run(guilty, function () {
    return put('wedge');
  });
  writeScope.run(guilty, function () {
    rows.set(keptDn, {
      dn: keptDn, attributes: { uid: ['kept'], cn: ['changed'] }
    });
    persistence.directoryChanged(keptDn);
    return keptDn;
  });
  const fine = writeScope.run(innocent, function () {
    return put('fine');
  });
  await persistence.flush();
  const kept = saves.filter(function (one) {
    return one.ok;
  });
  t.check(writeScope.lostFor(guilty).length >= 1,
          'the request that wrote the poison entry is told',
          JSON.stringify(writeScope.lostFor(guilty)));
  t.check(writeScope.lostFor(innocent).length === 0,
          'the other request lost nothing',
          JSON.stringify(writeScope.lostFor(innocent)));
  t.check(!rows.has(good) && !rows.has(wedge),
          'both of the refused operation\'s entries are gone from memory');
  const keptBack = rows.get(keptDn);
  t.check(!!keptBack && keptBack.attributes && keptBack.attributes.cn &&
          keptBack.attributes.cn[0] === 'kept',
          'an entry the operation changed is put back from the frozen image',
          keptBack ? JSON.stringify(keptBack.attributes) : 'absent');
  t.check(rows.has(fine),
          'the other request\'s entry is still in memory');
  t.check(kept.some(function (one) {
    return one.keys.indexOf(fine) >= 0 && one.keys.indexOf(wedge) < 0;
  }), 'a successful save wrote the other request and not the poison',
          JSON.stringify(saves));
  t.check(!kept.some(function (one) {
    return one.keys.indexOf(wedge) >= 0;
  }), 'no successful save wrote the poison entry');
  // The failed write's snapshot must not stay the next before-image.
  const guiltyAgain = writeScope.record();
  writeScope.run(guiltyAgain, function () {
    rows.set(keptDn, {
      dn: keptDn, attributes: { uid: ['kept'], cn: ['again'] }
    });
    persistence.directoryChanged(keptDn);
    return keptDn;
  });
  const wedgeAgain = writeScope.run(guiltyAgain, function () {
    return put('wedge-again');
  });
  await persistence.flush();
  const keptTwice = rows.get(keptDn);
  t.check(!!keptTwice && keptTwice.attributes && keptTwice.attributes.cn &&
          keptTwice.attributes.cn[0] === 'kept',
          'a later failed operation restores the entry the first put back',
          keptTwice ? JSON.stringify(keptTwice.attributes) : 'absent');
  t.check(!rows.has(wedgeAgain),
          'the later operation\'s new entry is gone too');
  await persistence.stop();
  log.debug("Leaving theDirectory().");
}

async function childMain() {
  log.debug("Entering childMain().");
  delete process.env.CONFIG_FILE;
  const out = process.env.PROBE_OUT;
  const t = recordingHarness();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-op-'));
  let threw = '';
  try {
    await theDirectory(t, dir);
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    threw = (e && e.stack) || String(e);
  } finally {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch (rmErr) {
      log.debug("Caught in childMain(): " +
                ((rmErr && rmErr.message) || rmErr));
    }
  }
  fs.writeFileSync(out, JSON.stringify({ seen: t.seen, threw: threw }));
  log.debug("Leaving childMain().");
  process.exit(0);
}

function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-op-out-'));
  const outFile = path.join(dir, 'out.json');
  const env = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|CONFIG_FILE$)/.test(key)) {
      env[key] = process.env[key];
    }
  });
  Object.assign(env, { PROBE_OUT: outFile, LOG_LEVEL: 'fatal' });
  env[CHILD_FLAG] = '1';
  const child = childProcess.spawnSync(process.execPath, [__filename],
    { cwd: path.join(__dirname, '..'), env: env, encoding: 'utf8',
      timeout: 120000 });
  let result = null;
  try {
    result = JSON.parse(fs.readFileSync(outFile, 'utf8'));
  } catch (e) {
    log.debug("Caught in run(): " + ((e && e.message) || e));
    t.bad('the child process reported nothing',
          'status ' + child.status + ', signal ' + child.signal + ': ' +
          String(child.stderr || '').slice(-2000));
    log.debug("Leaving run().");
    return;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  result.seen.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  if (result.threw) {
    t.bad('the child process threw', result.threw);
  }
  t.check(result.seen.length >= 6,
          'every assertion ran',
          String(result.seen.length) + ' assertion(s) recorded');
  log.debug("Leaving run().");
}

if (require.main === module && process.env[CHILD_FLAG] === '1') {
  log.debug("Running the directory operation as a child process.");
  childMain();
}

module.exports = {
  name: 'operation_atomicity',
  describe: 'one request\'s directory rows stand or fall together, and ' +
            'another request in the same flush still commits',
  run: run
};
