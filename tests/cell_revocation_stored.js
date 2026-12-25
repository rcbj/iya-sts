// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cell_revocation_stored.js
//
// ---------------------------------------------------------------------------
// A PERSON'S HOME CELL IS TOLD THAT WHAT THIS CELL HELD FOR THEM IS ENDED ONLY
// ONCE THAT IS STORED (#3410). `revoke-subject` does it in a unit of its own
// (`write_scope.durably()`). Home tries again after a failure, so that try has
// to find the person and what is still held for them, in the same process and
// in one that starts from the store.
//
//   1. The commit fails: a failure, and both rows are still stored. With
//      units on the person, their directory entry and their session are held
//      again; with units off the removals stay queued.
//   2. The next try, with nothing else writing meanwhile, removes both.
//   3. Only the removal of the person fails: a failure, and the next try
//      removes that row.
//   4. A new session of the person arrives while the commit is out: it and
//      the person stay.
//   5. The commit fails and the process is replaced by one that reads the
//      store: the try there removes both.
//
// Each with `persistence.atomicUnits` on and off, in a CHILD PROCESS: the
// store is one per process, and here it is the real one, opened over
// `cluster_lww_stores.js`'s database double, whose flush of minted rows this
// file fails or holds. The person (`crs-person`), the cells ("a" is this one,
// "b" is home) and the sessions are made here.
// ---------------------------------------------------------------------------

const fs = require('fs');
const os = require('os');
const path = require('path');
const nodeCrypto = require('crypto');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'cell_revocation_stored',
  level: process.env.LOG_LEVEL || 'info' });

// Runs in the child. Stringified, so it may use nothing from this file's scope.
function child() {
  const findings = [];
  const note = function (ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  };
  const ROOT = process.env.CRS_ROOT;
  const finish = function () {
    require('fs').writeFileSync(process.env.CRS_OUT,
                                JSON.stringify(findings));
    process.exit(0);
  };
  const UUID = '5f0c0f3e-2f0a-4c7e-9d53-0a4f3f1f7a02';
  const SESSIONS = 'authn.sessions';
  const PERSONS = 'cells.projections';
  (async function () {
    const { EventEmitter } = require('events');
    // THE STORE: rows in the double, by handle, realm and key.
    const lww = require(ROOT + '/tests/cluster_lww_stores');
    const flushDouble = require(ROOT + '/tests/tools/minted_flush_double');
    const db = lww.fakeDatabase();
    const store = { fail: null, hold: null };
    const answer = db.query;
    db.query = async function (sql, params) {
      if (flushDouble.isFlush(sql)) {
        const hold = store.hold;
        store.hold = null;
        if (hold) {
          await hold();
        }
        const text = JSON.stringify(flushDouble.named(sql, params));
        if (store.fail && store.fail(text)) {
          throw Object.assign(new Error('the store refused on purpose'),
                              { code: '08006' });
        }
      }
      return answer.call(db, sql, params);
    };
    require(ROOT + '/tests/tools/store_double').install(lww.fakePg(db));
    const postgres = require(ROOT + '/persistence/persistence_postgres');
    const create = postgres.create;
    postgres.create = function (options) {
      const driver = create(options);
      // No synchronous reader over a double: every store is held whole.
      driver.bridgeConnection = undefined;
      driver.loadMinted = async function () {
        return Array.from(db.minted.values()).filter(function (row) {
          return String(row.body).indexOf('$tombstone$') !== 0;
        }).map(function (row) {
          return { handle: row.handle, realm: row.realm, key: row.key,
                   body: row.body, keySealed: row.keySealed || '',
                   expiresAt: null, writtenAt: Date.now() };
        });
      };
      return driver;
    };
    require(ROOT + '/common/protocol_stack');
    const config = require(ROOT + '/common/config');
    const keystore = require(ROOT + '/common/keystore');
    const cells = require(ROOT + '/common/cells');
    const channels = require(ROOT + '/common/cell_channel');
    const { CellSessions } = require(ROOT + '/common/cell_sessions');
    const authn = require(ROOT + '/authn/authn');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const minted = require(ROOT + '/persistence/persistence_minted');
    await require(ROOT + '/persistence/persistence').start();
    keystore.reset();
    // Kept, and handed to the process that starts from the store.
    const left = process.env.CRS_ROWS
      ? JSON.parse(require('fs').readFileSync(process.env.CRS_ROWS, 'utf8'))
      : { keys: [], rows: [] };
    const keys = new Map(left.keys);
    keystore.setStore({
      loadKeys: async function () {
        return Array.from(keys.entries()).map(function (one) {
          return { realm: one[0], material: one[1] };
        });
      },
      saveKeys: async function (id, material) {
        keys.set(id, material);
      },
      deleteKeys: async function (id) {
        keys.delete(id);
      }
    });
    await keystore.start();
    // A real session, whose record is what home would send.
    ldap.createUser('crs-person', { invent: false });
    const headers = {};
    const made = authn.startSession({
      getHeader: function (name) {
        return headers[name];
      },
      setHeader: function (name, value) {
        headers[name] = value;
      },
      append: function (name, value) {
        headers[name] = value;
      },
      cookie: function () {}
    }, 'crs-person', ['pwd'], '1', 'test');
    const record = JSON.stringify(made);
    config.setOverride('global.mode', 'product');
    config.setOverride('persistence.minted', true);
    config.setOverride('persistence.atomicUnits',
                       process.env.CRS_ATOMIC === 'on');

    const rows = db.minted;
    // How many rows of a store are there and are not a removal's marker.
    const live = function (handle) {
      return Array.from(rows.values()).filter(function (row) {
        return row.handle === handle &&
          String(row.body).indexOf('$tombstone$') !== 0;
      }).length;
    };

    cells.isMulti = function () {
      return true;
    };
    channels.CellChannel.upToDate = async function () {
      return true;
    };
    // The channel the module registered with, which it does not export.
    let channel = null;
    const opNames = channels.CellChannel.prototype.opNames;
    channels.CellChannel.prototype.opNames = function () {
      channel = this;
      return opNames.call(this);
    };
    channels.opNames();
    channels.CellChannel.prototype.opNames = opNames;
    const ask = function (name, body) {
      return new Promise(function (resolve) {
        const req = new EventEmitter();
        req.method = 'POST';
        const res = {
          writeHead: function (status) {
            res.status = status;
          },
          end: function (text) {
            resolve({ status: res.status, body: JSON.parse(text) });
          }
        };
        channel.answerOp('b', name, req, res);
        req.emit('data', Buffer.from(JSON.stringify(body)));
        req.emit('end');
      });
    };
    const person = new CellSessions();
    const known = function () {
      return person.isProjected('', 'uuid', UUID);
    };
    let sent = 0;
    const adopt = function (id) {
      const entry = ldap.existingUserEntry('crs-person') || {};
      sent += 1;
      return ask('adopt-session', { realm: '',
        session: Object.assign(JSON.parse(record), { id: id }),
        projection: { uuid: UUID,
          dn: entry.dn || 'uid=crs-person,ou=users,dc=example,dc=com',
          name: 'crs-person', home: 'b', expiresAt: Date.now() + sent * 60000,
          attributes: { uid: ['crs-person'], cn: ['crs-person'] } } });
    };
    const revoke = function () {
      return ask('revoke-subject', { realm: '', uuid: UUID,
                                     reason: 'disabled' });
    };
    const entryHeld = function () {
      return !!ldap.existingUserEntry('crs-person');
    };
    const state = function (got) {
      return JSON.stringify([got, live(SESSIONS), live(PERSONS), known(),
                             entryHeld()]);
    };
    // The second life of 5: what the first one left in the store.
    if (process.env.CRS_ROWS) {
      authn.sessions.delete(made.id);
      ldap.deletePerson('crs-person', 'test');
      await minted.flush();
      rows.clear();
      left.rows.forEach(function (pair) {
        rows.set(pair[0], pair[1]);
      });
      await minted.restore();
      note(known() && entryHeld() && !!authn.sessions.get('crs-five'),
           '5. a process that starts from the store holds the person, the ' +
           'entry and the session', state(null));
      const last = await revoke();
      note(last.status === 200 && live(SESSIONS) === 0 &&
           live(PERSONS) === 0 && !known() &&
           !authn.sessions.get('crs-five'),
           '5. and the try there removes them', state(last));
      finish();
      return;
    }

    // --- 1.
    authn.sessions.delete(made.id);
    await adopt('crs-one');
    await minted.flush();
    note(!!made.id && live(SESSIONS) === 1 && live(PERSONS) === 1 && known(),
         '1. the session and the person are stored', state(null));
    store.fail = function () {
      return true;
    };
    let got = await revoke();
    note(got.status === 500 &&
         live(SESSIONS) === 1 && live(PERSONS) === 1,
         '1. the commit fails: a failure, and both rows are still there',
         state(got));
    // With units on the operation is put back whole. With units off it is
    // not, and its removals stay queued: the next try stores them (2).
    const back = process.env.CRS_ATOMIC === 'on';
    note(known() === back && entryHeld() === back &&
         !!authn.sessions.get('crs-one') === back,
         back ? '1. the person, their entry and their session are held again'
              : '1. the removals stay queued, not put back', state(got));

    // --- 2.
    store.fail = null;
    got = await revoke();
    note(got.status === 200 && live(SESSIONS) === 0 && live(PERSONS) === 0 &&
         !known(), '2. the next try alone removes both, and then says so',
         state(got));

    // --- 3.
    await adopt('crs-two');
    await minted.flush();
    store.fail = function (text) {
      return text.indexOf(PERSONS) >= 0;
    };
    got = await revoke();
    note(got.status === 500 && live(PERSONS) === 1,
         '3. the person\'s own row is not removed: a failure', state(got));
    store.fail = null;
    got = await revoke();
    note(got.status === 200 && live(SESSIONS) === 0 && live(PERSONS) === 0 &&
         !known(), '3. and the next try removes it', state(got));

    // --- 4.
    await adopt('crs-three');
    await minted.flush();
    let arrived = null;
    store.hold = async function () {
      arrived = await adopt('crs-four');
    };
    got = await revoke();
    await minted.flush();
    note(got.status === 200 && !!arrived && arrived.status === 200 &&
         !authn.sessions.get('crs-three') && !!authn.sessions.get('crs-four') &&
         known() && live(SESSIONS) === 1 && live(PERSONS) === 1,
         '4. a session that arrives meanwhile is kept, and the person',
         state(got));

    // --- 5.
    await revoke();
    await adopt('crs-five');
    await minted.flush();
    store.fail = function () {
      return true;
    };
    got = await revoke();
    note(got.status === 500 && live(SESSIONS) === 1 && live(PERSONS) === 1,
         '5. the commit fails before the process is replaced', state(got));
    require('fs').writeFileSync(process.env.CRS_OUT + '.rows',
                                JSON.stringify({
                                  keys: Array.from(keys.entries()),
                                  rows: Array.from(rows.entries()) }));
    finish();
  })().catch(function (e) {
    note(false, 'the child threw', (e && e.stack) || e);
    finish();
  });
}

// Runs the child once; `rows` is the store another left, or ''.
function life(t, dir, atomic, rows) {
  log.debug('Entering life(). ' + atomic);
  const out = path.join(dir, atomic + (rows ? '-second' : '-first'));
  const env = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|CONFIG_FILE$)/.test(key)) {
      env[key] = process.env[key];
    }
  });
  const root = path.join(__dirname, '..');
  Object.assign(env, { CRS_OUT: out, CRS_ROOT: root, CRS_ATOMIC: atomic,
    CRS_ROWS: rows, LOG_LEVEL: 'fatal',
    STS_LOG_LEVEL: 'fatal', STS_KEYS_SOURCE: 'persisted',
    STS_KEYS_KEK_PROVIDER: 'file', STS_KEYS_KEK_FILE: path.join(dir, 'kek'),
    STS_SECRETS_ALLOW_LOCAL_SECRETS: 'true',
    STS_AUTHN_SESSION_WINDOW: 'off', STS_PERSISTENCE_MODE: 'postgres' });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + child.toString() + ')()'], {
      cwd: root, env: env, encoding: 'utf8', timeout: 180000 });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug('Caught in life(): ' + ((e && e.message) || e));
    findings = null;
  }
  if (t.check(Array.isArray(findings),
              'units ' + atomic + ': the child process reported',
              'status=' + result.status + ' ' +
              String(result.stderr || '').slice(-2000))) {
    findings.forEach(function (one) {
      t.check(one.ok, 'units ' + atomic + ': ' + one.what, one.detail);
    });
  }
  log.debug('Leaving life().');
  return out + '.rows';
}

function run(t) {
  log.debug('Entering run().');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'crs-'));
  fs.writeFileSync(path.join(dir, 'kek'),
                   nodeCrypto.randomBytes(32).toString('base64'),
                   { encoding: 'utf8', mode: 0o600 });
  ['on', 'off'].forEach(function (atomic) {
    const rows = life(t, dir, atomic, '');
    if (t.check(fs.existsSync(rows), 'units ' + atomic +
                ': 5. the store was left')) {
      life(t, dir, atomic, rows);
    }
  });
  fs.rmSync(dir, { recursive: true, force: true });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'cell_revocation_stored',
  describe: 'a person\'s home cell is told they were ended here only once ' +
            'that is stored, and a try after a failed one stores it',
  run: run
};
