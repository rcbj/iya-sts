// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: cell_revocation_stored.js
//
// ---------------------------------------------------------------------------
// A PERSON'S HOME CELL IS TOLD THAT WHAT THIS CELL HELD FOR THEM IS ENDED ONLY
// ONCE THAT IS STORED (#3312). `revoke-subject` ends it in memory and then
// waits for the store; home tries again after a failure, so a try after a
// failed one has to reach the store too, and may not answer "nothing here"
// while the rows are still there for the next process that starts.
//
//   1. The commit fails: a failure, the person is kept, and both rows are
//      still stored.
//   2. The next try, with nothing else writing meanwhile, removes both.
//   3. Only the removal of the person fails: a failure, and the next try
//      removes that row.
//   4. A new session of the person arrives while the commit is out: it and
//      the person stay.
//
// In a CHILD PROCESS: the minted store is one per process, and here it is the
// real one over a driver whose writes this file fails or holds. The person
// (`crs-person`), the cells ("a" is this one, "b" is home) and the sessions
// are made here. No store is opened by `persistence.start()`, so no retry
// timer runs and only the next try can write what a failed one left.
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
  const SESSIONS = 'authn.sessions';
  const PERSONS = 'cells.projections';
  (async function () {
    const { EventEmitter } = require('events');
    require(ROOT + '/common/protocol_stack');
    const config = require(ROOT + '/common/config');
    const keystore = require(ROOT + '/common/keystore');
    const cells = require(ROOT + '/common/cells');
    const channels = require(ROOT + '/common/cell_channel');
    const { CellSessions } = require(ROOT + '/common/cell_sessions');
    const authn = require(ROOT + '/authn/authn');
    const ldap = require(ROOT + '/ldap/ldap_server');
    const minted = require(ROOT + '/persistence/persistence_minted');
    keystore.setStore({
      loadKeys: async function () {
        return [];
      },
      saveKeys: async function () {},
      deleteKeys: async function () {}
    });
    await keystore.start();
    // A real session, whose record is what home would send.
    ldap.createUser('crs-person', { invent: false });
    // As home sends them: the one identifier, in the projection, in its
    // attributes and in the session.
    const entry = ldap.existingUserEntry('crs-person');
    const DN = entry.dn;
    const UUID = String(entry.attributes.entryuuid[0]).toLowerCase();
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

    // THE STORE: rows as the driver is given them, one map per handle.
    const rows = new Map();
    const store = { fail: null, hold: null };
    const idOf = function (row) {
      return [row.handle, row.realm, row.key].join('|');
    };
    config.setOverride('global.mode', 'product');
    config.setOverride('persistence.minted', true);
    minted.reset();
    minted.setDriver({
      origin: function () {
        return 'crs';
      },
      loadMinted: async function () {
        return [];
      },
      saveMinted: async function (upserts, deletes) {
        if (store.hold) {
          await store.hold();
        }
        if (store.fail && upserts.concat(deletes).some(store.fail)) {
          throw new Error('the store refused on purpose');
        }
        upserts.forEach(function (row) {
          rows.set(idOf(row), row);
        });
        deletes.forEach(function (row) {
          rows.delete(idOf(row));
        });
      },
      readMinted: async function () {
        return null;
      }
    }, 'postgres');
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
      sent += 1;
      return ask('adopt-session', { realm: '',
        session: Object.assign(JSON.parse(record), { id: id }),
        projection: { uuid: UUID,
          dn: DN,
          name: 'crs-person', home: 'b', expiresAt: Date.now() + sent * 60000,
          attributes: { uid: ['crs-person'], cn: ['crs-person'],
                        entryuuid: [UUID] } } });
    };
    const revoke = function () {
      return ask('revoke-subject', { realm: '', uuid: UUID,
                                     reason: 'disabled' });
    };
    const state = function (got) {
      return JSON.stringify([got, live(SESSIONS), live(PERSONS), known()]);
    };

    // --- 1.
    authn.sessions.delete(made.id);
    await adopt('crs-one');
    await minted.flush();
    note(!!made.id && made.user.sub === 'urn:uuid:' + UUID &&
         live(SESSIONS) === 1 && live(PERSONS) === 1 && known(),
         '1. the session and the person are stored', state(null));
    store.fail = function () {
      return true;
    };
    let got = await revoke();
    note(got.status === 500 && !authn.sessions.get('crs-one') &&
         live(SESSIONS) === 1 && live(PERSONS) === 1,
         '1. the commit fails: a failure, and both rows are still there',
         state(got));
    note(known(), '1. the person is kept for the next try', state(got));

    // --- 2.
    store.fail = null;
    got = await revoke();
    note(got.status === 200 && live(SESSIONS) === 0 && live(PERSONS) === 0 &&
         !known(), '2. the next try alone removes both, and then says so',
         state(got));

    // --- 3.
    await adopt('crs-two');
    await minted.flush();
    store.fail = function (row) {
      return row.handle === PERSONS;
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
      store.hold = null;
      arrived = await adopt('crs-four');
    };
    got = await revoke();
    await minted.flush();
    note(got.status === 200 && !!arrived && arrived.status === 200 &&
         !authn.sessions.get('crs-three') && !!authn.sessions.get('crs-four') &&
         known() && live(SESSIONS) === 1 && live(PERSONS) === 1,
         '4. a session that arrives meanwhile is kept, and the person',
         state(got));
    finish();
  })().catch(function (e) {
    note(false, 'the child threw', (e && e.stack) || e);
    finish();
  });
}

function run(t) {
  log.debug('Entering run().');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'crs-'));
  const out = path.join(dir, 'out.json');
  const kek = path.join(dir, 'kek');
  fs.writeFileSync(kek, nodeCrypto.randomBytes(32).toString('base64'),
                   { encoding: 'utf8', mode: 0o600 });
  const env = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|CONFIG_FILE$)/.test(key)) {
      env[key] = process.env[key];
    }
  });
  const root = path.join(__dirname, '..');
  Object.assign(env, { CRS_OUT: out, CRS_ROOT: root, LOG_LEVEL: 'fatal',
    STS_LOG_LEVEL: 'fatal', STS_KEYS_SOURCE: 'persisted',
    STS_KEYS_KEK_PROVIDER: 'file', STS_KEYS_KEK_FILE: kek,
    STS_SECRETS_ALLOW_LOCAL_SECRETS: 'true',
    STS_AUTHN_SESSION_WINDOW: 'off' });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + child.toString() + ')()'], {
      cwd: root, env: env, encoding: 'utf8', timeout: 180000 });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug('Caught in run(): ' + ((e && e.message) || e));
    findings = null;
  }
  fs.rmSync(dir, { recursive: true, force: true });
  if (t.check(Array.isArray(findings),
              'the child process reported its findings',
              'status=' + result.status + ' ' +
              String(result.stderr || '').slice(-2000))) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'cell_revocation_stored',
  describe: 'a person\'s home cell is told they were ended here only once ' +
            'that is stored, and a try after a failed one stores it',
  run: run
};
