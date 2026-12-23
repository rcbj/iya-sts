// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: refused_stored_settings.js
//
// ===========================================================================
// A STORED SETTING REFUSED AT THE START STAYS IN THE STORE UNTIL SOMEBODY
// DECIDES IT (#3127).
//
// The start reports a stored setting that names no row, or whose value is
// outside its row's bounds, as STS-CORE-0008 and says it is left in the
// store. The next change of any other setting then deleted it: a flush diffs
// what is live against what is stored, and a refused value is stored and not
// live, which read as cleared here. An installation that went back a version
// and forward again had lost the newer version's settings.
//
// Each step is run over a PostgreSQL double and over the LDIF files, for the
// service's settings and for a realm's:
//
//   1. an unrelated change leaves every refused row as it was
//   2. a write that is undone leaves the refused row too
//   3. setting one to a valid value replaces it, and only it
//   4. clearing one deletes it, and only it
//   5. PostgreSQL only: a value another node wrote and this one refuses is
//      not written over with the value this process still holds
//   6. a reset of everything deletes them all
//
// In a CHILD PROCESS each: it opens a store, which is process-wide state.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name: 'refused_stored_settings',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

// Runs in the child, as `node -e` source: exempt from the Entering/Leaving
// rule (the root CLAUDE.md, *Code style*).
function child() {
  const fs = require('fs');
  const path = require('path');
  const ROOT = process.env.RSS_ROOT;
  const DIR = process.env.RSS_DIR;
  const KIND = process.env.RSS_KIND;
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: KIND + ' ' + what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  const ID = 'rss-a';
  const UNKNOWN = 'some.setting.of.a.newer.version';
  const LOW = 'saml2.assertionLifetimeMin';
  const LOW2 = 'saml11.assertionLifetimeMin';
  const refused = {};
  refused[UNKNOWN] = 'theirs';
  refused[LOW] = 0;
  refused[LOW2] = 0;

  const db = { appconfig: new Map(), realms: new Map(), log: [] };
  const rows = function (list) {
    return Promise.resolve({ rows: list, rowCount: list.length });
  };
  const json = function (value) {
    return typeof value === 'string' ? JSON.parse(value) : value;
  };
  function query(sql, params) {
    const text = String(sql).replace(/\s+/g, ' ').trim();
    const p = params || [];
    if (/^SELECT to_regclass/.test(text)) {
      const row = {};
      for (let i = 0; i < 200; i++) {
        row['o' + i] = 'present';
      }
      return rows([row]);
    }
    if (/SELECT COALESCE\(MAX\(seq\), 0\) AS seq FROM sts_changes/
          .test(text) || /sts:(latestChangeSeq|changeCeiling) /.test(text)) {
      return rows([{ seq: db.log.length }]);
    }
    if (/sts:changesSince /.test(text)) {
      return rows(db.log.filter(function (row) {
        return row.seq > Number(p[0]);
      }));
    }
    if (/^SELECT id, name, description, created_at, overrides/.test(text)) {
      return rows(Array.from(db.realms.values()).map(function (row) {
        return Object.assign({}, row,
                             { overrides: Object.assign({}, row.overrides) });
      }));
    }
    if (/^SELECT key, value FROM sts_appconfig/.test(text)) {
      return rows(Array.from(db.appconfig.keys()).map(function (key) {
        return { key: key, value: { raw: db.appconfig.get(key) } };
      }));
    }
    if (/^INSERT INTO sts_appconfig/.test(text)) {
      db.appconfig.set(p[0], json(p[1]).raw);
      return rows([]);
    }
    if (/^DELETE FROM sts_appconfig/.test(text)) {
      (p[0] || []).forEach(function (key) {
        db.appconfig.delete(key);
      });
      return rows([]);
    }
    if (/^INSERT INTO sts_realms/.test(text)) {
      // The driver's merge: `(stored - cleared) || set`, or the whole.
      const had = db.realms.get(p[0]);
      let overrides = Object.assign({}, (had && had.overrides) || {});
      if (!had || p[9]) {
        overrides = json(p[4]) || {};
      } else {
        (p[7] || []).forEach(function (key) {
          delete overrides[key];
        });
        Object.assign(overrides, json(p[8]) || {});
      }
      db.realms.set(p[0], Object.assign({ id: p[0], name: p[1],
        description: p[2], created_at: p[3], domain: p[10],
        retiring_at: null }, had, { overrides: overrides }));
      return rows([]);
    }
    return rows([]);
  }
  function FakeClient() {}
  FakeClient.prototype.query = query;
  FakeClient.prototype.release = function () {};
  FakeClient.prototype.on = function () {};
  FakeClient.prototype.removeListener = function () {};
  FakeClient.prototype.connect = function () { return Promise.resolve(); };
  FakeClient.prototype.end = function () { return Promise.resolve(); };
  function FakePool() {}
  FakePool.prototype.on = function () {};
  FakePool.prototype.connect = function () {
    return Promise.resolve(new FakeClient());
  };
  FakePool.prototype.query = query;
  FakePool.prototype.end = function () { return Promise.resolve(); };

  // What the store holds, whichever it is.
  function settings() {
    return KIND === 'postgres' ? Object.fromEntries(db.appconfig)
      : JSON.parse(fs.readFileSync(path.join(DIR, 'appconfig.json'), 'utf8'))
        .overrides;
  }
  function ofRealm() {
    return KIND === 'postgres' ? db.realms.get(ID).overrides
      : JSON.parse(fs.readFileSync(path.join(DIR, 'realms.json'), 'utf8'))
        .realms.filter(function (one) {
          return one.id === ID;
        })[0].overrides;
  }
  // Whether `held` has exactly these refused rows, each as it was stored.
  function holds(held, keys) {
    return Object.keys(refused).every(function (key) {
      return keys.indexOf(key) >= 0 ? held[key] === refused[key]
        : !Object.prototype.hasOwnProperty.call(held, key);
    });
  }

  (async function () {
    if (KIND === 'postgres') {
      process.env.STS_PERSISTENCE_COORDINATE = 'true';
      Object.keys(refused).forEach(function (key) {
        db.appconfig.set(key, refused[key]);
      });
      db.realms.set(ID, { id: ID, name: ID, description: '',
        created_at: Date.now(), domain: 'rss-a.example.com',
        retiring_at: null, overrides: Object.assign({}, refused) });
      require(ROOT + '/tests/tools/store_double')
        .install({ Pool: FakePool, Client: FakeClient });
    } else {
      fs.writeFileSync(path.join(DIR, 'appconfig.json'),
                       JSON.stringify({ version: 1, overrides: refused }));
      fs.writeFileSync(path.join(DIR, 'realms.json'), JSON.stringify({
        version: 1, realms: [{ id: ID, name: ID, description: '',
          createdAt: Date.now(), domain: 'rss-a.example.com',
          overrides: refused }] }));
    }
    process.env.STS_PERSISTENCE_MODE = KIND;
    process.env.STS_PERSISTENCE_DATA_DIR = DIR;
    process.env.STS_PERSISTENCE_APPCONFIG = 'true';
    process.env.STS_PERSISTENCE_REALMS = 'true';
    process.env.STS_PERSISTENCE_WRITE_DELAY = '0';
    const config = require(ROOT + '/common/config');
    const realms = require(ROOT + '/common/realms');
    const persistence = require(ROOT + '/persistence/persistence');
    persistence.setDirectory({
      realmEntries: function () { return []; },
      replaceRealm: function () {},
      entryAt: function () { return null; },
      applyEntry: function () {},
      removeEntry: function () {}
    });
    await persistence.start();
    const inRealm = function (fn) {
      return realms.run(realms.get(ID), fn);
    };
    note(persistence.activeMode() === KIND && !!realms.get(ID) &&
         config.sourceOf(LOW) !== 'override' &&
         Object.keys(refused).every(function (key) {
           return !Object.prototype.hasOwnProperty.call(
             realms.get(ID).overrides, key);
         }),
         '0. (the store opened, and refused each of them)',
         JSON.stringify(persistence.status().lastError || ''));
    const ALL = Object.keys(refused);

    config.setOverride('audit.maxEvents', 4321);
    realms.setOverride(ID, 'saml.organizationName', 'Unrelated');
    await persistence.flush();
    note(settings()['audit.maxEvents'] === 4321 && holds(settings(), ALL),
         '1. an unrelated change leaves the refused settings in the store',
         JSON.stringify(settings()));
    note(ofRealm()['saml.organizationName'] === 'Unrelated' &&
         holds(ofRealm(), ALL),
         '1. and a realm\'s', JSON.stringify(ofRealm()));

    config.setOverride(LOW, 15);
    config.restorePersistedOverride(LOW, { present: false, refused: true });
    realms.setOverride(ID, LOW, 15);
    realms.restorePersistedField(ID, LOW,
                                 { field: LOW, present: false,
                                   refused: true });
    config.setOverride('audit.maxEvents', 4322);
    await persistence.flush();
    note(holds(settings(), ALL) && holds(ofRealm(), ALL),
         '2. a write that was undone leaves them as they were',
         JSON.stringify([settings(), ofRealm()]));

    config.setOverride(LOW, 15);
    realms.setOverride(ID, LOW, 16);
    await persistence.flush();
    note(settings()[LOW] === 15 && ofRealm()[LOW] === 16 &&
         settings()[UNKNOWN] === 'theirs' && ofRealm()[UNKNOWN] === 'theirs',
         '3. a valid value replaces the refused one, and only it',
         JSON.stringify([settings(), ofRealm()]));

    config.clearOverride(LOW);
    const cleared = config.clearOverride(LOW2);
    inRealm(function () {
      config.clearOverride(LOW);
      config.clearOverride(LOW2);
    });
    await persistence.flush();
    note(cleared.ok && holds(settings(), [UNKNOWN]) &&
         holds(ofRealm(), [UNKNOWN]),
         '4. a cleared setting leaves the store, refused or replaced, and ' +
         'only it', JSON.stringify([cleared, settings(), ofRealm()]));

    if (KIND === 'postgres') {
      await persistence.coordinate();
      db.appconfig.set('audit.maxEvents', 'of a newer version');
      db.log.push({ seq: db.log.length + 1, origin: 'node-b',
                    kind: 'appconfig', realm: '', key: '' });
      await persistence.syncNow();
      config.setOverride(LOW, 17);
      await persistence.flush();
      note(settings()['audit.maxEvents'] === 'of a newer version' &&
           settings()[LOW] === 17 &&
           Number(config.value('audit.maxEvents')) === 4322,
           '5. a value another node wrote and this one refuses is not ' +
           'written over', JSON.stringify(settings()));
    }

    config.clearAllOverrides();
    inRealm(function () {
      config.clearAllOverrides();
    });
    await persistence.flush();
    note(Object.keys(settings()).length === 0 &&
         Object.keys(ofRealm()).length === 0,
         '6. a reset of everything deletes them all',
         JSON.stringify([settings(), ofRealm()]));
    note(persistence.status().failures === 0, '7. no write failed',
         JSON.stringify(persistence.status().lastError || ''));
  })().catch(function (e) {
    findings.push({ ok: false, what: KIND + ' the child ran to the end',
                    detail: e && e.stack });
  }).then(function () {
    fs.writeFileSync(path.join(DIR, 'findings.json'),
                     JSON.stringify(findings));
    process.exit(0);
  });
}

function runChild(kind) {
  log.debug("Entering runChild(). " + kind);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-refused-'));
  log.debug("Leaving runChild().");
  return new Promise(function (resolve) {
    childProcess.execFile(process.execPath,
      ['-e', '(' + child.toString() + ')();'],
      { cwd: ROOT, maxBuffer: 64 * 1024 * 1024,
        env: Object.assign({}, process.env, {
          RSS_ROOT: ROOT, RSS_DIR: dir, RSS_KIND: kind,
          NODE_PATH: path.join(ROOT, 'node_modules') }) },
      function (err, stdout, stderr) {
        let findings = null;
        try {
          findings = JSON.parse(fs.readFileSync(
            path.join(dir, 'findings.json'), 'utf8'));
        } catch (e) {
          log.debug("Caught in runChild(): " + ((e && e.message) || e));
          findings = [{ ok: false, what: kind + ' the child answered',
                        detail: String((err && err.message) || '') +
                          String(stderr || stdout || '').slice(-2000) }];
        }
        fs.rmSync(dir, { recursive: true, force: true });
        resolve(findings);
      });
  });
}

async function run(t) {
  log.debug("Entering run().");
  const both = await Promise.all([runChild('postgres'), runChild('ldif')]);
  both.forEach(function (findings) {
    findings.forEach(function (one) {
      t.check(one.ok, one.what, one.detail);
    });
  });
  log.debug("Leaving run().");
}

module.exports = {
  name: 'refused_stored_settings',
  describe: 'that a stored setting refused at the start stays in the store ' +
            'until it is set, cleared or reset',
  run: run
};
