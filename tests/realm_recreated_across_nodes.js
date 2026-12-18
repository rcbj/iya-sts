// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: realm_recreated_across_nodes.js
//
// ===========================================================================
// A REALM REMOVED AND DEFINED AGAIN ON ANOTHER NODE IS REPLACED HERE, AND
// NOTHING OF THE NEW ONE IS DELETED FROM THE STORE (#2403's follow-up).
//
// `realm.createdAt` names which realm of an id this is, and `audit.js` shows
// a realm's administrators only the rows recorded since it. A node that
// learned of a removal and a re-creation in one realm read (the id never
// missing from what it read) went through `realms.update()`, which never
// changes `createdAt`: it went on holding the predecessor's partitions and
// showed the new realm's administrators the predecessor's last thirty days.
//
// Two nodes over a PostgreSQL double: THIS process is node A, a real
// persistence.js; node B is the double's writer, which writes what node B's
// flushes would — the realm row with its own `created_at`, the change rows,
// and the new realm's key rows.
//
//   1. a realm A created is restored with the stored `createdAt`;
//   2. B removes it and defines it again: A's realm takes the stored
//      `createdAt`, A's partitions of the predecessor are gone, the audit
//      read keeps only rows since the new instant;
//   3. and A deletes nothing from the store for it — no key row, no
//      used-assertion history, no realm row, and no directory row its
//      shadow remembered for the predecessor — at its next flush either;
//   4. a change of the same instance is an update: partitions kept;
//   5. a stored `createdAt` A lacks is copied onto A's realm.
//
// In a CHILD PROCESS: the double is put in the require cache.
// ===========================================================================

delete process.env.CONFIG_FILE;

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const log = require('bunyan').createLogger({ name:
  'realm_recreated_across_nodes', level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');

function nodeAChild() {
  const ROOT = process.env.RRA_ROOT;
  const OUT = process.env.RRA_OUT;
  const findings = [];
  function note(ok, what, detail) {
    findings.push({ ok: !!ok, what: what,
                    detail: detail === undefined ? '' : String(detail) });
  }
  const db = { realms: new Map(), log: [], deletes: [], seen: [] };
  const rows = function (list) {
    return Promise.resolve({ rows: list, rowCount: list.length });
  };
  const json = function (value) {
    return typeof value === 'string' ? JSON.parse(value) : value;
  };
  db.query = function (sql, params) {
    const text = String(sql).replace(/\s+/g, ' ').trim();
    const p = params || [];
    db.seen.push(text.slice(0, 60));
    if (/^DELETE /.test(text)) {
      db.deletes.push({ text: text, params: p });
    }
    if (/^SELECT to_regclass/.test(text)) {
      const row = {};
      for (let i = 0; i < 200; i++) {
        row['o' + i] = 'present';
      }
      return rows([row]);
    }
    if (/^INSERT INTO sts_changes/.test(text)) {
      // A row is five parameters since `txn` (#1590 P5): counted from
      // the statement's column list, so either shape reads.
      const width = /sts_changes \(([^)]*)\)/.exec(text)[1].split(',')
        .length;
      for (let i = 0; i + width - 1 < p.length; i += width) {
        db.log.push({ seq: db.log.length + 1, origin: p[i], kind: p[i + 1],
                      realm: p[i + 2], key: p[i + 3] });
      }
      return rows([]);
    }
    if ((/SELECT COALESCE\(MAX\(seq\), 0\) AS seq FROM sts_changes/
          .test(text) || /sts:(latestChangeSeq|changeCeiling) /.test(text))) {
      return rows([{ seq: db.log.length }]);
    }
    if (/sts:changesSince /.test(text)) {
      return rows(db.log.filter(function (row) {
        return row.seq > Number(p[0]);
      }).slice(0, Number(p[1]) || 500));
    }
    if (/^SELECT id, name, description, created_at, overrides, domain, retiring_at FROM sts_realms/
          .test(text)) {
      return rows(Array.from(db.realms.values()).map(function (row) {
        return Object.assign({}, row,
                             { overrides: Object.assign({}, row.overrides) });
      }));
    }
    if (/^DELETE FROM sts_realms/.test(text)) {
      db.realms.delete(p[0]);
      return rows([]);
    }
    if (/^INSERT INTO sts_realms/.test(text)) {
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
      db.realms.set(p[0], { id: p[0],
                            name: had && !p[5] ? had.name : p[1],
                            description: had && !p[6] ? had.description
                                                      : p[2],
                            created_at: (had && had.created_at) || p[3],
                            overrides: overrides,
                            domain: (had && had.domain) || p[10],
                            retiring_at: null });
      return rows([]);
    }
    return rows([]);
  };
  function FakeClient() {}
  FakeClient.prototype.query = function (sql, params) {
    return db.query(sql, params);
  };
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
  FakePool.prototype.query = FakeClient.prototype.query;
  FakePool.prototype.end = function () { return Promise.resolve(); };
  require(ROOT + '/tests/tools/store_double')
    .install({ Pool: FakePool, Client: FakeClient });

  // Node B's flushes: the realm row, then the change row that announces it.
  function nodeBWrites(change) {
    change();
    db.log.push({ seq: db.log.length + 1, origin: 'node-b', kind: 'realms',
                  realm: '', key: '' });
  }
  function settle() {
    return new Promise(function (resolve) { setTimeout(resolve, 50); });
  }

  (async function () {
    process.env.STS_PERSISTENCE_MODE = 'postgres';
    process.env.STS_PERSISTENCE_COORDINATE = 'true';
    const realms = require(ROOT + '/common/realms');
    const keystore = require(ROOT + '/common/keystore');
    const audit = require(ROOT + '/common/audit');
    const persistence = require(ROOT + '/persistence/persistence');
    // The directory: a Map per realm, emptied when its realm is removed,
    // as `ldap_server.js`'s per-realm store is.
    const entries = new Map();
    const realmRows = function (id) {
      if (!entries.has(id)) {
        entries.set(id, new Map());
      }
      return entries.get(id);
    };
    realms.onRemove(function (id) {
      entries.delete(String(id));
    });
    persistence.setDirectory({
      realmEntries: function (id) {
        return Array.from(realmRows(id).entries()).map(function (pair) {
          return { key: pair[0], entry: pair[1] };
        });
      },
      replaceRealm: function () {},
      entryAt: function (id, key) {
        return realmRows(id).get(key) || null;
      },
      applyEntry: function () {},
      removeEntry: function () {}
    });
    await persistence.start();
    await persistence.coordinate();
    // The keystore's store, so a purge that would delete key rows is seen.
    const keyDeletes = [];
    keystore.setStore({
      loadKeys: function () { return Promise.resolve(null); },
      saveKeys: function () { return Promise.resolve(); },
      deleteKeys: function (id) {
        keyDeletes.push(String(id));
        return Promise.resolve();
      }
    });
    // A per-realm partition, as every store this service declares is.
    const held = realms.map();

    const ID = 'rra-r';
    realms.create({ id: ID, name: ID });
    const DN = 'uid=pred,ou=users,dc=rra-r,dc=example';
    realmRows(ID).set(DN.toLowerCase(), {
      dn: DN, attributes: { uid: ['pred'], objectClass: ['inetOrgPerson'] },
      createdAt: Date.now(), modifiedAt: Date.now(), origin: 'test' });
    persistence.directoryChanged();
    await persistence.flush();
    note(db.seen.some(function (text) {
      return /^INSERT INTO sts_ldap_entries/.test(text);
    }), '1. (its directory entry is written down)');
    const first = Number(db.realms.get(ID).created_at);
    note(first > 0 && Number(realms.get(ID).createdAt) === first,
         '1. a realm this node created is stored with its createdAt',
         JSON.stringify({ stored: first, here: realms.get(ID).createdAt }));
    realms.run(realms.get(ID), function () {
      held.set('k', 'predecessor');
    });

    // 4 first: a change of the SAME instance is an update.
    nodeBWrites(function () {
      db.realms.get(ID).overrides['saml2.publishAlgorithmSupport'] = 'false';
    });
    await persistence.syncNow();
    note(Number(realms.get(ID).createdAt) === first &&
         realms.run(realms.get(ID), function () {
           return held.get('k');
         }) === 'predecessor' &&
         realms.get(ID).overrides['saml2.publishAlgorithmSupport'] ===
           'false',
         '4. a change of the same realm is an update: its createdAt and ' +
         'its partitions are kept', String(realms.get(ID).createdAt));

    // 2: node B removes the realm and defines it again, between two of this
    // node's realm reads. Its row has a createdAt of its own.
    const second = first + 60000;
    keyDeletes.length = 0;
    db.deletes.length = 0;
    nodeBWrites(function () {
      db.realms.set(ID, { id: ID, name: ID + '-again', description: '',
                          created_at: second, overrides: {},
                          domain: db.realms.get(ID).domain,
                          retiring_at: null });
    });
    await persistence.syncNow();
    await settle();
    const now = realms.get(ID);
    note(!!now && Number(now.createdAt) === second &&
         now.name === ID + '-again',
         '2a. the realm defined again elsewhere is the realm held here, ' +
         'with the stored createdAt',
         JSON.stringify({ createdAt: now && now.createdAt,
                          name: now && now.name }));
    note(realms.run(now, function () {
      return held.get('k');
    }) === undefined,
    '2b. and what this node held for the predecessor is gone');
    const since = realms.run(now, function () {
      return audit.instanceSince();
    });
    note(since === second,
         '2c. the audit read keeps only rows since the new instant',
         String(since));

    // 3: nothing deleted from the store for it, now or at the next flush —
    // a full walk of the directory included, which is where a shadow still
    // naming the predecessor's entry would read the new realm's row of that
    // DN (not applied here yet) as one this node removed.
    persistence.directoryChanged();
    await persistence.flush();
    await settle();
    const ownDeletes = db.deletes.filter(function (one) {
      return (one.params || []).some(function (v) {
        return v === ID || (Array.isArray(v) && v.indexOf(ID) >= 0);
      });
    });
    note(keyDeletes.length === 0,
         '3a. no key row of the id is deleted (they are the new realm\'s)',
         JSON.stringify(keyDeletes));
    note(ownDeletes.length === 0 && !!db.realms.get(ID) &&
         Number(db.realms.get(ID).created_at) === second,
         '3b. nor any other row of it, and its stored row is the new one',
         JSON.stringify(ownDeletes.map(function (one) {
           return one.text.slice(0, 80);
         })));

    // 5: a stored createdAt this node lacks is copied.
    realms.get(ID).createdAt = 0;
    nodeBWrites(function () {
      db.realms.get(ID).overrides['saml2.publishAlgorithmSupport'] = 'true';
    });
    await persistence.syncNow();
    note(Number(realms.get(ID).createdAt) === second &&
         realms.get(ID).overrides['saml2.publishAlgorithmSupport'] === 'true',
         '5. a stored createdAt this node lacks is copied onto its realm',
         String(realms.get(ID).createdAt));

    await persistence.stop();
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  })().catch(function (e) {
    findings.push({ ok: false, what: 'node A ran to the end',
                    detail: e && e.stack });
    require('fs').writeFileSync(OUT, JSON.stringify(findings));
    process.exit(0);
  });
}

function inAChild(t, main, label) {
  log.debug("Entering inAChild(). " + label);
  const out = path.join(os.tmpdir(), 'realm-recreated-' + label + '-' +
                        process.pid + '-' +
                        require('crypto').randomBytes(8).toString('hex') +
                        '.json');
  const clean = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(STS_|OID4VC|OID4VP|OAUTH2_|LDAP_|KRB5_|CONFIG_FILE$)/.test(key)) {
      clean[key] = process.env[key];
    }
  });
  const result = childProcess.spawnSync(process.execPath,
    ['-e', '(' + main.toString() + ')()'], {
      env: Object.assign(clean, { LOG_LEVEL: 'fatal', RRA_ROOT: ROOT,
                                  RRA_OUT: out }),
      encoding: 'utf8', timeout: 300000, cwd: ROOT
    });
  let findings = null;
  try {
    findings = JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
    // No report: the child died first; its status and stderr say why.
    findings = null;
  }
  try {
    fs.unlinkSync(out);
  } catch (e) {
    // Never written, which the read above has already reported.
    log.debug("Caught in inAChild(): " + ((e && e.message) || e));
  }
  if (!t.check(Array.isArray(findings), 'the ' + label + ' child process ' +
                                        'reported its findings',
               'exit ' + result.status + ' ' +
               String(result.stderr || '').slice(-1200))) {
    log.debug("Leaving inAChild().");
    return;
  }
  findings.forEach(function (one) {
    t.check(one.ok, one.what, one.detail);
  });
  log.debug("Leaving inAChild().");
}

async function run(t) {
  log.debug("Entering run().");
  inAChild(t, nodeAChild, 'node-a');
  log.debug("Leaving run().");
}

module.exports = {
  name: 'realm_recreated_across_nodes',
  describe: 'A realm removed and defined again on another node is replaced ' +
            'here with the stored createdAt, its predecessor\'s partitions ' +
            'purged and nothing of the new realm deleted from the store ' +
            '(#2403)',
  run: run
};
