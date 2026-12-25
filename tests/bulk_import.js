// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: bulk_import.js
//
// ===========================================================================
// THE BULK DIRECTORY IMPORT (#629): people from an LDIF file into a realm's
// `ou=users`, offline, exactly as the normal doors would have left them.
//
//   A. A RECORD: what is accepted and what is refused (STS-LDAP-0155, 0156)
//      — a DN outside ou=users, an RDN that is not a plain uid, uid values
//      missing the RDN value, a credential, an operational or sts attribute,
//      a group's class, a URL value, two records in one block, a changetype
//      other than add; the stored entry's attributes in `putEntry()`'s
//      order; `normalizeDn()`.
//   B. THE STREAM: records, their ordinals and lines, folded and base64
//      values through the service's own codec, a URL line marked; the
//      generator's people read back as candidates.
//   C. THE STATEMENTS: the insert is guarded by the DN and by both of
//      `byName()`'s name lookups; the classification asks the same; the
//      lock is the realm's advisory lock; the count sums its shards.
//   E. AGAINST A pg DOUBLE (#637): a role that does not own the table is
//      issued no gin_clean_pending_list(), ANALYZE or table lock; MAINTAIN
//      analyzes (17+); a batch seals and inserts outside the lock and
//      checks again under it on a second connection, and a name another
//      import committed first is deleted again before the commit. Then
//      A FILE THAT COLLIDES WITH ITSELF (#3434), against a store held in
//      memory: E10 the same people, counts and refusals for batches of 1, 3,
//      10 and 1000, as a plain walk of the file gives them; E11 a record
//      whose holder another import kept out is looked at again; E12 the
//      ceiling cuts the same people; E13 whatever another import takes
//      during a batch, the first of the file wins, and a chain of 1,000
//      records is one round; E14 a fault in a later round is resumed.
//   D. AGAINST A REAL POSTGRES, when STS_TEST_POSTGRES_URL names one the test
//      may create a database in (an owner; STS_TEST_POSTGRES_CA for its CA):
//      a database of its own, the service started once in a child to seed
//      it (development mode, keys persisted under a file KEK, so the
//      directory is SEALED), then the import, in a child, as an operator
//      runs it:
//        D1 every person present, sealed, opening to the expected entry;
//        D2 the counters equal a fresh count, and the per-data-key counters
//           a fresh sum;
//        D3 a username held in the store (alice, seeded) and one held
//           earlier in the file are not imported (STS-LDAP-0160), a DN
//           repeated is present, refused records are counted by code;
//        D4 a re-run adds nothing and seals nothing new;
//        D5 the service, started again with a WINDOWED directory, finds the
//           people through `existingUserEntry()`, `byName`, `entryByUuid()`
//           (SCIM's id) and an LDAP search by uid on its own listener;
//        D6 a running service (a fresh change reader) is refused
//           (STS-LDAP-0153); `ldap.maxEntries` stops the import
//           (STS-LDAP-0157) and a re-run with a raised ceiling resumes;
//        D7 two imports at once (#637): disjoint files both land whole;
//           two files proposing the same usernames admit each once; the
//           same people in opposite orders land once, without deadlock;
//           no username is held twice and the counters stay exact;
//        D8 an import that commits between another's two questions: its
//           people are PRESENT for the other, never taken (#3429);
//        D9 many races of two files that overlap in every way, in this
//           process, and every stored row, name holder and index column
//           compared with both files (STS_TEST_BULK_IMPORT_RACES);
//        D11 E10 on the real statements, and races of two files that collide
//           with themselves and with each other (#3434);
//        D10 the same with the tool itself, sealed, on realms that have no
//           directory data key yet.
//      The database is dropped afterwards. Skipped (and said) otherwise.
// ===========================================================================

const fs = require('fs');
const os = require('os');
const path = require('path');
const childProcess = require('child_process');

const { onDatabase } = require('./tools/database_url');

const log = require('bunyan').createLogger({ name: 'bulk_import',
  level: process.env.LOG_LEVEL || 'info' });

const ROOT = path.join(__dirname, '..');
const CHILD = 'STS_TEST_BULK_IMPORT_CHILD';
// How many times two overlapping imports are raced in this process (D9).
const RACES = Math.max(1, Number(process.env.STS_TEST_BULK_IMPORT_RACES) ||
                       120);
const BASE = 'dc=example,dc=com';
const USERS = 'ou=users,' + BASE;

function importer() {
  log.debug("Entering importer().");
  log.debug("Leaving importer().");
  return require('../persistence/bulk_import');
}

function person(uid, extra) {
  log.debug("Entering person().");
  const out = { dn: 'uid=' + uid + ',' + USERS, attributes: Object.assign({
    objectclass: ['top', 'person', 'organizationalPerson', 'inetOrgPerson'],
    uid: [uid], cn: ['C ' + uid], sn: ['S'], mail: [uid + '@load.example']
  }, extra || {}) };
  log.debug("Leaving person().");
  return out;
}

function recordOf(entry) {
  log.debug("Entering recordOf().");
  log.debug("Leaving recordOf().");
  return { ordinal: 1, line: 1, entry: entry, url: false, extra: false };
}

// ---------------------------------------------------------------------------
// A.
// ---------------------------------------------------------------------------
function records(t) {
  log.debug("Entering records().");
  t.log.info('=== A. a record ===');
  const bi = importer();
  const key = bi.normalizeDn(USERS);
  const ok = bi.candidateOf(recordOf(person('Ann')), key);
  t.check(ok.ok && ok.dnKey === 'uid=ann,' + USERS &&
          JSON.stringify(ok.names) === '["ann"]',
          'A1. a person directly under ou=users is a candidate, named by ' +
          'the RDN value and its uid, lower-cased', JSON.stringify(ok));
  const refused = [
    ['STS-LDAP-0155', Object.assign(person('a'),
      { dn: 'uid=a,ou=groups,' + BASE }), 'a DN outside ou=users'],
    ['STS-LDAP-0155', Object.assign(person('a'),
      { dn: 'uid=a,ou=x,' + USERS }), 'a DN two levels under ou=users'],
    ['STS-LDAP-0155', Object.assign(person('a'),
      { dn: 'cn=a,' + USERS }), 'an RDN that is not uid'],
    ['STS-LDAP-0155', Object.assign(person('a+b'),
      { dn: 'uid=a+cn=b,' + USERS }), 'a multi-valued RDN'],
    ['STS-LDAP-0155', Object.assign(person('a'),
      { dn: 'uid=a\\2cb,' + USERS }), 'an escaped RDN'],
    ['STS-LDAP-0155', person('a', { uid: ['b'] }),
     'uid values without the RDN value'],
    ['STS-LDAP-0156', person('a', { userpassword: ['x'] }), 'userPassword'],
    ['STS-LDAP-0156', person('a', { ststotpcredential: ['x'] }),
     'an sts credential attribute'],
    ['STS-LDAP-0156', person('a', { entryuuid: ['x'] }),
     'an operational attribute'],
    ['STS-LDAP-0156', person('a', { createtimestamp: ['x'] }),
     'a timestamp'],
    ['STS-LDAP-0156', person('a', { usercertificate: ['x'] }),
     'a certificate'],
    ['STS-LDAP-0156', person('a', { member: ['x'] }), 'a group\'s member'],
    ['STS-LDAP-0156', person('a', { objectclass: ['groupOfNames'] }),
     'a group\'s class'],
    ['STS-LDAP-0156', person('a', { objectclass: [] }), 'no class'],
    ['STS-LDAP-0156', person('a', { cn: [''] }), 'an empty value'],
    ['STS-LDAP-0156', person('a', { cn: ['x\u0000y'] }), 'a NUL byte'],
    ['STS-LDAP-0156', person('a', { changetype: ['modify'] }),
     'changetype modify']
  ];
  refused.forEach(function (one) {
    const got = bi.candidateOf(recordOf(one[1]), key);
    t.check(!got.ok && got.code === one[0],
            'A2. refused (' + one[0] + '): ' + one[2], JSON.stringify(got));
  });
  t.check(!bi.candidateOf(Object.assign(recordOf(person('a')),
                                        { url: true }), key).ok,
          'A2. refused: a URL value');
  t.check(!bi.candidateOf(Object.assign(recordOf(person('a')),
                                        { extra: true }), key).ok,
          'A2. refused: two records in one block');
  t.check(bi.candidateOf(recordOf(person('a', { changetype: ['add'] })),
                         key).ok,
          'A3. changetype add is an add, and is not stored');
  const two = bi.candidateOf(recordOf(person('a', { uid: ['a', 'Alias'] })),
                             key);
  t.equal(JSON.stringify(two.names), '["a","alias"]',
          'A4. every uid value is a name the record proposes');
  const stored = bi.storedOf(ok, '20261014000000Z', 'fr', 'u-1');
  t.equal(Object.keys(stored.attributes).join(','),
          'objectclass,uid,cn,sn,mail,createtimestamp,modifytimestamp,' +
          'preferredlanguage,stspreferredlanguagepopulated,entryuuid,' +
          'stsmailverified',
          'A5. the stored attributes are putEntry()\'s, in its order');
  t.check(stored.origin === 'bulk import' &&
          stored.createdAt === '20261014000000Z' &&
          stored.attributes.stsmailverified[0] === 'Ann@load.example' &&
          stored.attributes.entryuuid[0] === 'u-1',
          'A6. origin, timestamps, entryUUID and the verified address',
          JSON.stringify(stored));
  const own = bi.storedOf(bi.candidateOf(recordOf(person('b',
    { preferredlanguage: ['de'] })), key), 'x', 'fr', 'u');
  t.check(own.attributes.preferredlanguage[0] === 'de' &&
          !own.attributes.stspreferredlanguagepopulated,
          'A7. a record\'s own preferredLanguage is kept, and nothing is ' +
          'marked populated');
  t.check(!bi.storedOf(ok, 'x', '', 'u').attributes.preferredlanguage,
          'A8. no language where the policy populates none');
  [' UID=Ann , OU=Users,DC=Example,DC=Com ', 'uid=a,ou=users',
   'cn=x\\,y,ou=users'].forEach(function (dn) {
    t.equal(bi.normalizeDn(dn), dn.trim().split(',').map(function (p) {
      return p.trim().toLowerCase();
    }).join(','), 'A9. normalizeDn(' + JSON.stringify(dn) + ')');
  });
  const aliased = bi.candidateOf(recordOf(person('Cara', {
    stspseudonym: ['Cara.Other', 'cara@elsewhere.example']
  })), key);
  t.check(aliased.ok && aliased.names.indexOf('cara') >= 0 &&
          aliased.names.indexOf('cara.other') >= 0 &&
          JSON.stringify(aliased.mailAliases) ===
            '["cara@elsewhere.example"]',
          'A10. a live stsPseudonym is a name, and an email-shaped one ' +
          'is a mail alias', JSON.stringify(aliased));
  const pendingAttr = bi.candidateOf(recordOf(person('Cara', {
    stspseudonymverifytoken: ['x']
  })), key);
  t.check(!pendingAttr.ok && pendingAttr.code === 'STS-LDAP-0156',
          'A11. a pending verification attribute is not imported',
          JSON.stringify(pendingAttr));
  const ownUid = bi.candidateOf(recordOf(person('Cara', {
    stspseudonym: ['cara']
  })), key);
  t.check(!ownUid.ok && ownUid.code === 'STS-LDAP-0201',
          'A11. a pseudonym that is the record\'s own uid is refused',
          JSON.stringify(ownUid));
  const bad = bi.candidateOf(recordOf(person('Cara', {
    stspseudonym: ['bad,name']
  })), key);
  t.check(!bad.ok && bad.code === 'STS-LDAP-0199',
          'A11. a pseudonym with a reserved character is refused',
          JSON.stringify(bad));
  const spaced = bi.candidateOf(recordOf(person('Cara', {
    stspseudonym: ['bad name']
  })), key);
  t.check(spaced.ok && spaced.names.indexOf('bad name') >= 0 &&
          spaced.mailAliases.length === 0,
          'A11. a space is a name and not an email',
          JSON.stringify(spaced));
  log.debug("Leaving records().");
}

// ---------------------------------------------------------------------------
// B.
// ---------------------------------------------------------------------------
async function streamed(t, dir) {
  log.debug("Entering streamed().");
  t.log.info('=== B. the stream ===');
  const file = path.join(dir, 'b.ldif');
  const ldif = require('../persistence/persistence_ldif');
  fs.writeFileSync(file, [
    '# a comment', 'version: 1', '',
    'dn: uid=one,' + USERS, 'objectClass: inetOrgPerson', 'uid: one',
    ldif.ldifLine('description', 'x'.repeat(200)),
    'cn:: ' + Buffer.from('Zoë', 'utf8').toString('base64'), '', '',
    'dn: uid=two,' + USERS, 'uid: two', 'jpegPhoto:< file:///etc/passwd', '',
    'dn: uid=three,' + USERS, 'uid: three',
    'dn: uid=four,' + USERS, 'uid: four'
  ].join('\n'));
  const got = [];
  for await (const one of require('../persistence/ldif_stream')
    .records(file)) {
    got.push(one);
  }
  t.equal(got.length, 3, 'B1. three records (version and comments are not)');
  t.check(got[0].ordinal === 1 && got[0].line === 4 &&
          got[0].entry.attributes.description[0] === 'x'.repeat(200) &&
          got[0].entry.attributes.cn[0] === 'Zoë',
          'B2. a folded value and a base64 value read through the service\'s ' +
          'own codec', JSON.stringify(got[0]));
  t.check(got[1].url && !got[0].url && got[1].ordinal === 2,
          'B3. a URL line marks its record');
  t.check(got[2].extra && got[2].ordinal === 3,
          'B4. a block with two dn: is marked, not split by guesswork');
  const gen = require('./tools/generate-people-ldif');
  const opts = gen.optionsOf(['--count=3', '--stamp=abc', '--start=7']);
  const genFile = path.join(dir, 'gen.ldif');
  const sink = fs.createWriteStream(genFile);
  await gen.generate(opts, sink);
  await new Promise(function (resolve) {
    sink.end(resolve);
  });
  const people = [];
  for await (const one of require('../persistence/ldif_stream')
    .records(genFile)) {
    people.push(importer().candidateOf(one,
                                       importer().normalizeDn(USERS)));
  }
  t.check(people.length === 3 && people.every(function (c) {
    return c.ok;
  }) && people[0].dn === 'uid=load-abc-7,' + USERS &&
          people[2].attributes.mail[0] === 'load-abc-9@load.example' &&
          people[0].attributes.displayname[0] === 'Load User 7',
          'B5. the generator\'s people are the loader\'s shape and import',
          JSON.stringify(people[0]));
  t.check(gen.optionsOf(['--count=x']) === null &&
          gen.optionsOf(['--base=ou=x']) === null &&
          gen.optionsOf(['--nope=1']) === null,
          'B6. the generator refuses a bad count, base or argument');
  const bi = importer();
  t.check(bi.optionsOf(['--file=a', '--batch=0']) === null &&
          bi.optionsOf(['--file=a', '--batch=50001']) === null &&
          bi.optionsOf(['--batch=5']) === null &&
          bi.optionsOf(['--file=a', '--x=1']) === null &&
          bi.optionsOf(['--file=a', '--skip=-1']) === null &&
          bi.optionsOf(['--file=a', '--skip=3', '--batch=7']).skip === 3,
          'B7. the import\'s arguments are checked (STS-LDAP-0150)');
  log.debug("Leaving streamed().");
}

// ---------------------------------------------------------------------------
// C.
// ---------------------------------------------------------------------------
function statements(t) {
  log.debug("Entering statements().");
  t.log.info('=== C. the statements ===');
  const s = importer().STATEMENTS;
  t.check(/WHERE realm = \$1 AND dn_key = ANY\(\$2::text\[\]\)/
    .test(s.PRESENT_KEYS), 'C1. the batch is checked by DN, one statement');
  t.check(/parent_key = \$2 AND rdn_value = ANY\(\$3::text\[\]\)/
    .test(s.HELD_RDNS) &&
          /WHERE name_keys @> ANY\(\$3::jsonb\[\]\)\) SELECT name_keys FROM hit WHERE realm = \$1 AND parent_key = \$2/
            .test(s.HELD_NAME_KEYS),
          'C2. and by both of byName()\'s lookups, for every name, one ' +
          'statement each and no correlated EXISTS');
  t.check(/ON CONFLICT \(realm, dn_key\) DO NOTHING RETURNING dn_key/
    .test(s.INSERT) && !/parent_key,|rdn_value,/.test(
    s.INSERT.split('SELECT')[0]) && !/EXISTS/.test(s.INSERT),
          'C3. the insert returns what it inserted, and never writes a ' +
          'generated column');
  t.check(/^SELECT pg_advisory_xact_lock\(629, hashtext\(\$1\)\)$/
    .test(s.LOCK) && !/LOCK TABLE/i.test(s.LOCK),
          'C4. the check and the insert are one transaction holding the ' +
          'realm\'s import lock: an advisory lock (#637), never a table ' +
          'lock, which cancels a running autovacuum');
  t.check(/^DELETE FROM sts_ldap_entries WHERE realm = \$1 AND dn_key = ANY\(\$2::text\[\]\)$/
    .test(s.DROP_OWN),
          'C8. what the check under the lock finds taken is deleted again, ' +
          'the batch\'s own rows by DN and nothing else');
  t.check(/coalesce\(sum\(n\), 0\)/.test(s.REALM_COUNT),
          'C6. the realm\'s count is the SUM of its counter shards (#630)');
  t.check(/^ANALYZE \(SKIP_LOCKED\) sts_ldap_entries$/.test(s.ANALYZE) &&
          /pg_has_role\(current_user, c\.relowner, 'USAGE'\)/
            .test(s.TABLE_OWNERSHIP) &&
          /'MAINTAIN'/.test(s.TABLE_MAINTAIN),
          'C7. ownership and MAINTAIN are asked of the catalog, and ANALYZE ' +
          'never waits for an autovacuum (#637)');
  const byName = require('../persistence/directory_queries')
    .byName('r', 'p', 'n').text;
  t.check(/parent_key = \$2 AND \(name_keys @> \$3::jsonb OR rdn_value = \$4\)/
    .test(byName), 'C5. which is what byName() asks of one name');
  log.debug("Leaving statements().");
}

// ---------------------------------------------------------------------------
// E. THE ORDER OF A BATCH AND WHAT A ROLE IS ASKED, AGAINST A pg DOUBLE
// (#637): no statement the role may not run is issued, the seal is outside
// the lock, the authoritative check and the insert under it, and a name
// another import committed in between is not inserted.
// ---------------------------------------------------------------------------

// A pg double: every statement, in order, as `[where, text, params]`;
// `answer(text, params)` gives the rows. `where` is 'pool' or 'client<n>',
// the nth connection taken.
function pgDouble(answer) {
  log.debug("Entering pgDouble().");
  const seen = [];
  const query = function (where) {
    log.debug("Entering query(). " + where);
    log.debug("Leaving query().");
    return function (text, params) {
      seen.push([where, String(text), params || []]);
      const rows = answer(String(text), params || [], where);
      if (rows instanceof Error) {
        return Promise.reject(rows);
      }
      return Promise.resolve({ rows: rows || [], rowCount: (rows || [])
        .length });
    };
  };
  let clients = 0;
  const db = { seen: seen, query: query('pool'), connect: function () {
    clients += 1;
    const name = 'client' + clients;
    return Promise.resolve({ query: query(name), release: function () {
      seen.push([name, 'RELEASE', []]);
    } });
  } };
  log.debug("Leaving pgDouble().");
  return db;
}

function texts(db) {
  log.debug("Entering texts().");
  log.debug("Leaving texts().");
  return db.seen.map(function (one) {
    return one[1];
  });
}

// What a role may do to sts_ldap_entries, as the catalog answers.
function rightsAnswer(owner, version, maintain, extra) {
  log.debug("Entering rightsAnswer().");
  const s = importer().STATEMENTS;
  log.debug("Leaving rightsAnswer().");
  return function (text, params) {
    if (text === s.TABLE_OWNERSHIP) {
      return [{ owner: owner, version: version }];
    }
    if (text === s.TABLE_MAINTAIN) {
      return [{ maintain: maintain }];
    }
    if (/sts_ldap_entries_names/.test(text) && /reloptions/.test(text)) {
      return [{ o: 'fastupdate=on' }];
    }
    if (text === s.GIN_INDEXES) {
      return [{ name: 'sts_ldap_entries_names' },
              { name: 'sts_ldap_entries_values' }];
    }
    if (/gin_clean_pending_list|^ANALYZE|LOCK TABLE/i.test(text) &&
        !owner && !(maintain && /^ANALYZE/.test(text))) {
      return new Error('must be owner of index sts_ldap_entries_names');
    }
    if (/gin_clean_pending_list/.test(text)) {
      return [{ n: 3 }];
    }
    return extra ? extra(text, params) : [];
  };
}

async function maintenance(t) {
  log.debug("Entering maintenance().");
  t.log.info('=== E. maintenance and the order of a batch, against a pg ' +
             'double ===');
  const bi = importer();
  const owns = /gin_clean_pending_list|^ANALYZE|LOCK TABLE|VACUUM/i;

  // E1. The application role on postgres 18: neither is issued.
  let db = pgDouble(rightsAnswer(false, 180006, false));
  let rights = await bi.maintenanceRights(db);
  let merger = await bi.namePendingMerger(db, rights);
  await merger.merge();
  let settled = await bi.settleIndexes(db, rights);
  t.check(!rights.owner && !rights.analyze &&
          !texts(db).some(function (one) {
            return owns.test(one);
          }) && /does not own/.test(merger.mode) &&
          !settled.analyzed && settled.pagesMerged === 0 &&
          /not merged/.test(settled.refused) &&
          /not analyzed/.test(settled.refused),
          'E1. a role that neither owns the table nor holds MAINTAIN is ' +
          'issued no gin_clean_pending_list(), no ANALYZE and no table ' +
          'lock: the catalog is asked, and both are skipped (#637)',
          JSON.stringify(texts(db)) + ' ' + JSON.stringify(settled));

  // E2. MAINTAIN on 17+: ANALYZE, and still no merge (the index's owner).
  db = pgDouble(rightsAnswer(false, 170000, true));
  rights = await bi.maintenanceRights(db);
  settled = await bi.settleIndexes(db, rights);
  t.check(rights.analyze && !rights.owner && settled.analyzed &&
          texts(db).filter(function (one) {
            return /gin_clean_pending_list/.test(one);
          }).length === 0 &&
          texts(db).indexOf('ANALYZE (SKIP_LOCKED) sts_ldap_entries') >= 0,
          'E2. MAINTAIN (postgres 17 and later) is enough to ANALYZE, ' +
          'SKIP_LOCKED, and not to merge', JSON.stringify(texts(db)));

  // E3. Before 17 MAINTAIN is not asked at all (it is an error there).
  db = pgDouble(rightsAnswer(false, 160004, true));
  rights = await bi.maintenanceRights(db);
  t.check(!rights.analyze && texts(db).indexOf(
    bi.STATEMENTS.TABLE_MAINTAIN) < 0,
          'E3. on postgres 16 MAINTAIN is never asked', JSON.stringify(
    texts(db)));

  // E4. The owner merges each GIN index that keeps a list, and analyzes.
  db = pgDouble(rightsAnswer(true, 180006, false));
  rights = await bi.maintenanceRights(db);
  merger = await bi.namePendingMerger(db, rights);
  const pages = await merger.merge();
  settled = await bi.settleIndexes(db, rights);
  t.check(rights.owner && rights.analyze && pages === 3 &&
          settled.indexes === 2 && settled.pagesMerged === 6 &&
          settled.analyzed && !settled.refused &&
          !texts(db).some(function (one) {
            return /LOCK TABLE/i.test(one);
          }), 'E4. the owner merges after a batch and at the end, and ' +
          'analyzes', JSON.stringify(settled));
  log.debug("Leaving maintenance().");
}

// A batch through importFile() against a double. `heldUnderLock` names a
// username the store holds only once the lock is taken: another import
// committed it between the first look and the authoritative check.
async function batchOrder(t, dir) {
  log.debug("Entering batchOrder().");
  const bi = importer();
  const s = bi.STATEMENTS;
  const file = path.join(dir, 'e.ldif');
  const gen = require('./tools/generate-people-ldif');
  const parts = ['version: 1', ''];
  // In REVERSE, so that the insert's DN order is the import's doing.
  for (let i = 6; i >= 1; i--) {
    parts.push(gen.recordOf('e', i, BASE));
  }
  fs.writeFileSync(file, parts.join('\n'));
  // The lock is the connection's that took it, until that one ends.
  let locked = false;
  let holder = '';
  const events = [];
  const db = pgDouble(function (text, params, where) {
    if (text === s.LOCK) {
      locked = true;
      holder = where;
      events.push('lock');
    } else if ((text === 'COMMIT' || text === 'ROLLBACK') &&
               where === holder) {
      locked = false;
    }
    if (text === s.LIVE_READERS) {
      return [{ n: 0 }];
    }
    if (text === s.REALM_COUNT) {
      events.push('count' + (locked ? ' locked' : ''));
      return [{ n: 7 }];
    }
    if (text === s.HELD_RDNS) {
      events.push('look' + (locked ? ' locked' : ''));
      // Under the lock, load-e-2 is held: another import committed it.
      return locked ? [{ rdn_value: 'load-e-2' }] : [];
    }
    if (text === s.INSERT) {
      events.push('insert' + (locked ? ' locked' : ''));
      return params[2].map(function (k) {
        return { dn_key: k };
      });
    }
    if (text === s.DROP_OWN) {
      events.push('drop ' + params[1].join(';') + (locked ? ' locked' : ''));
      return params[1].map(function () {
        return {};
      });
    }
    if (text === s.HOLDER) {
      return [{ dn: 'uid=load-e-2,' + USERS }];
    }
    return [];
  });
  const sealedFor = [];
  const report = await bi.importFile({
    db: db, realmId: 'default', usersDn: USERS, file: file, batch: 10,
    codec: {
      sealAttributes: function (realm, key) {
        sealedFor.push(key);
        events.push('seal' + (locked ? ' locked' : ''));
        return '$aesgcm$sealed';
      },
      index: function () {
        return { nameKeys: [], mailKeys: [], uuidKeys: [], classKeys: [],
                 valueKeys: [], attrNames: [] };
      },
      dekKeys: function () {
        return { k: 1 };
      }
    },
    sealing: true, language: '', digest: function (n) {
      return 'digest:' + n;
    },
    maxEntries: function () {
      return 100;
    },
    seal: function (fn) {
      return fn();
    },
    settle: function () {
      events.push('settle' + (locked ? ' locked' : ''));
      return Promise.resolve();
    },
    uuid: function () {
      return '00000000-0000-4000-8000-000000000000';
    }
  });
  const order = events.join(',');
  t.check(/^look,seal(,seal)*,settle,insert,lock,look locked,count locked,drop uid=load-e-2,ou=users,dc=example,dc=com locked$/
    .test(order),
          'E5. a batch is looked up, SEALED, SETTLED AND INSERTED OUTSIDE ' +
          'THE LOCK, then checked again, counted and cut under it', order);
  const inserted = db.seen.filter(function (one) {
    return one[1] === s.INSERT;
  })[0];
  const dropped = db.seen.filter(function (one) {
    return one[1] === s.DROP_OWN;
  });
  const own = 'uid=load-e-2,' + USERS.toLowerCase();
  const sorted = inserted ? inserted[2][2].slice(0).sort() : [];
  t.check(report.imported === 5 && report.taken === 1 && inserted &&
          inserted[2][2].length === 6 && dropped.length === 1 &&
          JSON.stringify(dropped[0][2][1]) === JSON.stringify([own]) &&
          sealedFor.length === 6 &&
          JSON.stringify(sorted) === JSON.stringify(inserted[2][2]),
          'E6. a name another import committed after the first look is ' +
          'caught under the lock and its row deleted before the commit; ' +
          'the insert is in DN order', JSON.stringify(report)
            .slice(0, 1500));
  const at = db.seen.findIndex(function (one) {
    return one[1] === s.PRESENT_KEYS;
  });
  const began = db.seen.slice(0, at).filter(function (one) {
    return one[0] === db.seen[at][0] && /^BEGIN/.test(one[1]);
  }).pop();
  t.check(!!began && /REPEATABLE READ/.test(began[1]),
          'E9. the first look asks for the DNs and for the names in one ' +
          'snapshot, so a person another import commits in between is not ' +
          'called taken (#3429)', String(began && began[1]));
  const whereOf = function (text, after) {
    log.debug("Entering whereOf().");
    log.debug("Leaving whereOf().");
    const at = db.seen.findIndex(function (one, i) {
      return i > after && one[1] === text;
    });
    return { at: at, where: at >= 0 ? db.seen[at][0] : '' };
  };
  const ins = whereOf(s.INSERT, -1);
  const lock = whereOf(s.LOCK, -1);
  const check = whereOf(s.HELD_NAME_KEYS, lock.at);
  t.check(ins.where === lock.where && check.where !== ins.where &&
          check.at > lock.at && db.seen.slice(check.at).some(function (one) {
            return one[0] === ins.where && one[1] === 'COMMIT';
          }),
          'E6. the check under the lock runs on a SECOND connection, which ' +
          'cannot see the batch\'s own uncommitted rows, while the batch\'s ' +
          'transaction holds the lock', JSON.stringify(db.seen.map(
            function (one) {
              return one[0] + ' ' + one[1].slice(0, 30);
            })).slice(0, 2500));
  t.check(texts(db).every(function (one) {
    return !/LOCK TABLE|gin_clean_pending_list|^ANALYZE/i.test(one);
  }) && db.seen.some(function (one) {
    return one[1] === s.LOCK && one[2][0] === 'default';
  }), 'E7. the batch takes the realm\'s advisory lock and no table lock',
  JSON.stringify(texts(db)));

  // E8. A running service, seen at the first look (nothing is sealed) and
  // seen only under the lock (it started meanwhile: nothing is inserted).
  for (const when of [1, 2]) {
    let asked = 0;
    let sealed = 0;
    const live = pgDouble(function (text, params) {
      if (text === s.LIVE_READERS) {
        asked += 1;
        return [{ n: asked >= when ? 1 : 0 }];
      }
      if (text === s.INSERT) {
        return params[2].map(function (k) {
          return { dn_key: k };
        });
      }
      return [];
    });
    let refused = '';
    try {
      await bi.importFile({
        db: live, realmId: 'default', usersDn: USERS, file: file, batch: 10,
        codec: { sealAttributes: function () {
          sealed += 1;
          return '$aesgcm$sealed';
        }, index: function () {
          return { nameKeys: [], mailKeys: [], uuidKeys: [], classKeys: [],
                   valueKeys: [], attrNames: [] };
        }, dekKeys: function () {
          return {};
        } },
        sealing: true, language: '', digest: function (n) {
          return 'digest:' + n;
        },
        maxEntries: function () {
          return 0;
        },
        seal: function (fn) {
          return fn();
        },
        settle: function () {
          return Promise.resolve();
        },
        uuid: function () {
          return '00000000-0000-4000-8000-000000000000';
        }
      });
    } catch (e) {
      refused = String((e && e.message) || e);
    }
    const order = texts(live);
    const at = order.indexOf(s.INSERT);
    const committedAfter = at >= 0 && order.slice(at).indexOf('COMMIT') >= 0;
    t.check(/STS-LDAP-0153/.test(refused) && !committedAfter &&
            (when === 1 ? sealed === 0 && at < 0
              : sealed === 6 && order.slice(at).indexOf('ROLLBACK') >= 0),
            'E8. a service seen running ' + (when === 1
              ? 'before the batch is refused before anything is sealed'
              : 'only once the lock is held is refused before the insert') +
            ' (STS-LDAP-0153), and nothing is committed', refused +
            ' sealed ' + sealed + ' ' + JSON.stringify(order).slice(0, 800));
  }
  log.debug("Leaving batchOrder().");
}

// ---------------------------------------------------------------------------
// D. A real database.
// ---------------------------------------------------------------------------
function dialOf(url) {
  log.debug("Entering dialOf().");
  const ca = process.env.STS_TEST_POSTGRES_CA || '';
  const dial = require('../persistence/persistence_postgres')
    .dialOptions(url, !!ca, ca ? fs.readFileSync(ca, 'utf8') : '');
  log.debug("Leaving dialOf().");
  return dial;
}

async function clientOf(url) {
  log.debug("Entering clientOf().");
  // Through the service's one door to PostgreSQL (#326): a connection
  // Knex makes, outside any pool, where a `pg.Client` was.
  const knexStore = require('../persistence/knex_store');
  const dial = dialOf(url);
  const client = knexStore.openConnection({
    connectionString: dial.connectionString, ssl: dial.ssl });
  await client.connect();
  log.debug("Leaving clientOf().");
  return client;
}

// The environment a child runs the service (or the import) in.
function childEnv(dbUrl, kekFile, extra) {
  log.debug("Entering childEnv().");
  const env = {};
  Object.keys(process.env).forEach(function (key) {
    if (!/^(KRB5_|STS_|LDAP_|LDAPS_|CONFIG_FILE$)/.test(key)) {
      env[key] = process.env[key];
    }
  });
  Object.assign(env, {
    LOG_LEVEL: 'fatal', STS_LOG_LEVEL: 'fatal', STS_MODE: 'development',
    STS_HOST: '127.0.0.1', STS_PERSISTENCE_MODE: 'postgres',
    STS_DATABASE_URL: dbUrl, STS_KEYS_SOURCE: 'persisted',
    STS_KEYS_KEK_PROVIDER: 'file',
    STS_SECRETS_ALLOW_LOCAL_SECRETS: 'true', STS_KEYS_KEK_FILE: kekFile,
    LDAP_PORT: '0', LDAPS_PORT: '0', LDAP_MAX_ENTRIES: '1000000',
    STS_RISK_BREACH_CHECK: 'off'
  }, extra || {});
  if (process.env.STS_TEST_POSTGRES_CA) {
    env.STS_DATABASE_TLS_CA_FILE = process.env.STS_TEST_POSTGRES_CA;
  } else {
    env.STS_DATABASE_TLS_REJECT_UNAUTHORIZED = 'false';
  }
  log.debug("Leaving childEnv().");
  return env;
}

function runChild(part, env, args) {
  log.debug("Entering runChild(). " + part);
  const out = path.join(os.tmpdir(), 'bulk-import-' + process.pid + '-' +
                        part + '-' + Date.now() + '.json');
  const childEnvironment = Object.assign({}, env, { BI_OUT: out });
  // The import's own refusals are what a failure here is read by.
  if (part === 'import') {
    childEnvironment.STS_LOG_LEVEL = 'error';
  }
  childEnvironment[CHILD] = part;
  const argv = part === 'import'
    ? [path.join(ROOT, 'persistence/bulk_import.js')].concat(args || [])
    : [__filename];
  const result = childProcess.spawnSync(process.execPath, argv, {
    env: childEnvironment, encoding: 'utf8', timeout: 600000, cwd: ROOT,
    maxBuffer: 64 * 1024 * 1024 });
  let report = null;
  try {
    report = part === 'import'
      ? JSON.parse(fs.readFileSync(String(args.filter(function (a) {
        return /^--report=/.test(a);
      })[0] || '').slice('--report='.length), 'utf8'))
      : JSON.parse(fs.readFileSync(out, 'utf8'));
  } catch (e) {
    log.debug("Caught in runChild(): " + ((e && e.message) || e));
    report = null;
  }
  try {
    fs.rmSync(out, { force: true });
  } catch (e) {
    log.debug("Caught in runChild()'s clean-up: " + ((e && e.message) || e));
  }
  log.debug("Leaving runChild(). " + result.status);
  return { status: result.status, report: report,
           stderr: String(result.stderr || '') + String(result.stdout || '') };
}

// An import in a child that runs ALONGSIDE others: runChild()'s import,
// spawned rather than waited for.
function importAsync(env, args) {
  log.debug("Entering importAsync().");
  const reportFile = String(args.filter(function (a) {
    return /^--report=/.test(a);
  })[0] || '').slice('--report='.length);
  const childEnvironment = Object.assign({}, env, { STS_LOG_LEVEL: 'error' });
  log.debug("Leaving importAsync().");
  return new Promise(function (resolve) {
    let output = '';
    const child = childProcess.spawn(process.execPath, [path.join(ROOT,
      'persistence/bulk_import.js')].concat(args), { env: childEnvironment,
      cwd: ROOT });
    child.stdout.on('data', function (d) {
      output += d;
    });
    child.stderr.on('data', function (d) {
      output += d;
    });
    child.on('close', function (status) {
      let report = null;
      try {
        report = JSON.parse(fs.readFileSync(reportFile, 'utf8'));
      } catch (e) {
        log.debug("Caught in importAsync(): " + ((e && e.message) || e));
        report = null;
      }
      resolve({ status: status, report: report, stderr: output });
    });
  });
}

// Every username under ou=users held by more than one entry: by the RDN
// value, or by a name digest in two entries' `name_keys`.
async function heldTwice(db) {
  log.debug("Entering heldTwice().");
  const r = await db.query(
    'SELECT (SELECT count(*) FROM (SELECT rdn_value FROM sts_ldap_entries ' +
    'WHERE parent_key = $1 GROUP BY rdn_value HAVING count(*) > 1) a)::int ' +
    'AS rdns, (SELECT count(*) FROM (SELECT k FROM sts_ldap_entries e ' +
    'CROSS JOIN LATERAL jsonb_array_elements_text(e.name_keys) AS k WHERE ' +
    'e.parent_key = $1 GROUP BY k HAVING count(*) > 1) b)::int AS names',
    [USERS]);
  log.debug("Leaving heldTwice().");
  return r.rows[0].rdns + r.rows[0].names;
}

// What the store holds, counted afresh and as the counters say.
async function tallies(db) {
  log.debug("Entering tallies().");
  const fresh = await db.query(
    'SELECT e.realm, b.base_key, count(*)::bigint AS n, count(*) FILTER ' +
    '(WHERE e.attr_names ? \'userpassword\')::bigint AS h FROM ' +
    'sts_ldap_entries e CROSS JOIN LATERAL sts_ldap_count_bases(e.parent_key)' +
    ' AS b(base_key) GROUP BY 1, 2 ORDER BY 1, 2');
  // SUMMED OVER THE SHARDS (#630): a key's count is the sum of its rows,
  // one per connection's shard that folded into it.
  const kept = await db.query('SELECT realm, base_key, attribute, ' +
                              'sum(n)::bigint AS n FROM sts_ldap_counts ' +
                              'GROUP BY 1, 2, 3 HAVING sum(n) <> 0 ORDER BY ' +
                              '1, 2, 3');
  const want = [];
  fresh.rows.forEach(function (r) {
    want.push([r.realm, r.base_key, '', String(r.n)].join('|'));
    if (Number(r.h)) {
      want.push([r.realm, r.base_key, 'userpassword', String(r.h)]
        .join('|'));
    }
  });
  want.sort();
  const have = kept.rows.map(function (r) {
    return [r.realm, r.base_key, r.attribute, String(r.n)].join('|');
  }).sort();
  const dekFresh = await db.query(
    'SELECT d.key AS k, sum(d.value::bigint)::bigint AS n FROM ' +
    'sts_ldap_entries e CROSS JOIN LATERAL jsonb_each_text(CASE WHEN ' +
    'jsonb_typeof(e.dek_keys) = \'object\' THEN e.dek_keys END) AS d GROUP ' +
    'BY 1 ORDER BY 1');
  const dekKept = await db.query('SELECT dek_id AS k, sum(n)::bigint AS ' +
                                 'n FROM sts_ldap_dek_counts GROUP BY 1 ' +
                                 'HAVING sum(n) <> 0 ORDER BY 1');
  const deltas = await db.query('SELECT (SELECT count(*) FROM ' +
    'sts_ldap_count_deltas)::int AS a, (SELECT count(*) FROM ' +
    'sts_ldap_dek_deltas)::int AS b');
  log.debug("Leaving tallies().");
  return {
    counts: { want: want, have: have },
    deks: { want: dekFresh.rows.map(function (r) {
      return r.k + '|' + r.n;
    }), have: dekKept.rows.map(function (r) {
      return r.k + '|' + r.n;
    }) },
    deltasLeft: deltas.rows[0].a + deltas.rows[0].b
  };
}

function sameTallies(t, label, got) {
  log.debug("Entering sameTallies().");
  t.check(got.counts.want.length > 0 &&
          JSON.stringify(got.counts.want) ===
            JSON.stringify(got.counts.have),
          label + ': every #618 counter equals a fresh count',
          JSON.stringify(got.counts));
  t.check(got.deks.want.length > 0 &&
          JSON.stringify(got.deks.want) === JSON.stringify(got.deks.have),
          label + ': every #623 data-key counter equals a fresh sum',
          JSON.stringify(got.deks));
  t.equal(got.deltasLeft, 0, label + ': and no delta is left behind');
  log.debug("Leaving sameTallies().");
}

// ---------------------------------------------------------------------------
// D8 to D10: TWO IMPORTS OF OVERLAPPING FILES (#3429), and what the directory
// holds afterwards against both files.
// ---------------------------------------------------------------------------

// One person of a race: the DN's uid, further uids, the file's own mark in
// every other value, and an email-shaped pseudonym. The mark is what shows a
// row made of two files' values.
function racePerson(uid, mark, more) {
  log.debug("Entering racePerson().");
  const m = more || {};
  const attributes = {
    objectclass: ['inetOrgPerson'], uid: [uid].concat(m.uids || []),
    cn: ['cn ' + mark + ' ' + uid], sn: ['sn ' + mark],
    description: [mark + ' ' + uid],
    mail: [m.mail || uid + '.' + mark + '@race.example']
  };
  if (m.pseudonym) {
    attributes.stspseudonym = [m.pseudonym];
  }
  log.debug("Leaving racePerson().");
  return { uid: uid, attributes: attributes };
}

function writePeople(file, people, usersDn) {
  log.debug("Entering writePeople().");
  fs.writeFileSync(file, people.map(function (one) {
    const lines = ['dn: uid=' + one.uid + ',' + usersDn];
    Object.keys(one.attributes).forEach(function (name) {
      one.attributes[name].forEach(function (value) {
        lines.push(name + ': ' + value);
      });
    });
    return lines.join('\n') + '\n';
  }).join('\n'));
  log.debug("Leaving writePeople().");
}

// A small generator with a seed, so a round that fails can be named and run
// again: mulberry32.
function seeded(seed) {
  log.debug("Entering seeded(). " + seed);
  let a = seed >>> 0;
  log.debug("Leaving seeded().");
  return function () {
    a = (a + 0x6D2B79F5) >>> 0;
    let x = a;
    x = Math.imul(x ^ (x >>> 15), x | 1);
    x ^= x + Math.imul(x ^ (x >>> 7), x | 61);
    return ((x ^ (x >>> 14)) >>> 0) / 4294967296;
  };
}

function shuffled(list, random) {
  log.debug("Entering shuffled().");
  const out = list.slice(0);
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(random() * (i + 1));
    const x = out[i];
    out[i] = out[j];
    out[j] = x;
  }
  log.debug("Leaving shuffled().");
  return out;
}

// Two files that overlap in every way two files can, and in which no file
// repeats a DN or a username of its own: the same person with different
// values; the same person, one of the two also claiming a name a third person
// is called; two DNs with one username; a person whose email name is another
// person's mail; and people only one file has.
function overlapping(random, count) {
  log.debug("Entering overlapping().");
  const a = [];
  const b = [];
  for (let i = 0; i < count; i++) {
    const kind = i % 6;
    if (kind === 0 || kind === 1) {
      a.push(racePerson('same-' + i, 'A'));
      b.push(racePerson('same-' + i, 'B'));
    } else if (kind === 2) {
      a.push(racePerson('left-' + i, 'A', { uids: ['name-' + i] }));
      b.push(racePerson('right-' + i, 'B', { uids: ['name-' + i] }));
    } else if (kind === 3) {
      a.push(racePerson('two-' + i, 'A', { uids: ['third-' + i] }));
      b.push(racePerson('third-' + i, 'B'));
      b.push(racePerson('two-' + i, 'B', { uids: ['other-' + i] }));
    } else if (kind === 4) {
      a.push(racePerson('alias-' + i, 'A',
                        { pseudonym: 'box-' + i + '@race.example' }));
      b.push(racePerson('owner-' + i, 'B',
                        { mail: 'box-' + i + '@race.example' }));
    } else {
      a.push(racePerson('only-a-' + i, 'A'));
      b.push(racePerson('only-b-' + i, 'B'));
    }
  }
  log.debug("Leaving overlapping().");
  return [shuffled(a, random), shuffled(b, random)];
}

// THE STORED ROWS AGAINST BOTH FILES: everything wrong, in words. `rows` are
// `{ dn_key, dn, rdn_value, attributes, columns, expected }`: `attributes`
// opened, `columns` the lookup columns as stored and `expected` as the codec
// computes them from what opened.
function compareStored(files, rows, usersKey) {
  log.debug("Entering compareStored().");
  const wrong = [];
  const byDn = new Map();
  const holders = new Map();
  const mails = new Map();
  const uuids = new Set();
  rows.forEach(function (row) {
    if (byDn.has(row.dn_key)) {
      wrong.push('DOUBLED ' + row.dn_key);
    }
    byDn.set(row.dn_key, row);
    const at = row.attributes;
    new Set((at.uid || []).concat(at.stspseudonym || [], [row.rdn_value])
      .map(function (n) {
        return String(n).toLowerCase();
      })).forEach(function (n) {
      if (holders.has(n)) {
        wrong.push('NAME ' + n + ' HELD TWICE: ' + holders.get(n) + ' and ' +
                   row.dn_key);
      }
      holders.set(n, row.dn_key);
    });
    (at.mail || []).forEach(function (n) {
      mails.set(String(n).toLowerCase(), row.dn_key);
    });
    const uuid = String((at.entryuuid || [])[0]);
    if (uuids.has(uuid)) {
      wrong.push('ENTRYUUID TWICE ' + uuid);
    }
    uuids.add(uuid);
    if (row.dn_key !== 'uid=' + row.rdn_value + ',' + usersKey ||
        row.dn.toLowerCase() !== row.dn_key) {
      wrong.push('DN AND RDN DIFFER ' + row.dn_key);
    }
    if (JSON.stringify(row.columns) !== JSON.stringify(row.expected)) {
      wrong.push('INDEX COLUMNS ARE NOT THE ENTRY\'S ' + row.dn_key);
    }
  });
  const proposed = new Map();
  files.forEach(function (people) {
    people.forEach(function (one) {
      const key = 'uid=' + one.uid + ',' + usersKey;
      proposed.set(key, (proposed.get(key) || []).concat([one]));
    });
  });
  // Each stored row is one file's person, whole.
  byDn.forEach(function (row, key) {
    if (!(proposed.get(key) || []).some(function (one) {
      return isPerson(row, one);
    })) {
      wrong.push('NOT ONE FILE\'S VALUES ' + key + ' ' +
                 JSON.stringify(row.attributes));
    }
  });
  // Each person not stored has, in every file that names them, a username or
  // an email name that somebody stored holds.
  proposed.forEach(function (ones, key) {
    if (!byDn.has(key) && !ones.every(function (one) {
      return one.attributes.uid.concat(one.attributes.stspseudonym || [])
        .some(function (n) {
          return holders.has(n);
        }) || (one.attributes.stspseudonym || []).some(function (n) {
        return mails.has(n);
      });
    })) {
      wrong.push('MISSING ' + key);
    }
  });
  log.debug("Leaving compareStored(). " + wrong.length);
  return wrong;
}

// Whether a stored row is this person as their file has them.
function isPerson(row, one) {
  log.debug("Entering isPerson().");
  log.debug("Leaving isPerson().");
  return Object.keys(one.attributes).every(function (name) {
    return JSON.stringify(row.attributes[name]) ===
      JSON.stringify(one.attributes[name]);
  });
}

// What the two reports should have said: every record counted once;
// `imported` the people stored with that file's values; `taken` the people
// not stored. One whose DN the OTHER file's person has, and one of whose
// names a third entry holds, was rightly called either, by which came first.
function compareReports(files, reports, rows, usersKey) {
  log.debug("Entering compareReports().");
  const wrong = [];
  const stored = new Map();
  const holders = new Map();
  rows.forEach(function (row) {
    stored.set(row.dn_key, row);
    row.attributes.uid.forEach(function (n) {
      holders.set(n, row.dn_key);
    });
  });
  files.forEach(function (people, i) {
    const r = reports[i];
    const want = { mine: 0, missing: 0, either: 0 };
    people.forEach(function (one) {
      const key = 'uid=' + one.uid + ',' + usersKey;
      const row = stored.get(key);
      if (!row) {
        want.missing += 1;
      } else if (isPerson(row, one)) {
        want.mine += 1;
      } else if (one.attributes.uid.some(function (n) {
        return holders.has(n) && holders.get(n) !== key;
      })) {
        want.either += 1;
      }
    });
    const taken = r.taken + r.mailTaken;
    if (r.imported + r.present + taken !== people.length || r.refused ||
        r.stopped || r.imported !== want.mine || taken < want.missing ||
        taken > want.missing + want.either) {
      wrong.push('import ' + i + ' of ' + people.length + ' said imported ' +
                 r.imported + ', present ' + r.present + ', taken ' + taken +
                 '; stored ' + JSON.stringify(want));
    }
  });
  log.debug("Leaving compareReports(). " + wrong.length);
  return wrong;
}

const COLUMNS = ['name_keys', 'mail_keys', 'uuid_keys', 'class_keys',
                 'value_keys', 'attr_names'];

function rowsOf(db, usersKey) {
  log.debug("Entering rowsOf().");
  log.debug("Leaving rowsOf().");
  return db.query('SELECT dn_key, dn, rdn_value, attrs, dek_keys, ' +
                  COLUMNS.join(', ') + ' FROM sts_ldap_entries WHERE ' +
                  'parent_key = $1 ORDER BY dn_key', [usersKey])
    .then(function (r) {
      return r.rows;
    });
}

// The import's options in this process, unsealed (development mode with no
// key-encryption key): the import itself, its statements and its codec are
// the product's.
function inProcess(pool, realmId, usersDn, file, batch) {
  log.debug("Entering inProcess().");
  const codecs = require('../persistence/directory_codec');
  const digestOf = function (kind) {
    return function (value) {
      return codecs.lookupOf(kind, value);
    };
  };
  log.debug("Leaving inProcess().");
  return {
    db: pool, realmId: realmId, usersDn: usersDn, file: file, batch: batch,
    codec: codecs.create('cell'), sealing: false, language: 'en',
    digest: digestOf('name'), mailDigest: digestOf('mail'),
    maxEntries: function () {
      return 0;
    },
    seal: function (fn) {
      return fn();
    },
    settle: function () {
      return Promise.resolve();
    },
    uuid: function () {
      return require('crypto').randomUUID();
    }
  };
}

function poolOf(url) {
  log.debug("Entering poolOf().");
  const dial = dialOf(url);
  log.debug("Leaving poolOf().");
  return require('../persistence/knex_store').openPool({
    connectionString: dial.connectionString, ssl: dial.ssl }, { max: 4 });
}

// The rows as compareStored() reads them, where nothing was sealed.
function openedRows(rows) {
  log.debug("Entering openedRows().");
  const codec = require('../persistence/directory_codec').create('cell');
  log.debug("Leaving openedRows().");
  return rows.map(function (row) {
    const index = codec.index(row.attrs);
    return { dn_key: row.dn_key, dn: row.dn, rdn_value: row.rdn_value,
             attributes: row.attrs,
             // jsonb keeps an object's names in an order of its own, so the
             // attribute names are compared as a set.
             columns: COLUMNS.map(function (name) {
               return name === 'attr_names' ? row[name].slice(0).sort()
                 : row[name];
             }),
             expected: [index.nameKeys, index.mailKeys, index.uuidKeys,
                        index.classKeys, index.valueKeys,
                        index.attrNames.slice(0).sort()] };
  });
}

// D8. THE CAUSE, MADE TO HAPPEN (#3429): the whole of another import of the
// same file commits between the first look's question about the DNs and its
// questions about the names. Everybody is present; nobody's name is taken.
async function betweenTheQuestions(t, dir, dbUrl) {
  log.debug("Entering betweenTheQuestions().");
  const bi = importer();
  const base = 'ou=users,dc=between,dc=example';
  const file = path.join(dir, 'between.ldif');
  const people = [];
  for (let i = 0; i < 40; i++) {
    people.push(racePerson('between-' + i, 'A'));
  }
  writePeople(file, people, base);
  const pool = poolOf(dbUrl);
  const rival = poolOf(dbUrl);
  try {
    let other = null;
    const watched = {
      query: function (text, params) {
        log.debug("Entering query(). The pool.");
        log.debug("Leaving query().");
        return pool.query(text, params);
      },
      connect: async function () {
        log.debug("Entering connect().");
        const client = await pool.connect();
        log.debug("Leaving connect().");
        return {
          release: function (e) {
            log.debug("Entering release().");
            log.debug("Leaving release().");
            return client.release(e);
          },
          query: async function (text, params) {
            log.debug("Entering query(). A connection.");
            const answer = await client.query(text, params);
            if (text === bi.STATEMENTS.PRESENT_KEYS && !other) {
              other = await bi.importFile(inProcess(rival, 'between', base,
                                                    file, 1000));
            }
            log.debug("Leaving query().");
            return answer;
          }
        };
      }
    };
    const report = await bi.importFile(inProcess(watched, 'between', base,
                                                 file, 1000));
    const rows = openedRows(await rowsOf(pool, base));
    const wrong = compareStored([people], rows, base);
    t.check(other && other.imported === 40 && rows.length === 40 &&
            wrong.length === 0, 'D8. an import that commits between ' +
            'another\'s two questions: each person is stored once, whole',
            JSON.stringify([other, wrong.slice(0, 5)]).slice(0, 2000));
    t.check(report.present === 40 && report.taken === 0 &&
            report.imported === 0, 'D8. and the other import reports them ' +
            'PRESENT: whether a DN is there and whether a name is held are ' +
            'asked of one state (#3429)', JSON.stringify(report)
      .slice(0, 1500));
  } finally {
    await pool.end();
    await rival.end();
  }
  log.debug("Leaving betweenTheQuestions().");
}

// D9. MANY RACES of two overlapping files, a realm of its own each, in both
// orders, with small batches of different sizes, and every stored row, name
// holder and index column compared with both files.
async function manyRaces(t, dir, dbUrl) {
  log.debug("Entering manyRaces().");
  const bi = importer();
  const pools = [poolOf(dbUrl), poolOf(dbUrl)];
  const badRows = [];
  const badReports = [];
  const failed = [];
  let records = 0;
  let both = 0;
  try {
    for (let n = 0; n < RACES; n++) {
      const random = seeded(3429 + n);
      const usersDn = 'ou=users,dc=race' + n + ',dc=example';
      const files = overlapping(random, 60);
      const paths = files.map(function (people, i) {
        const file = path.join(dir, 'race-' + i + '.ldif');
        writePeople(file, people, usersDn);
        return file;
      });
      records += files[0].length + files[1].length;
      const done = await Promise.all(paths.map(async function (file, i) {
        const batch = 1 + Math.floor(random() * 25);
        const wait = Math.floor(random() * 12);
        await new Promise(function (resolve) {
          setTimeout(resolve, wait);
        });
        try {
          return await bi.importFile(inProcess(pools[i], 'race-' + n, usersDn,
                                               file, batch));
        } catch (e) {
          log.debug("Caught in manyRaces(): " + ((e && e.message) || e));
          failed.push('race ' + n + ': ' + ((e && e.message) || e));
          return null;
        }
      }));
      const rows = openedRows(await rowsOf(pools[0], usersDn));
      compareStored(files, rows, usersDn).forEach(function (one) {
        badRows.push('race ' + n + ': ' + one);
      });
      if (done[0] && done[1]) {
        both += done[0].imported && done[1].imported ? 1 : 0;
        compareReports(files, done, rows, usersDn).forEach(function (one) {
          badReports.push('race ' + n + ': ' + one);
        });
      }
    }
  } finally {
    await pools[0].end();
    await pools[1].end();
  }
  t.log.info('  D9: ' + RACES + ' races, ' + records + ' records, both ' +
             'imports wrote in ' + both + '; ' + badRows.length +
             ' fault(s) in the rows, ' + badReports.length +
             ' in the reports, ' + failed.length + ' import(s) failed');
  t.check(failed.length === 0 && both > 0,
          'D9. ' + RACES + ' races of two overlapping files all finish',
          both + ' with both writing; ' + failed.slice(0, 5).join('; '));
  t.check(badRows.length === 0,
          'D9. NOBODY IS MISSING, DOUBLED OR MADE OF TWO FILES\' VALUES: ' +
          'every row, name holder and index column is one file\'s person',
          badRows.length + ': ' + badRows.slice(0, 8).join('; '));
  t.check(badReports.length === 0,
          'D9. and each report counts every record once, taken only where ' +
          'the person is not in the directory',
          badReports.length + ': ' + badReports.slice(0, 8).join('; '));
  log.debug("Leaving manyRaces().");
}

// D10. THE TOOL ITSELF, SEALED, on a realm that has no directory data key
// yet, so both imports make one: several rounds, each file in full, and
// everything opened under the service's keys and compared with both files.
async function sealedRace(t, dir, db, env) {
  log.debug("Entering sealedRace().");
  const badRows = [];
  const badReports = [];
  const failed = [];
  for (let n = 0; n < 4; n++) {
    const realm = 'sealed' + n;
    const domain = 'sealed' + n + '.example';
    const usersDn = 'ou=users,dc=sealed' + n + ',dc=example';
    await db.query('INSERT INTO sts_realms (id, name, domain, created_at) ' +
                   'VALUES ($1, $1, $2, 1)', [realm, domain]);
    const files = overlapping(seeded(700 + n), 240);
    const done = await Promise.all(files.map(function (people, i) {
      const file = path.join(dir, 'sealed-' + i + '.ldif');
      writePeople(file, people, usersDn);
      return importAsync(env, ['--file=' + file, '--realm=' + realm,
                               '--batch=' + (17 + 6 * i), '--report=' +
                               path.join(dir, 'sealed-' + n + i + '.json')]);
    }));
    const rows = await rowsOf(db, usersDn);
    const keysFile = path.join(dir, 'sealed-rows.json');
    fs.writeFileSync(keysFile, JSON.stringify(rows.map(function (row) {
      return { key: row.dn_key, attrs: row.attrs, nameKeys: row.name_keys,
               mailKeys: row.mail_keys, uuidKeys: row.uuid_keys,
               classKeys: row.class_keys, valueKeys: row.value_keys,
               attrNames: row.attr_names, dekKeys: row.dek_keys };
    })));
    const opened = runChild('open', Object.assign({}, env, {
      BI_KEYS_FILE: keysFile }));
    const entries = (opened.report || {}).entries || [];
    if (entries.length !== rows.length || !rows.length) {
      failed.push('round ' + n + ': ' + entries.length + ' of ' +
                  rows.length + ' rows read ' + opened.stderr.slice(-800));
    }
    const readable = rows.filter(function (row, i) {
      const one = entries[i] || {};
      if (!one.opened || !one.indexMatches || !one.dekMatches ||
          typeof row.attrs !== 'string') {
        badRows.push('round ' + n + ': NOT SEALED, NOT OPENED OR NOT ' +
                     'INDEXED ' + row.dn_key);
      }
      return one.opened;
    }).map(function (row) {
      return { dn_key: row.dn_key, dn: row.dn, rdn_value: row.rdn_value,
               attributes: entries[rows.indexOf(row)].attributes,
               columns: [], expected: [] };
    });
    compareStored(files, readable, usersDn).forEach(function (one) {
      badRows.push('round ' + n + ': ' + one);
    });
    if (done.every(function (one) { return one.report; })) {
      compareReports(files, done.map(function (one) {
        return one.report;
      }), readable, usersDn).forEach(function (one) {
        badReports.push('round ' + n + ': ' + one);
      });
    }
    done.forEach(function (one, i) {
      const r = one.report || {};
      if (one.status !== (r.taken || r.mailTaken ? 3 : 0)) {
        failed.push('round ' + n + ' import ' + i + ': exit ' + one.status +
                    ' ' + one.stderr.slice(-800));
      }
    });
  }
  t.check(failed.length === 0, 'D10. the tool, twice at once on a realm with ' +
          'no data key yet, finishes with the exit code its report gives',
          failed.slice(0, 4).join('; '));
  t.check(badRows.length === 0, 'D10. every row opens under the service\'s ' +
          'keys and is one file\'s person; nobody is missing or doubled',
          badRows.length + ': ' + badRows.slice(0, 8).join('; '));
  t.check(badReports.length === 0, 'D10. and the reports are right',
          badReports.length + ': ' + badReports.slice(0, 8).join('; '));
  log.debug("Leaving sealedRace().");
}

// ---------------------------------------------------------------------------
// A FILE THAT COLLIDES WITH ITSELF (#3434). A record is judged by what is in
// the directory and by the records before it that WERE IMPORTED, never by one
// that was refused, so the batch size changes nothing.
// ---------------------------------------------------------------------------

// What one of the import's statements answers from `rows`, the committed
// entries by DN, and `own`, the connection's own uncommitted ones.
function answerOf(rows, own, text, p) {
  log.debug("Entering answerOf().");
  const s = importer().STATEMENTS;
  const all = Array.from(rows.values());
  let out = [];
  if (text === s.PRESENT_KEYS) {
    out = all.filter(function (row) {
      return p[1].includes(row.dn_key);
    });
  } else if (text === s.HELD_RDNS) {
    out = all.filter(function (row) {
      return p[2].includes(row.rdn_value);
    });
  } else if (text === s.HELD_NAME_KEYS || text === s.HELD_MAIL_KEYS) {
    const column = text === s.HELD_NAME_KEYS ? 'name_keys' : 'mail_keys';
    const asked = new Set(p[2].map(function (one) {
      return JSON.parse(one)[0];
    }));
    out = all.filter(function (row) {
      return row[column].some(function (key) {
        return asked.has(key);
      });
    });
  } else if (text === s.HOLDER || text === s.MAIL_HOLDER) {
    out = all.filter(function (row) {
      return text === s.HOLDER
        ? row.name_keys.includes(p[2]) || row.rdn_value === p[3]
        : row.mail_keys.includes(p[2]);
    }).sort(function (x, y) {
      return x.dn_key < y.dn_key ? -1 : 1;
    }).slice(0, 1);
  } else if (text === s.INSERT) {
    p[2].forEach(function (key, i) {
      if (!rows.has(key)) {
        own.set(key, { dn_key: key, dn: p[3][i],
                       rdn_value: key.slice(4, key.indexOf(',')),
                       attrs: JSON.parse(p[4][i]),
                       name_keys: JSON.parse(p[6][i]),
                       mail_keys: JSON.parse(p[7][i]) });
      }
    });
    out = Array.from(own.values());
  } else if (text === s.DROP_OWN) {
    out = p[1].filter(function (key) {
      return own.delete(key);
    });
  } else if (text === s.REALM_COUNT) {
    out = [{ n: rows.size }];
  } else if (text === s.LIVE_READERS) {
    out = [{ n: 0 }];
  } else if (text === 'COMMIT' || text === 'ROLLBACK') {
    own.forEach(function (row, key) {
      if (text === 'COMMIT') {
        rows.set(key, row);
      }
    });
    own.clear();
  }
  log.debug("Leaving answerOf().");
  return out;
}

// `sts_ldap_entries` in memory, for the import's own statements: a
// connection's rows are its own until it commits. `hook(text, rows)` runs
// before each statement and may change the committed rows.
function memoryStore(hook) {
  log.debug("Entering memoryStore().");
  const rows = new Map();
  const connection = function () {
    log.debug("Entering connection().");
    const own = new Map();
    log.debug("Leaving connection().");
    return {
      release: function () {
        log.debug("Entering release().");
        log.debug("Leaving release().");
      },
      query: async function (text, params) {
        log.debug("Entering query().");
        if (hook) {
          hook(text, rows);
        }
        const got = answerOf(rows, own, text, params || []);
        log.debug("Leaving query().");
        return { rows: got, rowCount: got.length };
      }
    };
  };
  log.debug("Leaving memoryStore().");
  return { rows: rows, query: connection().query, connect: async function () {
    log.debug("Entering connect().");
    log.debug("Leaving connect().");
    return connection();
  } };
}

// What a plain walk of the file gives, a record at a time: written apart
// from the import, from the rule in docs/v1.3.x/bulk-import.md.
function walked(people, usersDn, ceiling) {
  log.debug("Entering walked().");
  const out = { stored: [], present: 0, taken: 0, mailTaken: 0, refused: [] };
  const held = new Set();
  const mails = new Set();
  const dns = new Set();
  for (let i = 0; i < people.length; i++) {
    const at = people[i].attributes;
    const aliases = at.stspseudonym || [];
    const names = at.uid.concat(aliases);
    if (dns.has(people[i].uid)) {
      out.present += 1;
    } else if (aliases.some(function (n) {
      return mails.has(n);
    })) {
      out.mailTaken += 1;
      out.refused.push([i + 1, 'STS-LDAP-0202']);
    } else if (names.some(function (n) {
      return held.has(n);
    })) {
      out.taken += 1;
      out.refused.push([i + 1, 'STS-LDAP-0160']);
    } else if (ceiling && dns.size >= ceiling) {
      break;
    } else {
      dns.add(people[i].uid);
      names.forEach(function (n) {
        held.add(n);
      });
      at.mail.forEach(function (n) {
        mails.add(n);
      });
      out.stored.push('uid=' + people[i].uid + ',' + usersDn + ' ' +
                      at.description[0]);
    }
  }
  out.stored.sort();
  log.debug("Leaving walked().");
  return out;
}

// The reasons that are not true of the directory: one that names nobody, or
// somebody who is not in it or does not hold a name of the record.
function untrueReasons(people, report, rows) {
  log.debug("Entering untrueReasons().");
  const byDn = new Map(rows.map(function (row) {
    return [row.dn, row.attrs];
  }));
  const wrong = report.examples.filter(function (e) {
    const at = byDn.get(e.reason.split('held by ')[1]);
    const one = people[e.record - 1].attributes;
    const aliases = one.stspseudonym || [];
    if (!at) {
      return true;
    }
    const names = at.uid.concat(at.stspseudonym || []);
    return e.code === 'STS-LDAP-0202'
      ? !aliases.some(function (n) {
        return at.mail.includes(n);
      })
      : !one.uid.concat(aliases).some(function (n) {
        return names.includes(n);
      });
  }).map(function (e) {
    return e.record + ' ' + e.reason;
  });
  log.debug("Leaving untrueReasons().");
  return wrong;
}

// A file of few names for many records: chains, repeated DNs, addresses.
function colliding(random, count, mark) {
  log.debug("Entering colliding().");
  const some = function (prefix, of) {
    return prefix + Math.floor(random() * of);
  };
  const out = [];
  for (let i = 0; i < count; i++) {
    const uid = some('c-', count);
    const uids = [];
    if (random() < 0.5) {
      uids.push(some('n-', count / 2));
    }
    if (random() < 0.2) {
      uids.push(some('c-', count));
    }
    const more = { uids: uids.filter(function (n) {
      return n !== uid;
    }), mail: some('box-', count) + '@race.example' };
    if (random() < 0.3) {
      more.pseudonym = random() < 0.7
        ? some('box-', count) + '@race.example' : some('alias-', 6);
    }
    out.push(racePerson(uid, mark + i, more));
  }
  log.debug("Leaving colliding().");
  return out;
}

const SIZES = [1, 3, 10, 1000];

// The files whose people are named here, then random ones.
function selfColliding(rounds) {
  log.debug("Entering selfColliding().");
  const box = 'box@race.example';
  const files = [
    ['a chain: p refused, q free, r refused for q, s free', [
      racePerson('h', '0', { uids: ['p'] }),
      racePerson('p', '1', { uids: ['x'] }),
      racePerson('q', '2', { uids: ['x', 'y'] }),
      racePerson('r', '3', { uids: ['y', 'z'] }),
      racePerson('s', '4', { uids: ['z'] })], ['h', 'q', 's']],
    ['addresses: a refused record\'s mail and email name hold nothing', [
      racePerson('h', '0', { uids: ['p', 't'] }),
      racePerson('p', '1', { mail: box }),
      racePerson('q', '2', { pseudonym: box }),
      racePerson('t', '3', { pseudonym: 'two@race.example' }),
      racePerson('u', '4', { pseudonym: 'two@race.example' }),
      racePerson('v', '5', { pseudonym: 'two@race.example' }),
      racePerson('w', '6', { mail: 'w@race.example' }),
      racePerson('z', '7', { pseudonym: 'w@race.example' })],
     ['h', 'q', 'u', 'w']],
    ['a DN whose first record was refused, and whose second was not', [
      racePerson('h', '0', { uids: ['x'] }),
      racePerson('p', '1', { uids: ['x'] }),
      racePerson('p', '2'),
      racePerson('p', '3', { uids: ['x'] })], ['h', 'p']],
    ['an address used as a name before it is somebody\'s mail', [
      racePerson('p', '0', { pseudonym: box }),
      racePerson('q', '1', { mail: box })], ['p', 'q']]
  ];
  for (let n = 0; n < rounds; n++) {
    files.push(['random file ' + n, colliding(seeded(3434 + n), 60, 'A')]);
  }
  log.debug("Leaving selfColliding().");
  return files;
}

// One file with one batch size on a store of its own (`at` is `{ db, realm,
// usersDn, rows }`), against the walk: everything wrong, in words.
async function againstWalk(one, size, ceiling, dir, at) {
  log.debug("Entering againstWalk(). " + size);
  const people = one[1];
  const wrong = [];
  const say = function (what, detail) {
    log.debug("Entering say().");
    wrong.push(one[0] + ', batch ' + size + ': ' + what + ' ' +
               JSON.stringify(detail).slice(0, 600));
    log.debug("Leaving say().");
  };
  const file = path.join(dir, 'colliding.ldif');
  writePeople(file, people, at.usersDn);
  const report = await importer().importFile(Object.assign(
    inProcess(at.db, at.realm, at.usersDn, file, size),
    { maxEntries: function () {
      log.debug("Entering maxEntries().");
      log.debug("Leaving maxEntries().");
      return ceiling;
    } }));
  const rows = await at.rows();
  const want = walked(people, at.usersDn, ceiling);
  const got = rows.map(function (row) {
    return row.dn + ' ' + row.attrs.description[0];
  }).sort();
  if (JSON.stringify(got) !== JSON.stringify(want.stored) ||
      report.imported !== want.stored.length) {
    say('stored', [got, want.stored]);
  }
  if (one[2] && !ceiling && one[2].join() !== rows.map(function (row) {
    return row.rdn_value;
  }).sort().join()) {
    say('not the people named here', got);
  }
  untrueReasons(people, report, rows).forEach(function (e) {
    say('an untrue reason', e);
  });
  // And who holds the name was there BEFORE the record: a later record that
  // was imported under one of its names is not why it was refused.
  const from = new Map(rows.map(function (row) {
    return [row.dn, people.findIndex(function (person) {
      return person.attributes.description[0] === row.attrs.description[0];
    }) + 1];
  }));
  report.examples.forEach(function (e) {
    if (!(from.get(e.reason.split('held by ')[1]) < e.record)) {
      say('a holder from later in the file', e);
    }
  });
  // At the ceiling a longer batch has read further, so its counts differ.
  if (!ceiling && (report.present !== want.present ||
      report.taken !== want.taken || report.mailTaken !== want.mailTaken ||
      JSON.stringify(report.examples.map(function (e) {
        return [e.record, e.code];
      })) !== JSON.stringify(want.refused.slice(0, 20)))) {
    say('report', [report, want]);
  }
  log.debug("Leaving againstWalk().");
  return { wrong: wrong, refused: report.taken + report.mailTaken };
}

// E10, E12 and D11: every file with every batch size, `open(n)` giving each
// a store of its own.
async function sameForEverySize(t, label, dir, rounds, ceiling, open) {
  log.debug("Entering sameForEverySize(). " + label);
  const wrong = [];
  let refused = 0;
  let stores = 0;
  for (const one of selfColliding(rounds)) {
    for (const size of SIZES) {
      const got = await againstWalk(one, size, ceiling, dir,
                                    await open(stores));
      stores += 1;
      refused += got.refused;
      got.wrong.forEach(function (w) {
        wrong.push(w);
      });
    }
  }
  t.check(wrong.length === 0 && refused > 0, label + (ceiling
    ? ' the ceiling cuts a file at the same person for batches of '
    : ' a file that collides with itself gives the same people, counts and ' +
      'refusals, each naming an entry that was there first, for batches of ') +
    SIZES.join(', ') + ' (#3434)', stores + ' imports, ' + refused +
    ' refused, ' + wrong.length + ' wrong: ' + wrong.slice(0, 5).join('; '));
  log.debug("Leaving sameForEverySize().");
}

async function collidingInMemory(t, dir) {
  log.debug("Entering collidingInMemory().");
  const open = async function () {
    log.debug("Entering open().");
    const db = memoryStore();
    log.debug("Leaving open().");
    return { db: db, realm: 'default', usersDn: USERS, rows: function () {
      log.debug("Entering rows().");
      log.debug("Leaving rows().");
      return Array.from(db.rows.values());
    } };
  };
  await sameForEverySize(t, 'E10.', dir, 60, 0, open);
  await sameForEverySize(t, 'E12.', dir, 60, 9, open);
  await lookedAtAgain(t, dir);
  await firstOfTheFileWins(t, dir);
  await failedInALaterRound(t, dir);
  log.debug("Leaving collidingInMemory().");
}

// E11. p is accepted and q and r wait behind it for x. Before p is committed,
// another import commits p's DN (seen by the insert) or p's name (seen under
// the lock), without x: q is free after all, and r is refused for q.
async function lookedAtAgain(t, dir) {
  log.debug("Entering lookedAtAgain().");
  const s = importer().STATEMENTS;
  const codec = require('../persistence/directory_codec').create('cell');
  const people = [racePerson('p', '1', { uids: ['x'] }),
                  racePerson('q', '2', { uids: ['x'] }),
                  racePerson('r', '3', { uids: ['x'] })];
  const file = path.join(dir, 'again.ldif');
  writePeople(file, people, USERS);
  const cases = [
    { at: s.INSERT, other: racePerson('p', 'B'), present: 1, taken: 1 },
    { at: s.LOCK, other: racePerson('o', 'B', { uids: ['p'] }), present: 0,
      taken: 2 }
  ];
  for (const one of cases) {
    let done = false;
    const db = memoryStore(function (text, rows) {
      if (text === one.at && !done) {
        done = true;
        const index = codec.index(one.other.attributes);
        const dn = 'uid=' + one.other.uid + ',' + USERS;
        rows.set(dn, { dn_key: dn, dn: dn, rdn_value: one.other.uid,
                       attrs: one.other.attributes,
                       name_keys: index.nameKeys, mail_keys: index.mailKeys });
      }
    });
    const report = await importer().importFile(
      inProcess(db, 'default', USERS, file, 10));
    const rows = Array.from(db.rows.values());
    t.check(done && report.imported === 1 && rows.length === 2 &&
            db.rows.has('uid=q,' + USERS) && report.present === one.present &&
            report.taken === one.taken &&
            untrueReasons(people, report, rows).length === 0,
            'E11. a record behind one whose ' + (one.present ? 'DN' : 'name') +
            ' another import committed first is looked at again and ' +
            'imported, and the next is refused for it (#3434)',
            JSON.stringify([report, Array.from(db.rows.keys())])
              .slice(0, 1500));
  }
  log.debug("Leaving lookedAtAgain().");
}

// Another import's committed entry, put into the memory store's rows.
function committedByRival(rows, person) {
  log.debug("Entering committedByRival().");
  const index = require('../persistence/directory_codec').create('cell')
    .index(person.attributes);
  const dn = 'uid=' + person.uid + ',' + USERS;
  rows.set(dn, { dn_key: dn, dn: dn, rdn_value: person.uid,
                 attrs: person.attributes, name_keys: index.nameKeys,
                 mail_keys: index.mailKeys });
  log.debug("Leaving committedByRival().");
}

// Whether a rival may still be committed: nobody in `rows` has a name of it,
// or an address where the other has a name.
function mayCommit(rows, person) {
  log.debug("Entering mayCommit().");
  const at = person.attributes;
  const names = at.uid.concat(at.stspseudonym || []);
  const clash = Array.from(rows.values()).some(function (row) {
    const held = row.attrs.uid.concat(row.attrs.stspseudonym || []);
    return names.some(function (n) {
      return held.includes(n) || row.attrs.mail.includes(n);
    }) || at.mail.some(function (n) {
      return held.includes(n);
    });
  });
  log.debug("Leaving mayCommit(). " + !clash);
  return !clash;
}

// E13. ANOTHER IMPORT TAKES A NAME BETWEEN THE LOOK AND THE CHECK, and the
// first of the file still wins: A(x), B(x, y), C(y) with A taken keeps B and
// not C. In one batch, `rivals[n]` is committed by the other import in round
// n, before the insert or before the lock. What is stored is what a walk of
// the file gives with those entries there from the start. And a chain of
// 1,000 records is one round, or two when its first is taken.
async function firstOfTheFileWins(t, dir) {
  log.debug("Entering firstOfTheFileWins().");
  const s = importer().STATEMENTS;
  const file = path.join(dir, 'rival.ldif');
  const run = async function (people, rivals, size) {
    log.debug("Entering run().");
    const got = { came: [], rounds: 0 };
    const db = memoryStore(function (text, rows) {
      const one = rivals[got.rounds];
      if (one && text === (one.late ? s.LOCK : s.INSERT) &&
          mayCommit(rows, one.person)) {
        got.came.push(one.person);
        committedByRival(rows, one.person);
      }
      if (text === s.LOCK) {
        got.rounds += 1;
      }
    });
    writePeople(file, people, USERS);
    got.report = await importer().importFile(
      inProcess(db, 'default', USERS, file, size));
    got.stored = Array.from(db.rows.values()).map(function (row) {
      return row.dn + ' ' + row.attrs.description[0];
    }).sort();
    log.debug("Leaving run(). " + got.rounds);
    return got;
  };
  const abc = [racePerson('a', '1', { uids: ['x'] }),
               racePerson('b', '2', { uids: ['x', 'y'] }),
               racePerson('c', '3', { uids: ['y', 'z'] }),
               racePerson('d', '4', { uids: ['z'] })];
  for (const late of [false, true]) {
    const rival = late ? racePerson('o', 'R', { uids: ['a'] })
      : racePerson('a', 'R');
    const got = await run(abc, [{ late: late, person: rival }], 10);
    const uids = got.stored.map(function (one) {
      return one.slice(4, one.indexOf(','));
    }).sort().join();
    t.check(got.came.length === 1 && got.rounds === 2 &&
            uids === (late ? 'b,d,o' : 'a,b,d'),
            'E13. another import takes the first of a chain ' +
            (late ? 'under the lock' : 'before the insert') + ': the second ' +
            'is imported, not the third, and the fourth is (#3434)',
            got.rounds + ' rounds: ' + got.stored.join('; '));
  }
  const wrong = [];
  let came = 0;
  let most = 0;
  for (let n = 0; n < 1500; n++) {
    const random = seeded(134340 + n);
    const people = colliding(random, 60, 'A');
    const rivals = [0, 1, 2, 3].map(function (i) {
      // Named after one of the file's, so that it takes something.
      const of = people[Math.floor(random() * 60)];
      // One of the same DN waits for the primary key, so it is never late.
      return random() < 0.5
        ? { late: false, person: racePerson(of.uid, 'R' + i) }
        : { late: random() < 0.5,
            person: racePerson('rival-' + i, 'R' + i, { uids: [of.uid] }) };
    });
    const got = await run(people, rivals, 1000);
    const want = walked(got.came.concat(people), USERS, 0);
    came += got.came.length;
    most = Math.max(most, got.rounds);
    const r = got.report;
    if (got.stored.join() !== want.stored.join() || got.rounds > 5 ||
        r.imported + got.came.length !== got.stored.length ||
        r.imported + r.present + r.taken + r.mailTaken !== people.length) {
      wrong.push('file ' + n + ': ' + JSON.stringify([got.came.map(
        function (one) {
          return one.attributes.uid;
        }), got.rounds, got.stored.filter(function (one) {
        return !want.stored.includes(one);
      }), want.stored.filter(function (one) {
        return !got.stored.includes(one);
      })]));
    }
  }
  t.check(wrong.length === 0 && came > 1500 && most > 2, 'E13. whatever ' +
          'another import takes during a batch, the first of the file wins ' +
          'and every record is counted once (#3434)', came + ' taken, up to ' +
          most + ' rounds; ' + wrong.length + ' wrong: ' +
          wrong.slice(0, 2).join('; '));
  const chain = [];
  for (let i = 0; i < 1000; i++) {
    chain.push(racePerson('p-' + i, String(i),
                          { uids: ['n-' + i, 'n-' + (i + 1)] }));
  }
  const alone = await run(chain, [], 1000);
  const raced = await run(chain, [{ late: true,
    person: racePerson('o', 'R', { uids: ['p-0'] }) }], 1000);
  t.check(alone.rounds === 1 && alone.report.imported === 500 &&
          raced.rounds === 2 && raced.report.imported === 500 &&
          raced.stored.some(function (one) {
            return one.indexOf('uid=p-1,') === 0;
          }), 'E13. a chain of 1,000 records in one batch is one round, and ' +
          'two when another import takes its first (#3434)',
          alone.rounds + ' and ' + raced.rounds + ' rounds, ' +
          alone.report.imported + ' and ' + raced.report.imported +
          ' imported');
  log.debug("Leaving firstOfTheFileWins().");
}

// E14. A FAULT IN A BATCH'S SECOND ROUND leaves the first committed, names
// the --skip of the batch before, and a run from there finishes the file.
async function failedInALaterRound(t, dir) {
  log.debug("Entering failedInALaterRound().");
  const s = importer().STATEMENTS;
  const people = [racePerson('f', '1'), racePerson('g', '2'),
                  racePerson('h', '3'), racePerson('a', '4', { uids: ['x'] }),
                  racePerson('b', '5', { uids: ['x'] }), racePerson('k', '6')];
  const file = path.join(dir, 'fault.ldif');
  writePeople(file, people, USERS);
  let inserts = 0;
  const db = memoryStore(function (text, rows) {
    if (text !== s.INSERT) {
      return;
    }
    inserts += 1;
    // The second batch is a, b and k; its rounds are the inserts 2 and 3.
    if (inserts === 2) {
      committedByRival(rows, racePerson('a', 'R'));
    }
    if (inserts === 3) {
      throw new Error('the connection is gone');
    }
  });
  const options = inProcess(db, 'default', USERS, file, 3);
  let why = '';
  try {
    await importer().importFile(options);
  } catch (e) {
    log.debug("Caught in failedInALaterRound(): " + ((e && e.message) || e));
    // What this asks for: the sentence is read below.
    why = String((e && e.message) || e);
  }
  const uids = function () {
    log.debug("Entering uids().");
    log.debug("Leaving uids().");
    return Array.from(db.rows.values()).map(function (row) {
      return row.rdn_value;
    }).sort().join();
  };
  const left = uids();
  const report = await importer().importFile(Object.assign({}, options,
                                                           { skip: 3 }));
  t.check(/--skip=3\)/.test(why) && left === 'a,f,g,h,k' &&
          report.imported === 1 && report.present === 2 &&
          report.taken === 0 && uids() === 'a,b,f,g,h,k',
          'E14. a fault in the second round of a batch names the --skip of ' +
          'the batch before, and a run from there finishes the file (#3434)',
          JSON.stringify([why, left, uids(), report]).slice(0, 1200));
  log.debug("Leaving failedInALaterRound().");
}

// D11. E10 on the real statements, and two such files at once.
async function collidingInPostgres(t, dir, dbUrl) {
  log.debug("Entering collidingInPostgres().");
  const pools = [poolOf(dbUrl), poolOf(dbUrl)];
  try {
    await sameForEverySize(t, 'D11.', dir, 25, 0, async function (n) {
      const usersDn = 'ou=users,dc=self' + n + ',dc=example';
      return { db: pools[0], realm: 'self-' + n, usersDn: usersDn,
               rows: function () {
                 log.debug("Entering rows().");
                 log.debug("Leaving rows().");
                 return rowsOf(pools[0], usersDn);
               } };
    });
    const wrong = [];
    let both = 0;
    for (let n = 0; n < RACES; n++) {
      const random = seeded(34340 + n);
      const usersDn = 'ou=users,dc=clash' + n + ',dc=example';
      const files = [colliding(random, 60, 'A'), colliding(random, 60, 'B')];
      const reports = await Promise.all(files.map(function (people, i) {
        const file = path.join(dir, 'clash-' + i + '.ldif');
        writePeople(file, people, usersDn);
        return importer().importFile(inProcess(pools[i], 'clash-' + n,
          usersDn, file, 1 + Math.floor(random() * 40)));
      }));
      const rows = await rowsOf(pools[0], usersDn);
      const found = compareStored(files, openedRows(rows), usersDn);
      if (reports[0].imported + reports[1].imported !== rows.length) {
        found.push('imported is not what is stored');
      }
      reports.forEach(function (r, i) {
        untrueReasons(files[i], r, rows).forEach(function (e) {
          found.push('untrue: ' + e);
        });
        if (r.imported + r.present + r.taken + r.mailTaken !==
            files[i].length) {
          found.push('a record not counted once ' + JSON.stringify(r)
            .slice(0, 300));
        }
      });
      both += reports[0].imported && reports[1].imported ? 1 : 0;
      found.forEach(function (one) {
        wrong.push('race ' + n + ': ' + one);
      });
    }
    t.check(wrong.length === 0 && both > 0, 'D11. ' + RACES + ' races of two ' +
            'files that collide with themselves and each other: nobody left ' +
            'out whose names are free, no name held twice, every reason true',
            both + ' with both writing; ' + wrong.length + ' wrong: ' +
            wrong.slice(0, 8).join('; '));
  } finally {
    await pools[0].end();
    await pools[1].end();
  }
  log.debug("Leaving collidingInPostgres().");
}

// The LDIF the import is run over: N generated people, then the cases.
function writeFile(file, n, stamp) {
  log.debug("Entering writeFile().");
  const gen = require('./tools/generate-people-ldif');
  const parts = ['version: 1', ''];
  // A person whose uid is not their RDN, FIRST, so a later batch's record
  // named by that uid is held by the digest alone.
  parts.push('dn: uid=alias-' + stamp + ',' + USERS +
             '\nobjectClass: inetOrgPerson\nuid: alias-' + stamp +
             '\nuid: aliasname-' + stamp + '\ncn: a\nsn: x\n');
  for (let i = 1; i <= n; i++) {
    parts.push(gen.recordOf(stamp, i, BASE));
  }
  const p = function (uid, extra) {
    return 'dn: uid=' + uid + ',' + USERS + '\nobjectClass: inetOrgPerson\n' +
      'uid: ' + uid + '\ncn: ' + uid + '\nsn: x\n' + (extra || '') + '\n';
  };
  // alice is seeded, and a second person proposes her name; load-<stamp>-1
  // is earlier in the file under its own DN; load-<stamp>-2 is repeated.
  parts.push(p('alice-' + stamp, 'uid: alice\n'));
  // cn=remote-pep-1 is seeded with no uid: its name is held by the RDN alone.
  parts.push(p('pep-' + stamp, 'uid: remote-pep-1\n'));
  // Held by the uid (not the RDN) of the record first in the file.
  parts.push(p('aliasname-' + stamp));
  // Two records in ONE batch proposing one name: the first wins.
  parts.push(p('twin-a-' + stamp, 'uid: twin-' + stamp + '\n'));
  parts.push(p('twin-b-' + stamp, 'uid: twin-' + stamp + '\n'));
  parts.push(p('dup-' + stamp, 'uid: load-' + stamp + '-1\n'));
  parts.push(p('load-' + stamp + '-2'));
  parts.push(p('bad-' + stamp, 'userPassword: secret\n'));
  parts.push('dn: uid=out-' + stamp + ',ou=groups,' + BASE + '\nuid: out-' +
             stamp + '\nobjectClass: inetOrgPerson\n\n');
  parts.push(p('last-' + stamp, 'mail: last-' + stamp + '@load.example\n'));
  fs.writeFileSync(file, parts.join('\n'));
  log.debug("Leaving writeFile().");
}

async function realDatabase(t, dir) {
  log.debug("Entering realDatabase().");
  const url = process.env.STS_TEST_POSTGRES_URL || '';
  if (!url) {
    t.log.info('=== D. skipped: STS_TEST_POSTGRES_URL names no database ' +
               '(the in-process suite has none) ===');
    log.debug("Leaving realDatabase(). Skipped.");
    return;
  }
  const n = Math.max(10, Number(process.env.STS_TEST_BULK_IMPORT_N) || 3000);
  t.log.info('=== D. against ' + url.replace(/:[^:@/]*@/, ':***@') +
             ', ' + n + ' people ===');
  const dbName = 'bulk_import_' + process.pid;
  const admin = await clientOf(url);
  const dbUrl = onDatabase(url, dbName);
  let db = null;
  try {
    await admin.query('CREATE DATABASE ' + dbName);
    db = await clientOf(dbUrl);
    const kekFile = path.join(dir, 'kek');
    fs.writeFileSync(kekFile, require('crypto').randomBytes(32)
      .toString('base64'));
    const env = childEnv(dbUrl, kekFile);

    // SEEDED BY A WHOLE-DIRECTORY PROCESS: a windowed one on an empty store
    // was seen to write the people of the seed and not its containers.
    // That was #631, fixed in `persistence.js`'s `openStore()` and held by
    // `tests/directory_window.js` section M; the seed stays whole here so
    // this file tests the import and not the first start.
    const seeded = runChild('seed', Object.assign({}, env, {
      LDAP_WORKER_DIRECTORY: 'memory' }));
    if (!t.check(seeded.report && seeded.report.ok, 'D0. the service ' +
                 'started once in a child and seeded the realm\'s tree',
                 JSON.stringify(seeded.report) + ' ' +
                 seeded.stderr.slice(-3000))) {
      return;
    }
    await db.query('DELETE FROM sts_change_readers');
    const before = (await db.query('SELECT count(*)::int AS n FROM ' +
                                   'sts_ldap_entries')).rows[0].n;
    const stamp = 't' + process.pid;
    const file = path.join(dir, 'people.ldif');
    writeFile(file, n, stamp);
    const reportFile = path.join(dir, 'report.json');
    const first = runChild('import', env, ['--file=' + file,
                                           '--batch=700',
                                           '--report=' + reportFile]);
    const r = first.report || {};
    t.check(first.status === 3 && r.imported === n + 3,
            'D1. the import imported every person (and last-), and exits 3 ' +
            'for the records it did not import', 'status ' + first.status +
            ' ' + JSON.stringify(r).slice(0, 3000) + ' ' +
            first.stderr.slice(-3000));
    t.check(r.taken === 5 && r.present === 1 && r.refused === 2 &&
            r.refusals['STS-LDAP-0160'] === 5 &&
            r.refusals['STS-LDAP-0156'] === 1 &&
            r.refusals['STS-LDAP-0155'] === 1,
            'D3. a second alice (seeded) and a uid held earlier in the file are ' +
            'taken (STS-LDAP-0160), a repeated DN is present, the password ' +
            'and the DN outside ou=users are refused',
            JSON.stringify(r.examples));
    t.check((r.examples || []).some(function (e) {
      return e.reason.indexOf('uid=dup-' + stamp + ',') >= 0 &&
        e.reason.indexOf('held by uid=load-' + stamp + '-1,') >= 0;
    }) && (r.examples || []).some(function (e) {
      return e.reason.indexOf('uid=alice-' + stamp + ',') >= 0 &&
        e.reason.indexOf('held by uid=alice,ou=users,') >= 0;
    }) && ['pep-', 'aliasname-', 'twin-b-'].every(function (one) {
      return (r.examples || []).some(function (e) {
        return e.code === 'STS-LDAP-0160' &&
          e.reason.indexOf('uid=' + one + stamp + ',') >= 0;
      });
    }), 'D3. the report names who holds the name, and a name held by an ' +
       'RDN alone, by a uid alone, and twice in one batch are each caught',
    JSON.stringify(
      r.examples));
    const after = (await db.query('SELECT count(*)::int AS n FROM ' +
                                  'sts_ldap_entries')).rows[0].n;
    t.equal(after - before, n + 3, 'D1. that many rows are in the table');
    const rows = (await db.query(
      'SELECT dn_key, dn, attrs, origin, created_at, modified_at, ' +
      'name_keys, mail_keys, uuid_keys, class_keys, value_keys, attr_names, ' +
      'dek_keys, parent_key, rdn_value FROM sts_ldap_entries WHERE origin = ' +
      '\'bulk import\' AND dn_key LIKE \'uid=load-%\' ORDER BY dn_key ' +
      'LIMIT 50')).rows;
    t.check(rows.length === 50 && rows.every(function (row) {
      return typeof row.attrs === 'string' && /^\$aes/.test(row.attrs) &&
        row.parent_key === USERS && row.dek_keys &&
        Object.keys(row.dek_keys).length === 1 &&
        row.name_keys.length === 1 && !/\n/.test(row.name_keys[0]);
    }), 'D1. every row is SEALED, keyed (digests, not values), with its ' +
            'data key recorded and its generated columns',
            JSON.stringify(rows[0]).slice(0, 800));
    const opened = runChild('open', Object.assign({}, env, {
      BI_KEYS: JSON.stringify(rows.slice(0, 5).map(function (row) {
        return { key: row.dn_key, attrs: row.attrs, nameKeys: row.name_keys,
                 mailKeys: row.mail_keys, uuidKeys: row.uuid_keys,
                 classKeys: row.class_keys, valueKeys: row.value_keys,
                 attrNames: row.attr_names, dekKeys: row.dek_keys };
      })) }));
    const o = opened.report || {};
    t.check(o.ok && o.entries.length === 5 && o.entries.every(function (e) {
      return e.opened && e.indexMatches && e.dekMatches;
    }), 'D1. the sealed values OPEN under the service\'s keys, and the ' +
            'lookup columns and data keys are what the codec computes from ' +
            'what opened', JSON.stringify(o).slice(0, 2000) + ' ' +
            opened.stderr.slice(-2000));
    const a = (o.entries || [])[0] || {};
    const attrs = a.attributes || {};
    t.check(Object.keys(attrs).join(',') ===
            'objectclass,uid,cn,sn,givenname,displayname,mail,' +
            'createtimestamp,modifytimestamp,preferredlanguage,' +
            'stspreferredlanguagepopulated,entryuuid,stsmailverified' &&
            attrs.preferredlanguage[0] === 'en' &&
            /^[0-9a-f-]{36}$/.test(attrs.entryuuid[0]) &&
            attrs.stsmailverified[0] === attrs.mail[0],
            'D1. an opened entry is putEntry()\'s shape: the locale policy\'s ' +
            'language, a v4 entryUUID, the verified address',
            JSON.stringify(attrs));
    sameTallies(t, 'D2', await tallies(db));

    const deks = (await db.query('SELECT material FROM sts_keys WHERE realm ' +
                                 'LIKE \'dek:%\'')).rows.map(function (row) {
      return row.material;
    }).join('|');
    const second = runChild('import', env, ['--file=' + file,
                                            '--report=' + reportFile]);
    const r2 = second.report || {};
    t.check(r2.imported === 0 && r2.present === n + 4 && r2.taken === 5 &&
            (await db.query('SELECT count(*)::int AS n FROM ' +
                            'sts_ldap_entries')).rows[0].n === after,
            'D4. a re-run adds nothing: every person is present', JSON
              .stringify(r2).slice(0, 2000) + ' ' + second.stderr.slice(-2000));
    t.equal((await db.query('SELECT material FROM sts_keys WHERE realm LIKE ' +
                            '\'dek:%\'')).rows.map(function (row) {
      return row.material;
    }).join('|'), deks, 'D4. and makes no new data key');
    sameTallies(t, 'D4', await tallies(db));

    const read = runChild('read', Object.assign({}, env, {
      BI_NAMES: JSON.stringify(['load-' + stamp + '-1', 'LOAD-' + stamp +
                                '-' + n, 'last-' + stamp, 'dup-' + stamp]) }));
    const rr = read.report || {};
    const found = rr.found || {};
    t.check(rr.windowed === true, 'D5. the service started again with a ' +
            'windowed directory', JSON.stringify(rr).slice(0, 1500) + ' ' +
            read.stderr.slice(-2000));
    ['load-' + stamp + '-1', 'LOAD-' + stamp + '-' + n, 'last-' + stamp]
      .forEach(function (name) {
        const f = found[name] || {};
        t.check(f.existing && f.byName && f.byUuid && f.search &&
                f.search.mail === name.toLowerCase() + '@load.example' &&
                f.existing === f.search.dn.toLowerCase(),
                'D5. ' + name + ' is found by existingUserEntry(), byName, ' +
                'entryByUuid() (SCIM\'s id) and an LDAP search by uid',
                JSON.stringify(f));
      });
    t.check(found['dup-' + stamp] && !found['dup-' + stamp].existing &&
            !found['dup-' + stamp].search,
            'D5. and the person whose uid was taken is nobody',
            JSON.stringify(found['dup-' + stamp]));
    await db.query('DELETE FROM sts_change_readers');

    // D6. A running service, then the ceiling.
    await db.query('INSERT INTO sts_change_readers (origin, node_id, ' +
                   'applied, started_at, reported_at) VALUES (\'test\', ' +
                   '\'\', 0, 0, (extract(epoch from clock_timestamp()) * ' +
                   '1000)::bigint)');
    const running = runChild('import', env, ['--file=' + file,
                                             '--report=' + reportFile]);
    t.check(running.status === 1 && /STS-LDAP-0153/.test(running.stderr),
            'D6. a service that is running is refused (STS-LDAP-0153)',
            'status ' + running.status + ' ' + running.stderr.slice(-1500));
    await db.query('DELETE FROM sts_change_readers');
    const more = path.join(dir, 'more.ldif');
    const gen = require('./tools/generate-people-ldif');
    const moreSink = fs.createWriteStream(more);
    await gen.generate({ count: 50, stamp: 'm' + stamp, start: 1,
                         base: BASE }, moreSink);
    await new Promise(function (resolve) {
      moreSink.end(resolve);
    });
    // Counted afresh: the service started for D5 may have written entries
    // of its own (a CRL container, an application) since `after`.
    const base = (await db.query('SELECT count(*)::int AS n FROM ' +
                                 'sts_ldap_entries')).rows[0].n;
    const ceiling = base + 20;
    const capped = runChild('import', Object.assign({}, env, {
      LDAP_MAX_ENTRIES: String(ceiling) }), ['--file=' + more,
                                             '--batch=15',
                                             '--report=' + reportFile]);
    const rc = capped.report || {};
    const atCap = (await db.query('SELECT count(*)::int AS n FROM ' +
                                  'sts_ldap_entries')).rows[0].n;
    t.check(capped.status === 1 && rc.stopped === 'STS-LDAP-0157' &&
            atCap === ceiling && rc.imported === 20 &&
            rc.committedThrough === 15,
            'D6. ldap.maxEntries stops the import at the ceiling ' +
            '(STS-LDAP-0157), committed through the last whole batch',
            'status ' + capped.status + ' count ' + atCap + ' ' +
            JSON.stringify(rc).slice(0, 1500));
    const resumed = runChild('import', env, ['--file=' + more,
                                             '--skip=' + rc.committedThrough,
                                             '--report=' + reportFile]);
    const rs = resumed.report || {};
    t.check(resumed.status === 0 && rs.skipped === 15 &&
            rs.present === 5 && rs.imported === 30 &&
            (await db.query('SELECT count(*)::int AS n FROM ' +
                            'sts_ldap_entries')).rows[0].n === base + 50,
            'D6. raised, a run with --skip resumes: the five past the ' +
            'resume point already in are present, the rest imported',
            JSON.stringify(rs).slice(0, 1500) + ' ' +
            resumed.stderr.slice(-1500));
    sameTallies(t, 'D6', await tallies(db));

    // D7. SEVERAL IMPORTS AT ONCE (#637): two disjoint files side by side,
    // then two files proposing the same usernames under different DNs.
    const m = Math.max(10, Math.floor(n / 2));
    const fileOf = async function (name, stampOf, uidOf) {
      log.debug("Entering fileOf(). " + name);
      const out = path.join(dir, name);
      const sink = fs.createWriteStream(out);
      if (uidOf) {
        for (let i = 1; i <= m; i++) {
          sink.write('dn: uid=' + stampOf + '-' + i + ',' + USERS +
                     '\nobjectClass: inetOrgPerson\nuid: ' + stampOf + '-' +
                     i + '\nuid: ' + uidOf + '-' + i + '\ncn: c\nsn: s\n\n');
        }
      } else {
        await gen.generate({ count: m, stamp: stampOf, start: 1,
                             base: BASE }, sink);
      }
      await new Promise(function (resolve) {
        sink.end(resolve);
      });
      log.debug("Leaving fileOf().");
      return out;
    };
    const p1 = await fileOf('p1.ldif', 'p1' + stamp);
    const p2 = await fileOf('p2.ldif', 'p2' + stamp);
    const before7 = (await db.query('SELECT count(*)::int AS n FROM ' +
                                    'sts_ldap_entries')).rows[0].n;
    const pair = await Promise.all([
      importAsync(env, ['--file=' + p1, '--batch=97',
                        '--report=' + path.join(dir, 'r1.json')]),
      importAsync(env, ['--file=' + p2, '--batch=97',
                        '--report=' + path.join(dir, 'r2.json')])]);
    const after7 = (await db.query('SELECT count(*)::int AS n FROM ' +
                                   'sts_ldap_entries')).rows[0].n;
    t.check(pair.every(function (one) {
      return one.status === 0 && one.report && one.report.imported === m;
    }) && after7 - before7 === 2 * m && (await heldTwice(db)) === 0,
            'D7. two imports of disjoint files at once both finish, every ' +
            'person of each is in, and no username is held twice',
            JSON.stringify(pair.map(function (one) {
              return [one.status, one.report, one.stderr.slice(-1500)];
            })).slice(0, 4000));
    sameTallies(t, 'D7', await tallies(db));
    const o1 = await fileOf('o1.ldif', 'oa' + stamp, 'ov' + stamp);
    const o2 = await fileOf('o2.ldif', 'ob' + stamp, 'ov' + stamp);
    const overlap = await Promise.all([
      importAsync(env, ['--file=' + o1, '--batch=13',
                        '--report=' + path.join(dir, 'r3.json')]),
      importAsync(env, ['--file=' + o2, '--batch=13',
                        '--report=' + path.join(dir, 'r4.json')])]);
    const after8 = (await db.query('SELECT count(*)::int AS n FROM ' +
                                   'sts_ldap_entries')).rows[0].n;
    const sum = function (field) {
      log.debug("Entering sum(). " + field);
      log.debug("Leaving sum().");
      return overlap.reduce(function (acc, one) {
        return acc + Number(((one.report || {})[field]) || 0);
      }, 0);
    };
    t.check(overlap.every(function (one) {
      return one.report && (one.status === 0 || one.status === 3);
    }) && sum('imported') === m && sum('taken') === m &&
            after8 - after7 === m && (await heldTwice(db)) === 0,
            'D7. two imports at once of files proposing the SAME usernames ' +
            'admit each name once: the other record is taken ' +
            '(STS-LDAP-0160), whichever import reached it second',
            JSON.stringify(overlap.map(function (one) {
              return [one.status, one.report && {
                imported: one.report.imported, taken: one.report.taken },
              one.stderr.slice(-1500)];
            })).slice(0, 4000));
    sameTallies(t, 'D7 (overlap)', await tallies(db));
    // The SAME people in two files, one reversed: every DN in both, asked
    // for in opposite orders — what the insert's DN order keeps from
    // deadlocking on the primary key.
    const same = path.join(dir, 'same.ldif');
    const reversed = path.join(dir, 'reversed.ldif');
    const people = [];
    for (let i = 1; i <= m; i++) {
      people.push(gen.recordOf('sd' + stamp, i, BASE));
    }
    fs.writeFileSync(same, people.join('\n'));
    fs.writeFileSync(reversed, people.slice(0).reverse().join('\n'));
    const after9 = (await db.query('SELECT count(*)::int AS n FROM ' +
                                   'sts_ldap_entries')).rows[0].n;
    const both = await Promise.all([
      importAsync(env, ['--file=' + same, '--batch=29',
                        '--report=' + path.join(dir, 'r5.json')]),
      importAsync(env, ['--file=' + reversed, '--batch=29',
                        '--report=' + path.join(dir, 'r6.json')])]);
    const after10 = (await db.query('SELECT count(*)::int AS n FROM ' +
                                    'sts_ldap_entries')).rows[0].n;
    const total = function (field) {
      log.debug("Entering total(). " + field);
      log.debug("Leaving total().");
      return both.reduce(function (acc, one) {
        return acc + Number(((one.report || {})[field]) || 0);
      }, 0);
    };
    const said = JSON.stringify(both.map(function (one) {
      return [one.status, one.report && {
        imported: one.report.imported, present: one.report.present,
        taken: one.report.taken, mailTaken: one.report.mailTaken,
        refused: one.report.refused,
        examples: one.report.examples.slice(0, 3) },
      one.stderr.slice(-1500)];
    })).slice(0, 4000);
    t.check(after10 - after9 === m && (await heldTwice(db)) === 0,
            'D7. two imports at once of the same people in opposite orders: ' +
            'each person is in the directory once', (after10 - after9) +
            ' of ' + m + ' stored; ' + said);
    t.check(total('imported') === m && total('present') === m &&
            total('taken') === 0,
            'D7. and each is imported by one import and PRESENT for the ' +
            'other, never a username somebody else holds (#3429)', said);
    t.check(both.every(function (one) {
      return one.status === 0;
    }), 'D7. and both finish with exit 0, with no deadlock', said);
    sameTallies(t, 'D7 (same people)', await tallies(db));
    await betweenTheQuestions(t, dir, dbUrl);
    await manyRaces(t, dir, dbUrl);
    sameTallies(t, 'D9', await tallies(db));
    await sealedRace(t, dir, db, env);
    sameTallies(t, 'D10', await tallies(db));
    await collidingInPostgres(t, dir, dbUrl);
    sameTallies(t, 'D11', await tallies(db));
  } finally {
    if (db) {
      await db.end().catch(function (e) {
        log.debug("Caught in realDatabase()'s end: " + ((e && e.message) ||
                                                        e));
      });
    }
    await admin.query('DROP DATABASE IF EXISTS ' + dbName + ' WITH (FORCE)')
      .catch(function (e) {
        t.bad('D. the test database could not be dropped', String(
          (e && e.message) || e));
      });
    await admin.end();
  }
  log.debug("Leaving realDatabase().");
}

// ---------------------------------------------------------------------------
// The children.
// ---------------------------------------------------------------------------

// The service, as server.js starts it, without its listeners.
async function boot() {
  log.debug("Entering boot().");
  require('../common/protocol_stack');
  await require('../common/service_state').start();
  log.debug("Leaving boot().");
}

async function seedChild() {
  log.debug("Entering seedChild().");
  await boot();
  const persistence = require('../persistence/persistence');
  await persistence.flush();
  await require('../common/keystore').settleAll();
  await persistence.stop();
  log.debug("Leaving seedChild().");
  return { ok: true };
}

async function openChild() {
  log.debug("Entering openChild().");
  const keystore = require('../common/keystore');
  const persistence = require('../persistence/persistence');
  const postgres = require('../persistence/persistence_postgres');
  const connection = await persistence.databaseConnection();
  const driver = postgres.create({ url: connection.url, log: log,
                                   verifyTls: connection.verifyTls,
                                   tlsCa: connection.tlsCa });
  keystore.setStore({
    loadKeys: function () {
      log.debug("Entering loadKeys().");
      log.debug("Leaving loadKeys().");
      return driver.loadKeys();
    },
    saveKeys: function () {
      log.debug("Entering saveKeys().");
      log.debug("Leaving saveKeys().");
      return Promise.reject(new Error('the open child writes no key'));
    }
  });
  await keystore.start();
  const codec = require('../persistence/directory_codec').create('cell');
  const asked = process.env.BI_KEYS_FILE
    ? fs.readFileSync(process.env.BI_KEYS_FILE, 'utf8')
    : process.env.BI_KEYS || '[]';
  const entries = JSON.parse(asked).map(function (row) {
    const attrs = codec.openAttributes(row.key, row.attrs);
    const index = attrs ? codec.index(attrs) : {};
    return {
      key: row.key, opened: !!attrs, attributes: attrs,
      indexMatches: !!attrs && JSON.stringify([index.nameKeys,
        index.mailKeys, index.uuidKeys, index.classKeys, index.valueKeys,
        index.attrNames]) === JSON.stringify([row.nameKeys, row.mailKeys,
        row.uuidKeys, row.classKeys, row.valueKeys, row.attrNames]),
      dekMatches: !!attrs && JSON.stringify(codec.dekKeys(attrs, row.attrs)) ===
        JSON.stringify(row.dekKeys)
    };
  });
  await driver.close();
  log.debug("Leaving openChild().");
  return { ok: true, entries: entries };
}

function searchOne(port, name) {
  log.debug("Entering searchOne().");
  const ldapjs = require('ldapjs');
  log.debug("Leaving searchOne().");
  return new Promise(function (resolve) {
    const client = ldapjs.createClient({ url: 'ldap://127.0.0.1:' + port });
    client.on('error', function (e) {
      resolve({ error: String((e && e.message) || e) });
    });
    client.bind('cn=admin,' + BASE, 'x', function (bindErr) {
      if (bindErr) {
        client.unbind();
        resolve({ error: 'bind: ' + bindErr.message });
        return;
      }
      const found = [];
      client.search(USERS, { scope: 'one', filter: '(uid=' + name + ')',
                             attributes: ['mail', 'entryUUID'] },
      function (err, res) {
        if (err) {
          client.unbind();
          resolve({ error: err.message });
          return;
        }
        res.on('searchEntry', function (entry) {
          const mail = (entry.attributes || []).filter(function (a) {
            return a.type.toLowerCase() === 'mail';
          })[0];
          found.push({ dn: String(entry.objectName || entry.dn),
                       mail: mail ? mail.values[0] : '' });
        });
        res.on('error', function (e) {
          client.unbind();
          resolve({ error: e.message });
        });
        res.on('end', function () {
          client.unbind();
          resolve(found.length === 1 ? found[0] : null);
        });
      });
    });
  });
}

async function readChild() {
  log.debug("Entering readChild().");
  await boot();
  const ldap = require('../ldap/ldap_server');
  const realms = require('../common/realms');
  const window = ldap.directoryWindow;
  const ready = await ldap.listen().whenReady;
  const found = {};
  for (const name of JSON.parse(process.env.BI_NAMES || '[]')) {
    const existing = realms.run(realms.DEFAULT_REALM, function () {
      return ldap.existingUserEntry(name);
    });
    const rows = window ? await window.askAsync('byName', ['default',
      USERS, name]) : [];
    const uuid = existing ? (existing.attributes.entryuuid || [])[0] : '';
    const byUuid = uuid ? realms.run(realms.DEFAULT_REALM, function () {
      return ldap.entryByUuid(uuid);
    }) : null;
    // The search in lower case: the directory's own matching of a uid
    // value, which is not this test's subject.
    const search = await searchOne(ready.port, name.toLowerCase());
    found[name] = {
      existing: existing ? String(existing.dn).toLowerCase() : '',
      byName: (rows || []).length === 1 &&
        String(rows[0].key) === String(existing && existing.dn).toLowerCase(),
      byUuid: !!byUuid && byUuid.dn === (existing && existing.dn),
      search: search && !search.error ? search : (search ? search : null)
    };
  }
  await require('../persistence/persistence').stop();
  log.debug("Leaving readChild().");
  return { windowed: !!(window && window.attached()), found: found };
}

async function childMain() {
  log.debug("Entering childMain().");
  let report = null;
  try {
    const part = process.env[CHILD];
    report = part === 'seed' ? await seedChild()
      : part === 'open' ? await openChild() : await readChild();
  } catch (e) {
    log.debug("Caught in childMain(): " + ((e && e.message) || e));
    report = { error: String((e && e.stack) || e) };
  }
  fs.writeFileSync(process.env.BI_OUT, JSON.stringify(report));
  log.debug("Leaving childMain().");
  process.exit(0);
}

async function run(t) {
  log.debug("Entering run().");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sts-bulk-import-'));
  try {
    records(t);
    await streamed(t, dir);
    statements(t);
    await maintenance(t);
    await batchOrder(t, dir);
    await collidingInMemory(t, dir);
    await realDatabase(t, dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  log.debug("Leaving run().");
}

if (require.main === module && process.env[CHILD]) {
  childMain();
}

module.exports = {
  name: 'bulk_import',
  describe: 'the bulk directory import (#629): records, the stream, the ' +
            'statements, and against a real postgres when one is named — ' +
            'every row sealed and found, counters exact, duplicates and ' +
            're-runs, a running service and the ceiling refused',
  run: run
};
