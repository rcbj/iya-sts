// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: directory_back_links.js
//
// ===========================================================================
// THE STORED BACK-LINKS: `memberOf` AND `stsMemberOfRole` (#1622).
//
// A group lists its members and a role names its holders; since #1622 the
// directory keeps the other end on every member (`ldap/back_links.ts`). What
// is held here, in process, against a realm of its own:
//
//   A. A GROUP'S WRITES reach its members: an add through the console's
//      door, a remove and an add by an LDAP modify, a rename by modifyDN,
//      a delete, and a member renamed — each member's `memberOf` names
//      exactly the groups that list it, and nothing else.
//   B. A ROLE'S WRITES reach its holders' `stsMemberOfRole`: a person, a
//      group by its `cn`, a holder taken out, a holder renamed, the role
//      deleted.
//   C. NO CLIENT WRITES THEM: an LDAP add or modify naming `memberOf`,
//      `stsMemberOfRole` or `stsBackLinkVersion` is refused (STS-LDAP-0076)
//      in development mode too, and an overwrite of the entry through
//      `putEntry()` keeps the links whatever it was handed.
//   D. THE UPGRADE AND THE REPAIR: a realm whose base entry carries no
//      `stsBackLinkVersion` DROPS each `memberOf` value no group backs —
//      never making one a membership (rcbj, 2026-12-19) — writes one audit
//      row per dropped value (`directory.memberof-dropped`: the entry, the
//      group), and is brought to version 1; after that a repair takes out a
//      link nothing names (a group deleted on another node while this one
//      linked it) and one a group does not list, recording nothing, and a
//      second repair changes nothing.
//   E. CONCURRENCY: forty membership changes interleaved across awaits, on
//      twelve people and four groups, leave every link equal to what the
//      groups say; and the same entry's links changed on two nodes at once
//      are merged by value (`persistence/directory_merge.js`), so neither
//      node's add is lost.
//   F. THE LIBRARY WITH STUBS: every member it changes is named to
//      `touch()` before the write's own call returns — which is what puts
//      the edit in the write's unit of work under `persistence.atomicUnits`
//      — and a projection of another cell's person is never written.
//   G. A SELF-WRITTEN `memberOf` GRANTS NOTHING, in development and in
//      product mode (rcbj's decision of 2026-12-19): one naming the Admin
//      Write and Admin Read groups holds neither role, puts no group in a
//      groups claim, and cannot be written over LDAP — beside a control
//      person the group lists, who does hold the role.
//
// WHAT NEEDS A RUNNING SERVICE — the edits rolled back with a refused
// request on a postgres store, and two real nodes — is the cluster mode's;
// in process the store is memory, whose directory keeps no before-image.
// ===========================================================================

delete process.env.CONFIG_FILE;

const realms = require('../common/realms');
const ldap = require('../ldap/ldap_server');
const roles = require('../common/roles');
const audit = require('../common/audit');
const merge = require('../persistence/directory_merge');
const BackLinks = require('../ldap/back_links');
const config = require('../common/config');
const adminRbac = require('../admin-ui/admin_rbac');
const groupClaims = require('../common/group_claims');

const log = require('bunyan').createLogger({ name: 'directory_back_links',
  level: process.env.LOG_LEVEL || 'info' });

// A realm of its own, removed however the body goes: the realm table is
// process-wide, and a realm left behind changes what a later file resolves.
async function withRealm(t, id, fn) {
  log.debug("Entering withRealm(). " + id);
  const made = realms.create({ id: id, name: id,
                               description: 'Created by ' + __filename });
  if (!made.ok) {
    t.bad('could not create the realm "' + id + '"',
          (made.errors || []).join(' '));
    log.debug("Leaving withRealm(). Not created.");
    return undefined;
  }
  try {
    const out = await realms.run(made.realm, function () {
      return fn(made.realm);
    });
    log.debug("Leaving withRealm().");
    return out;
  } finally {
    realms.remove(id);
  }
}

// DNs compared the way the directory compares them.
function plain(dn) {
  log.debug("Entering plain().");
  log.debug("Leaving plain().");
  return String(dn || '').trim().toLowerCase().replace(/,\s+/g, ',');
}

// One link attribute of an entry, as plain DNs, sorted.
function links(dn, attribute) {
  log.debug("Entering links(). " + dn + " " + attribute);
  const stored = ldap.readPerson(dn) || ldap.readGroupEntry(dn);
  const attributes = (stored && stored.attributes) || {};
  const key = Object.keys(attributes).filter(function (one) {
    return one.toLowerCase() === attribute.toLowerCase();
  })[0];
  const out = key ? [].concat(attributes[key]).map(plain).sort() : [];
  log.debug("Leaving links(). " + out.length);
  return out;
}

function same(list, wanted) {
  log.debug("Entering same().");
  log.debug("Leaving same().");
  return JSON.stringify(list.map(plain).sort()) ===
    JSON.stringify(wanted.map(plain).sort());
}

function groupDn(cn) {
  log.debug("Entering groupDn().");
  log.debug("Leaving groupDn().");
  return 'cn=' + cn + ',' + ldap.groupsDn();
}

function personDn(uid) {
  log.debug("Entering personDn().");
  log.debug("Leaving personDn().");
  return 'uid=' + uid + ',' + ldap.usersDn();
}

function roleDn(name) {
  log.debug("Entering roleDn().");
  log.debug("Leaving roleDn().");
  return 'cn=' + name + ',ou=roles,' + ldap.baseDn();
}

// The entry as the directory holds it (not a copy): what a test changes to
// stand up a store from before #1622, or what a race left.
function stored(dn) {
  log.debug("Entering stored(). " + dn);
  log.debug("Leaving stored().");
  return ldap.entries.get(ldap.normalizeDn(dn)) || null;
}

function modify(boundDn, dn, changes) {
  log.debug("Entering modify(). " + dn);
  log.debug("Leaving modify().");
  return ldap.performOperation('modify', {
    dn: dn, boundDn: boundDn, channel: 'ldaps',
    changes: changes.map(function (one) {
      return { operation: one[0],
               modification: { type: one[1], values: one.slice(2) } };
    })
  });
}

function add(boundDn, dn, attributes) {
  log.debug("Entering add(). " + dn);
  log.debug("Leaving add().");
  return ldap.performOperation('add', {
    dn: dn, boundDn: boundDn, channel: 'ldaps',
    attributes: Object.keys(attributes).map(function (type) {
      return { type: type, values: [].concat(attributes[type]) };
    })
  });
}

function rename(boundDn, dn, newRdn) {
  log.debug("Entering rename(). " + dn);
  log.debug("Leaving rename().");
  return ldap.performOperation('modifyDN', {
    dn: dn, boundDn: boundDn, channel: 'ldaps', newRdn: newRdn,
    newSuperior: ''
  });
}

// The code the most recent refusal naming this target was recorded under.
// AN OPERATOR WHO HOLDS ADMIN WRITE IN THE AMBIENT REALM (#2971): a group's
// members and an entry's name are protected fields, changed over LDAP only
// by a bind holding Admin Write, in development too. Somebody of their own,
// so nobody whose back-links a section counts gains the Admin Write group.
function operator(t, uid) {
  log.debug("Entering operator(). " + uid);
  const dn = person(t, uid);
  const granted = adminRbac.grant(uid, 'write',
                                  { via: 'test', actor: 'test',
                                    realm: realms.currentId() });
  t.check(!!granted && granted.ok !== false,
          'the operator ' + uid + ' holds Admin Write',
          JSON.stringify(granted));
  log.debug("Leaving operator().");
  return dn;
}

function lastCodeFor(target) {
  log.debug("Entering lastCodeFor().");
  const row = audit.list().filter(function (event) {
    return plain(event.target) === plain(target) && event.errorCode;
  })[0];
  log.debug("Leaving lastCodeFor().");
  return row ? row.errorCode : '';
}

function person(t, uid) {
  log.debug("Entering person(). " + uid);
  // Every attribute a product realm's attribute policy requires, so the
  // same person is made in either mode (section G).
  const made = ldap.createUser(uid, { invent: false, origin: 'test',
                                      attributes: {
                                        cn: uid, givenName: 'Test', sn: uid,
                                        mail: uid + '@example.test' } });
  t.check(!!(made && made.ok !== false), 'created ' + uid,
          JSON.stringify(made));
  log.debug("Leaving person().");
  return personDn(uid);
}

// ---------------------------------------------------------------------------
// A. A GROUP'S WRITES.
// ---------------------------------------------------------------------------
async function sectionA(t) {
  log.debug("Entering sectionA().");
  t.log.info('=== A. a group\'s writes reach its members ===');
  await withRealm(t, 'dbl-groups', async function () {
    const ann = person(t, 'dbl-ann');
    const ben = person(t, 'dbl-ben');
    const op = operator(t, 'dbl-op');
    ldap.createGroup('dbl-team', { origin: 'test' });
    ldap.createGroup('dbl-other', { origin: 'test' });

    ldap.addGroupMember('dbl-team', 'dbl-ann', { origin: 'test' });
    ldap.addGroupMember('dbl-other', 'dbl-ann', { origin: 'test' });
    t.check(same(links(ann, 'memberOf'),
                 [groupDn('dbl-team'), groupDn('dbl-other')]),
            'A1. an add through the console\'s door writes the group onto ' +
            'the person, for each group', JSON.stringify(links(ann,
                                                               'memberOf')));
    t.check(same(links(ben, 'memberOf'), []),
            'A2. and onto nobody else');

    const removed = await modify(op, groupDn('dbl-team'),
      [['delete', 'member', ann], ['add', 'member', ben]]);
    t.check(removed.ok !== false, 'A3. an LDAP modify takes ann out of the ' +
            'group and puts ben in', JSON.stringify(removed));
    t.check(same(links(ann, 'memberOf'), [groupDn('dbl-other')]) &&
            same(links(ben, 'memberOf'), [groupDn('dbl-team')]),
            'A4. and the two back-links follow it in the same operation',
            JSON.stringify([links(ann, 'memberOf'), links(ben, 'memberOf')]));

    const moved = await rename(op, groupDn('dbl-team'), 'cn=dbl-renamed');
    t.check(moved.ok !== false, 'A5. a modifyDN renames the group',
            JSON.stringify(moved));
    t.check(same(links(ben, 'memberOf'), [groupDn('dbl-renamed')]),
            'A6. and the member\'s memberOf names the NEW DN, not the old',
            JSON.stringify(links(ben, 'memberOf')));

    const benMoved = await rename(op, ben, 'uid=dbl-ben2');
    t.check(benMoved.ok !== false, 'A7. the member is renamed',
            JSON.stringify(benMoved));
    t.check(same(links(personDn('dbl-ben2'), 'memberOf'),
                 [groupDn('dbl-renamed')]),
            'A8. and keeps its memberOf at its new DN (the group was moved ' +
            'to list the new DN, and the link followed)',
            JSON.stringify(links(personDn('dbl-ben2'), 'memberOf')));

    ldap.deleteGroupEntry(groupDn('dbl-renamed'));
    t.check(same(links(personDn('dbl-ben2'), 'memberOf'), []),
            'A9. a deleted group leaves no link on anybody it listed',
            JSON.stringify(links(personDn('dbl-ben2'), 'memberOf')));

    // A group in a group: the inner group carries the link (direct only).
    ldap.createGroup('dbl-outer', { origin: 'test' });
    ldap.addGroupMember('dbl-outer', groupDn('dbl-other'),
                        { origin: 'test' });
    t.check(same(links(groupDn('dbl-other'), 'memberOf'),
                 [groupDn('dbl-outer')]) &&
            same(links(ann, 'memberOf'), [groupDn('dbl-other')]),
            'A10. a group listed by a group carries the link itself, and its ' +
            'members are not given the outer group (no nesting is expanded)',
            JSON.stringify([links(groupDn('dbl-other'), 'memberOf'),
                            links(ann, 'memberOf')]));
  });
  log.debug("Leaving sectionA().");
}

// ---------------------------------------------------------------------------
// B. A ROLE'S WRITES.
// ---------------------------------------------------------------------------
async function sectionB(t) {
  log.debug("Entering sectionB().");
  t.log.info('=== B. a role\'s writes reach its holders ===');
  await withRealm(t, 'dbl-roles', async function () {
    const cat = person(t, 'dbl-cat');
    const dan = person(t, 'dbl-dan');
    const op = operator(t, 'dbl-op');
    ldap.createGroup('dbl-crew', { origin: 'test' });

    const wrote = roles.write('dbl-auditor', { users: ['dbl-cat'],
                                               groups: ['dbl-crew'] });
    t.check(wrote && wrote.ok !== false, 'B1. a role naming a person and a ' +
            'group is written', JSON.stringify(wrote));
    t.check(same(links(cat, 'stsMemberOfRole'), [roleDn('dbl-auditor')]) &&
            same(links(groupDn('dbl-crew'), 'stsMemberOfRole'),
                 [roleDn('dbl-auditor')]),
            'B2. the person and the group both carry stsMemberOfRole',
            JSON.stringify([links(cat, 'stsMemberOfRole'),
                            links(groupDn('dbl-crew'), 'stsMemberOfRole')]));
    t.check(same(links(dan, 'stsMemberOfRole'), []),
            'B3. and nobody it does not name');

    roles.write('dbl-auditor', { users: ['dbl-dan'], groups: [] });
    t.check(same(links(cat, 'stsMemberOfRole'), []) &&
            same(links(dan, 'stsMemberOfRole'), [roleDn('dbl-auditor')]) &&
            same(links(groupDn('dbl-crew'), 'stsMemberOfRole'), []),
            'B4. the holders rewritten: the ones taken out lose the link and ' +
            'the one put in gains it',
            JSON.stringify([links(cat, 'stsMemberOfRole'),
                            links(dan, 'stsMemberOfRole')]));

    const moved = await rename(op, dan, 'uid=dbl-dan2');
    t.check(moved.ok !== false, 'B5. the holder is renamed',
            JSON.stringify(moved));
    t.check(same(links(personDn('dbl-dan2'), 'stsMemberOfRole'),
                 [roleDn('dbl-auditor')]),
            'B6. and keeps the role link at its new DN',
            JSON.stringify(links(personDn('dbl-dan2'), 'stsMemberOfRole')));

    roles.remove('dbl-auditor');
    t.check(same(links(personDn('dbl-dan2'), 'stsMemberOfRole'), []),
            'B7. a deleted role leaves no link on anybody it named',
            JSON.stringify(links(personDn('dbl-dan2'), 'stsMemberOfRole')));
  });
  log.debug("Leaving sectionB().");
}

// ---------------------------------------------------------------------------
// C. NO CLIENT WRITES THEM.
// ---------------------------------------------------------------------------
async function sectionC(t) {
  log.debug("Entering sectionC().");
  t.log.info('=== C. no client writes a back-link ===');
  await withRealm(t, 'dbl-refuse', async function () {
    const eve = person(t, 'dbl-eve');
    ldap.createGroup('dbl-ops', { origin: 'test' });
    for (const name of ['memberOf', 'stsMemberOfRole', 'stsBackLinkVersion']) {
      const refused = await modify(eve, eve,
        [['add', name, name === 'stsBackLinkVersion' ? '1'
          : groupDn('dbl-ops')]]);
      t.check(refused.ok === false &&
              lastCodeFor(eve) === 'STS-LDAP-0076',
              'C1. an LDAP modify writing ' + name + ' is refused in ' +
              'development mode, STS-LDAP-0076',
              JSON.stringify({ ok: refused.ok, error: refused.errorName,
                               code: lastCodeFor(eve) }));
    }
    t.check(same(links(eve, 'memberOf'), []),
            'C2. and no value landed on the entry');

    const newcomer = personDn('dbl-fay');
    const added = await add(eve, newcomer, {
      objectClass: ['inetOrgPerson'], uid: 'dbl-fay', cn: 'dbl-fay',
      sn: 'dbl-fay', memberOf: groupDn('dbl-ops') });
    t.check(added.ok === false && ldap.readPerson(newcomer) === null,
            'C3. so is an LDAP add carrying memberOf, and nothing is created',
            JSON.stringify({ ok: added.ok, error: added.errorName }));

    ldap.addGroupMember('dbl-ops', 'dbl-eve', { origin: 'test' });
    const read = ldap.readPerson(eve);
    const attributes = Object.assign({}, read.attributes);
    // Handed back without memberOf, and without the synthesised entryDN and
    // the timestamps a door never writes.
    Object.keys(attributes).forEach(function (name) {
      if (['memberof', 'entrydn', 'createtimestamp', 'modifytimestamp']
        .indexOf(name.toLowerCase()) >= 0) {
        delete attributes[name];
      }
    });
    attributes.title = ['rewritten'];
    const written = ldap.writePerson(eve, attributes);
    t.check(written && written.ok !== false &&
            same(links(eve, 'memberOf'), [groupDn('dbl-ops')]),
            'C4. an overwrite handed no memberOf keeps the one the directory ' +
            'keeps — a door that read, awaited and wrote back cannot undo ' +
            'a membership', JSON.stringify(links(eve, 'memberOf')));
  });
  log.debug("Leaving sectionC().");
}

// ---------------------------------------------------------------------------
// D. THE UPGRADE AND THE REPAIR.
// ---------------------------------------------------------------------------
// The audit rows the upgrade wrote for one entry.
function droppedRowsFor(dn) {
  log.debug("Entering droppedRowsFor().");
  const rows = audit.list().filter(function (event) {
    return event.action === 'directory.memberof-dropped' &&
      plain(event.target) === plain(dn);
  });
  log.debug("Leaving droppedRowsFor(). " + rows.length);
  return rows;
}

async function sectionD(t) {
  log.debug("Entering sectionD().");
  t.log.info('=== D. the upgrade and the repair ===');
  await withRealm(t, 'dbl-upgrade', async function () {
    const base = stored(ldap.baseDn());
    t.check(!!base && JSON.stringify(base.attributes.stsbacklinkversion) ===
              JSON.stringify([BackLinks.VERSION]),
            'D1. a realm created since #1622 is seeded at version 1, so its ' +
            'first repair drops nothing',
            JSON.stringify(base && base.attributes.stsbacklinkversion));
    ldap.createGroup('dbl-legacy', { origin: 'test' });
    ldap.createGroup('dbl-kept', { origin: 'test' });
    // An entry as a store from before #1622 holds it: a memberOf written by
    // a client naming a group that does not list it, one naming no group at
    // all, and one the group really backs. Set on the stored entry itself,
    // as an old store would have it.
    const gus = person(t, 'dbl-gus');
    ldap.addGroupMember('dbl-kept', 'dbl-gus', { origin: 'test' });
    stored(gus).attributes.memberof = [groupDn('dbl-kept'),
                                       groupDn('dbl-legacy'),
                                       groupDn('dbl-nowhere')];
    t.check(same(links(gus, 'memberOf'), [groupDn('dbl-kept'),
                                          groupDn('dbl-legacy'),
                                          groupDn('dbl-nowhere')]),
            'D2. the legacy values are in place before the upgrade');
    // And the base entry as a store from before #1622 holds it.
    delete base.attributes.stsbacklinkversion;
    const report = ldap.repairBackLinks();
    t.check(report.dropped === 2 && report.upgraded === true &&
            report.version === BackLinks.VERSION,
            'D3. the first repair of an old realm drops the two values no ' +
            'group backs and brings the realm to version 1',
            JSON.stringify(report));
    const legacy = ldap.readGroupEntry(groupDn('dbl-legacy'));
    t.check(!!legacy && !(legacy.members || []).some(function (one) {
      return plain(one.dn || one.value) === plain(gus);
    }), 'D4. it makes no value a membership: the group still does not list ' +
        'the person (rcbj, 2026-12-19)', JSON.stringify(legacy &&
                                                        legacy.members));
    t.check(same(links(gus, 'memberOf'), [groupDn('dbl-kept')]),
            'D5. the entry keeps only the group that lists it',
            JSON.stringify(links(gus, 'memberOf')));
    const rows = droppedRowsFor(gus);
    const named = rows.map(function (row) {
      return plain((row.detail && row.detail.group) || '');
    }).sort();
    t.check(rows.length === 2 &&
            JSON.stringify(named) ===
              JSON.stringify([groupDn('dbl-legacy'),
                              groupDn('dbl-nowhere')].map(plain).sort()),
            'D6. each dropped value is one audit row, ' +
            'directory.memberof-dropped, naming the entry and the group',
            JSON.stringify(rows.map(function (row) {
              return { target: row.target, detail: row.detail };
            })));
    t.check(JSON.stringify(stored(ldap.baseDn()).attributes
      .stsbacklinkversion) === JSON.stringify([BackLinks.VERSION]),
            'D7. the base entry records the version');
    const again = ldap.repairBackLinks();
    t.check(again.dropped === 0 && again.entriesChanged === 0 &&
            again.upgraded === false && droppedRowsFor(gus).length === 2,
            'D8. a second repair changes nothing and records nothing',
            JSON.stringify(again));

    // What a race between nodes can leave: a link to a group another node
    // deleted, and one to a group that does not list the entry.
    ldap.createGroup('dbl-race', { origin: 'test' });
    const held = stored(gus);
    held.attributes.memberof = held.attributes.memberof.concat(
      [groupDn('dbl-deleted'), groupDn('dbl-race')]);
    const after = ldap.repairBackLinks();
    t.check(after.dropped === 0 && after.entriesChanged === 1 &&
            same(links(gus, 'memberOf'), [groupDn('dbl-kept')]) &&
            droppedRowsFor(gus).length === 2,
            'D9. after the upgrade a repair takes out a link no group ' +
            'answers for, the group being the authority, and records no row',
            JSON.stringify([after, links(gus, 'memberOf')]));
    const dbl = ldap.readGroupEntry(groupDn('dbl-race'));
    t.check(!!dbl && (dbl.members || []).length === 0,
            'D10. and the group it named was not given a member by it');
  });
  log.debug("Leaving sectionD().");
}

// ---------------------------------------------------------------------------
// E. CONCURRENCY.
// ---------------------------------------------------------------------------
async function sectionE(t) {
  log.debug("Entering sectionE().");
  t.log.info('=== E. membership changes at once ===');
  await withRealm(t, 'dbl-race', async function () {
    const people = [];
    for (let i = 0; i < 12; i++) {
      people.push(person(t, 'dbl-r' + i));
    }
    const groups = ['dbl-ga', 'dbl-gb', 'dbl-gc', 'dbl-gd'];
    groups.forEach(function (cn) {
      ldap.createGroup(cn, { origin: 'test' });
    });
    const yieldNow = function () {
      return new Promise(function (resolve) {
        setImmediate(resolve);
      });
    };
    // Forty changes, each awaiting between its read and its write as a
    // request does, every other one an LDAP modify that takes somebody out.
    const changes = [];
    for (let i = 0; i < 40; i++) {
      changes.push((async function (n) {
        await yieldNow();
        const who = people[(n * 7) % people.length];
        const group = groups[n % groups.length];
        if (n % 2 === 0 || n < 8) {
          ldap.addGroupMember(group, who, { origin: 'test' });
        } else {
          await yieldNow();
          await modify(who, groupDn(group), [['delete', 'member', who]]);
        }
        await yieldNow();
      })(i));
    }
    await Promise.all(changes);
    const wrong = people.filter(function (who) {
      const wanted = groups.filter(function (cn) {
        const g = ldap.readGroupEntry(groupDn(cn));
        return g && (g.members || []).some(function (one) {
          return plain(one.dn || one.value) === plain(who);
        });
      }).map(groupDn);
      return !same(links(who, 'memberOf'), wanted);
    });
    t.equal(wrong.length, 0, 'E1. forty interleaved adds and removes leave ' +
            'every memberOf equal to the groups that list the person',
            JSON.stringify(wrong));
    const repair = ldap.repairBackLinks();
    t.equal(repair.entriesChanged, 0, 'E2. and a repair afterwards finds ' +
            'nothing to change', JSON.stringify(repair));
  });

  // Two nodes changing one entry's links at once: each add survives.
  const entry = function (attributes) {
    return { dn: 'uid=m,ou=users,dc=example,dc=com',
             attributes: Object.assign({ uid: ['m'], entryuuid: ['p-m'] },
                                       attributes) };
  };
  const ga = 'cn=a,ou=groups,dc=example,dc=com';
  const gb = 'cn=b,ou=groups,dc=example,dc=com';
  const gc = 'cn=c,ou=groups,dc=example,dc=com';
  const rr = 'cn=r,ou=roles,dc=example,dc=com';
  const rs = 'cn=s,ou=roles,dc=example,dc=com';
  const merged = merge.mergeEntry(
    entry({ memberof: [ga], stsmemberofrole: [rr] }),
    entry({ memberof: [ga, gb], stsmemberofrole: [] }),
    entry({ memberof: [ga, gc], stsmemberofrole: [rr, rs] }));
  const attrs = (merged.entry && merged.entry.attributes) || {};
  t.check(same((attrs.memberof || []).map(plain), [ga, gb, gc]),
          'E3. memberOf added to on two nodes keeps both additions',
          JSON.stringify(attrs.memberof));
  t.check(same((attrs.stsmemberofrole || []).map(plain), [rs]),
          'E4. and stsMemberOfRole merges by value too: a role link taken ' +
          'out here and another added there both happen',
          JSON.stringify(attrs.stsmemberofrole));
  log.debug("Leaving sectionE().");
}

// ---------------------------------------------------------------------------
// F. THE LIBRARY WITH STUBS.
// ---------------------------------------------------------------------------
function sectionF(t) {
  log.debug("Entering sectionF().");
  t.log.info('=== F. the library: in the write\'s turn, never a projection ===');
  const norm = function (dn) {
    return plain(dn);
  };
  const store = new Map();
  const put = function (dn, attributes, origin) {
    store.set(norm(dn), { dn: dn, attributes: attributes, origin: origin });
  };
  put('uid=a,ou=users', { uid: ['a'] });
  put('uid=b,ou=users', { uid: ['b'] }, 'projection:home');
  put('cn=g,ou=groups', { cn: ['g'], member: [] });
  const touched = [];
  let returned = false;
  const lateTouches = [];
  const lib = new BackLinks({
    getEntry: function (dn) {
      return store.get(norm(dn)) || null;
    },
    normalizeDn: norm,
    touch: function (dn) {
      (returned ? lateTouches : touched).push(norm(dn));
    },
    memberKeysOf: function (attributes) {
      return (attributes.member || []).map(norm);
    },
    isGroup: function (stored) {
      return /^cn=/.test(stored.dn) && /ou=groups/.test(stored.dn);
    },
    isPerson: function (stored) {
      return /^uid=/.test(stored.dn);
    },
    nameKeysOf: function (stored) {
      return (stored.attributes.uid || []).map(function (one) {
        return String(one).toLowerCase();
      });
    },
    applicationIdOf: function () {
      return '';
    },
    groupIndex: function () {
      return { byMember: new Map(), byDn: new Map() };
    },
    groupIndexCurrent: function () {
      return false;
    },
    roleEntries: function () {
      return [];
    },
    rolesVersion: function () {
      return 1;
    },
    realmId: function () {
      return 'stub';
    },
    locateName: function () {
      return null;
    },
    applicationEntry: function () {
      return null;
    },
    holdersOf: function () {},
    baseEntry: function () {
      return null;
    },
    recordDropped: function () {},
    errorTag: function (code) {
      return '[' + code + '] ';
    }
  });
  const changed = lib.groupWritten('cn=g,ou=groups', 'cn=g,ou=groups',
    { cn: ['g'], member: [] },
    { cn: ['g'], member: ['uid=a,ou=users', 'uid=b,ou=users'] });
  returned = true;
  t.check(changed === 1 && touched.indexOf('uid=a,ou=users') >= 0 &&
          lateTouches.length === 0,
          'F1. the member it changed is named to touch() before ' +
          'groupWritten() returns — the write\'s own turn, so its unit',
          JSON.stringify({ changed: changed, touched: touched }));
  t.check(!store.get('uid=b,ou=users').attributes.memberof &&
          touched.indexOf('uid=b,ou=users') < 0,
          'F2. and a projection of another cell\'s person is never written');
  t.check(JSON.stringify(store.get('uid=a,ou=users').attributes.memberof) ===
          '["cn=g,ou=groups"]', 'F3. the member holds the group\'s DN');

  // place(): an overwrite carries the entry's own links over the caller's.
  const previous = { dn: 'uid=a,ou=users',
                     attributes: { memberof: ['cn=g,ou=groups'] } };
  const next = { dn: 'uid=a,ou=users',
                 attributes: { memberof: ['cn=forged,ou=groups'],
                               stsmemberofrole: ['cn=admin,ou=roles'] } };
  lib.place(next, previous, true);
  t.check(JSON.stringify(next.attributes.memberof) ===
            '["cn=g,ou=groups"]' && !next.attributes.stsmemberofrole,
          'F4. an overwrite keeps the stored links and drops the caller\'s',
          JSON.stringify(next.attributes));
  log.debug("Leaving sectionF().");
}

// ---------------------------------------------------------------------------
// G. A SELF-WRITTEN memberOf GRANTS NOTHING, IN EVERY MODE (rcbj's decision
// of 2026-12-19).
// ---------------------------------------------------------------------------
async function sectionGIn(t, mode) {
  log.debug("Entering sectionGIn(). " + mode);
  await withRealm(t, 'dbl-roles-' + mode, async function (realm) {
    const realmId = typeof realm === 'string' ? realm : realm.id;
    const writeCn = String(config.value('admin.writeGroup') || '').trim();
    const readCn = String(config.value('admin.readGroup') || '').trim();
    // The control: somebody the Admin Write group really lists holds it,
    // so the question below is not answered "no" for every name.
    const ann = person(t, 'dbl-ann-' + mode);
    const granted = adminRbac.grant('dbl-ann-' + mode, 'write',
                                    { via: 'test', actor: 'test',
                                      realm: realmId });
    const annRoles = adminRbac.rolesOf('dbl-ann-' + mode, realmId);
    t.check(!!granted && granted.ok !== false && annRoles.write === true,
            'G1. (' + mode + ') a person the Admin Write group lists holds ' +
            'Admin Write', JSON.stringify({ granted: granted,
                                           roles: annRoles.roles }));
    // The person whose own entry names both role groups: what a client
    // could write before #1622 and what an old store still holds, set on
    // the stored entry as such a store has it.
    const bo = person(t, 'dbl-bo-' + mode);
    // A second grant, Admin Read for somebody else, so the roster is not
    // empty when the control's grant is taken away in G6: an empty roster
    // opens a development console to everybody, which is not the question.
    person(t, 'dbl-cy-' + mode);
    adminRbac.grant('dbl-cy-' + mode, 'read',
                    { via: 'test', actor: 'test', realm: realmId });
    stored(bo).attributes.memberof = [groupDn(writeCn), groupDn(readCn)];
    const boRoles = adminRbac.rolesOf('dbl-bo-' + mode, realmId);
    t.check(boRoles.write === false && boRoles.read === false &&
            boRoles.roles.length === 0 && boRoles.groups.length === 0,
            'G2. (' + mode + ') a memberOf on their own entry naming the ' +
            'Admin Write and Admin Read groups grants neither role',
            JSON.stringify({ roles: boRoles.roles, groups: boRoles.groups }));
    const asked = ldap.groupsOfUser('dbl-bo-' + mode);
    t.check(asked.groups.length === 0,
            'G3. (' + mode + ') and the directory answers no group for them',
            JSON.stringify(asked.groups));
    const claim = groupClaims.groupsOf('dbl-bo-' + mode);
    t.check(claim.values.indexOf(writeCn) < 0 && claim.values.length === 0,
            'G4. (' + mode + ') nor does a groups claim carry one',
            JSON.stringify(claim.values));
    // And they cannot write it for themselves over LDAP either.
    const refused = await modify(bo, bo, [['add', 'memberOf',
                                           groupDn(writeCn)]]);
    t.check(refused.ok === false &&
            adminRbac.rolesOf('dbl-bo-' + mode, realmId).write === false,
            'G5. (' + mode + ') an LDAP modify of their own memberOf is ' +
            'refused, and still grants nothing',
            JSON.stringify({ ok: refused.ok, error: refused.errorName,
                             code: lastCodeFor(bo) }));
    const taken = adminRbac.revoke('dbl-ann-' + mode, 'write',
                                   { via: 'test', actor: 'test',
                                     realm: realmId });
    t.check(!!taken && taken.ok !== false &&
            adminRbac.rolesOf('dbl-ann-' + mode, realmId).write === false,
            'G6. (' + mode + ') and the control loses the role once the ' +
            'group no longer lists ' + ann, JSON.stringify(taken));
  });
  log.debug("Leaving sectionGIn().");
}

async function sectionG(t) {
  log.debug("Entering sectionG().");
  t.log.info('=== G. a self-written memberOf grants nothing, in every ' +
             'mode ===');
  for (const mode of ['development', 'product']) {
    config.setOverride('global.mode', mode);
    try {
      await sectionGIn(t, mode);
    } finally {
      config.clearOverride('global.mode');
    }
  }
  log.debug("Leaving sectionG().");
}

async function run(t) {
  log.debug("Entering run().");
  await sectionA(t);
  await sectionB(t);
  await sectionC(t);
  await sectionD(t);
  await sectionE(t);
  sectionF(t);
  await sectionG(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'directory_back_links',
  describe: 'memberOf and stsMemberOfRole kept from the groups and roles ' +
            '(#1622): every write, the refusals, the upgrade and the repair, ' +
            'concurrent changes, two nodes merged, and a self-written ' +
            'memberOf granting nothing in either mode',
  run: run
};
