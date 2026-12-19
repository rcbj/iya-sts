// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: memberof_grants_nothing.js
//
// ===========================================================================
// A SELF-WRITTEN `memberOf` GRANTS NOTHING (#1622; the 1.1.x port of #2963,
// rcbj's decision of 2026-12-19).
//
// Until the port, a `memberOf` value on a person's own entry naming a group
// that did not list them counted as membership: `groupsOfUser()` answered it
// as a `viaMemberOf` row, `admin_rbac.ts` granted that group's console role on
// it, and `groups.claimFromMemberOf` put it in the groups claim. What is held
// here, in process, against realms of their own:
//
//   A. NO CLIENT WRITES IT: an LDAP modify or add naming `memberOf` is
//      refused in development mode too (STS-LDAP-0076), and nothing lands.
//   B. THE DROP (`ldap.memberof-drop`, `dropSelfWrittenMemberOf()`): an
//      entry as a store from before the port holds it — a value its group
//      backs, one naming a group that does not list it, one naming no group
//      — loses every value, the groups are not changed (never promoted), one
//      audit row `directory.memberof-dropped` is written per value the group
//      did not list, and a second run changes nothing. A projection's
//      `memberOf`, which its home cell wrote, is kept.
//   C. IT GRANTS NOTHING, in development and in product mode: one naming
//      the Admin Write and Admin Read groups holds neither role, appears on
//      no roster, puts no group in `groupsOfUser()` or a groups claim — with
//      the retired `groups.claimFromMemberOf` turned on — beside a control
//      person the group lists, who does hold the role and loses it on revoke.
//   D. A WRITE IN FLIGHT: an LDAP modify of the same entry that is awaiting
//      while the drop runs keeps its change, and the drop's stands.
//
// What needs a running service — the job on two nodes, which the scheduler
// claims for one — is the cluster mode's.
// ===========================================================================

delete process.env.CONFIG_FILE;

const realms = require('../common/realms');
const ldap = require('../ldap/ldap_server');
const audit = require('../common/audit');
const config = require('../common/config');
const adminRbac = require('../admin-ui/admin_rbac');
const groupClaims = require('../common/group_claims');

const log = require('bunyan').createLogger({ name: 'memberof_grants_nothing',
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

// The entry as the directory holds it (not a copy): what a test changes to
// stand up a store from before the port.
function stored(dn) {
  log.debug("Entering stored(). " + dn);
  log.debug("Leaving stored().");
  return ldap.entries.get(ldap.normalizeDn(dn)) || null;
}

// The entry's `memberOf`, as plain DNs, sorted.
function memberOf(dn) {
  log.debug("Entering memberOf(). " + dn);
  const held = stored(dn);
  const out = ((held && held.attributes.memberof) || []).map(plain).sort();
  log.debug("Leaving memberOf(). " + out.length);
  return out;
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

// The code the most recent refusal naming this target was recorded under.
function lastCodeFor(target) {
  log.debug("Entering lastCodeFor().");
  const row = audit.list().filter(function (event) {
    return plain(event.target) === plain(target) && event.errorCode;
  })[0];
  log.debug("Leaving lastCodeFor().");
  return row ? row.errorCode : '';
}

// The drop's audit rows for one entry.
function droppedRowsFor(dn) {
  log.debug("Entering droppedRowsFor().");
  const rows = audit.list().filter(function (event) {
    return event.action === 'directory.memberof-dropped' &&
      plain(event.target) === plain(dn);
  });
  log.debug("Leaving droppedRowsFor(). " + rows.length);
  return rows;
}

function person(t, uid) {
  log.debug("Entering person(). " + uid);
  // Every attribute a product realm's attribute policy requires, so the
  // same person is made in either mode (section C).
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
// A. NO CLIENT WRITES IT.
// ---------------------------------------------------------------------------
async function sectionA(t) {
  log.debug("Entering sectionA().");
  t.log.info('=== A. no client writes memberOf ===');
  await withRealm(t, 'mgn-refuse', async function () {
    const eve = person(t, 'mgn-eve');
    ldap.createGroup('mgn-ops', { origin: 'test' });
    const refused = await modify(eve, eve,
      [['add', 'memberOf', groupDn('mgn-ops')]]);
    t.check(refused.ok === false && lastCodeFor(eve) === 'STS-LDAP-0076',
            'A1. an LDAP modify writing memberOf on one\'s own entry is ' +
            'refused in development mode, STS-LDAP-0076',
            JSON.stringify({ ok: refused.ok, error: refused.errorName,
                             code: lastCodeFor(eve) }));
    t.check(memberOf(eve).length === 0,
            'A2. and no value landed on the entry');
    const newcomer = personDn('mgn-fay');
    const added = await add(eve, newcomer, {
      objectClass: ['inetOrgPerson'], uid: 'mgn-fay', cn: 'mgn-fay',
      sn: 'mgn-fay', memberOf: groupDn('mgn-ops') });
    t.check(added.ok === false && ldap.readPerson(newcomer) === null,
            'A3. so is an LDAP add carrying memberOf, and nothing is created',
            JSON.stringify({ ok: added.ok, error: added.errorName }));
    ldap.addGroupMember('mgn-ops', 'mgn-eve', { origin: 'test' });
    t.check(memberOf(eve).length === 0,
            'A4. a membership written through the group writes nothing onto ' +
            'the person: nothing on 1.1.x maintains memberOf');
  });
  log.debug("Leaving sectionA().");
}

// ---------------------------------------------------------------------------
// B. THE DROP.
// ---------------------------------------------------------------------------
async function sectionB(t) {
  log.debug("Entering sectionB().");
  t.log.info('=== B. the memberOf drop ===');
  await withRealm(t, 'mgn-drop', async function () {
    ldap.createGroup('mgn-legacy', { origin: 'test' });
    ldap.createGroup('mgn-kept', { origin: 'test' });
    const gus = person(t, 'mgn-gus');
    ldap.addGroupMember('mgn-kept', 'mgn-gus', { origin: 'test' });
    // An entry as a store from before the port holds it, set on the stored
    // entry itself: one value the group backs, one naming a group that does
    // not list it, one naming no group at all.
    stored(gus).attributes.memberof = [groupDn('mgn-kept'),
                                       groupDn('mgn-legacy'),
                                       groupDn('mgn-nowhere')];
    // A projection of another cell's person, whose memberOf its home cell
    // wrote: kept, and still read as membership.
    const pat = person(t, 'mgn-pat');
    stored(pat).origin = 'projection:cell-b';
    stored(pat).attributes.memberof = [groupDn('mgn-legacy')];

    const report = ldap.dropSelfWrittenMemberOf();
    t.check(report.dropped === 3 && report.recorded === 2 &&
            report.entriesChanged === 1,
            'B1. the drop takes out the three values and records the two ' +
            'the group did not list', JSON.stringify(report));
    t.check(memberOf(gus).length === 0,
            'B2. the entry carries no memberOf afterwards',
            JSON.stringify(memberOf(gus)));
    const legacy = ldap.readGroupEntry(groupDn('mgn-legacy'));
    const kept = ldap.readGroupEntry(groupDn('mgn-kept'));
    const lists = function (group, dn) {
      return ((group && group.members) || []).some(function (one) {
        return plain(one.dn || one.value) === plain(dn);
      });
    };
    t.check(!!legacy && !lists(legacy, gus) && !!kept && lists(kept, gus),
            'B3. no value was made a membership, and the real one stands ' +
            'on its group (rcbj, 2026-12-19)',
            JSON.stringify([legacy && legacy.members, kept && kept.members]));
    const rows = droppedRowsFor(gus);
    const named = rows.map(function (row) {
      return plain((row.detail && row.detail.group) || '');
    }).sort();
    t.check(rows.length === 2 &&
            JSON.stringify(named) ===
              JSON.stringify([groupDn('mgn-legacy'),
                              groupDn('mgn-nowhere')].map(plain).sort()),
            'B4. each value the group did not list is one audit row, ' +
            'directory.memberof-dropped, naming the entry and the group',
            JSON.stringify(rows.map(function (row) {
              return { target: row.target, detail: row.detail };
            })));
    t.check(JSON.stringify(memberOf(pat)) ===
              JSON.stringify([plain(groupDn('mgn-legacy'))]),
            'B5. a projection\'s memberOf, written by its home cell, is kept',
            JSON.stringify(memberOf(pat)));
    const patGroups = ldap.groupsOfUser('mgn-pat');
    t.check((patGroups.groups || []).some(function (one) {
      return plain(one.dn) === plain(groupDn('mgn-legacy')) &&
        JSON.stringify(one.via) === JSON.stringify(['memberOf']);
    }), 'B6. and is still read as its membership, via memberOf',
            JSON.stringify(patGroups.groups));
    const again = ldap.dropSelfWrittenMemberOf();
    t.check(again.dropped === 0 && again.entriesChanged === 0 &&
            droppedRowsFor(gus).length === 2,
            'B7. a second run changes nothing and records nothing',
            JSON.stringify(again));
  });
  log.debug("Leaving sectionB().");
}

// ---------------------------------------------------------------------------
// C. IT GRANTS NOTHING, IN EVERY MODE.
// ---------------------------------------------------------------------------
async function sectionCIn(t, mode) {
  log.debug("Entering sectionCIn(). " + mode);
  await withRealm(t, 'mgn-roles-' + mode, async function (realm) {
    const realmId = typeof realm === 'string' ? realm : realm.id;
    const writeCn = String(config.value('admin.writeGroup') || '').trim();
    const readCn = String(config.value('admin.readGroup') || '').trim();
    // The control: somebody the Admin Write group really lists holds it,
    // so the question below is not answered "no" for every name.
    const ann = person(t, 'mgn-ann-' + mode);
    const granted = adminRbac.grant('mgn-ann-' + mode, 'write',
                                    { via: 'test', actor: 'test',
                                      realm: realmId });
    const annRoles = adminRbac.rolesOf('mgn-ann-' + mode, realmId);
    t.check(!!granted && granted.ok !== false && annRoles.write === true,
            'C1. (' + mode + ') a person the Admin Write group lists holds ' +
            'Admin Write', JSON.stringify({ granted: granted,
                                           roles: annRoles.roles }));
    // A second grant, Admin Read for somebody else, so the roster is not
    // empty when the control's grant is taken away in C7: an empty roster
    // opens a development console to everybody, which is not the question.
    person(t, 'mgn-cy-' + mode);
    adminRbac.grant('mgn-cy-' + mode, 'read',
                    { via: 'test', actor: 'test', realm: realmId });
    // The person whose own entry names both role groups: what a client
    // could write before the port and what an old store still holds.
    const bo = person(t, 'mgn-bo-' + mode);
    stored(bo).attributes.memberof = [groupDn(writeCn), groupDn(readCn)];
    const boRoles = adminRbac.rolesOf('mgn-bo-' + mode, realmId);
    t.check(boRoles.write === false && boRoles.read === false &&
            boRoles.roles.length === 0 && boRoles.groups.length === 0,
            'C2. (' + mode + ') a memberOf on their own entry naming the ' +
            'Admin Write and Admin Read groups grants neither role',
            JSON.stringify({ roles: boRoles.roles, groups: boRoles.groups }));
    const roster = adminRbac.roster(realmId) || [];
    const onRoster = roster.some(function (row) {
      return (row.members || []).some(function (member) {
        return plain(member.dn || member.value) === plain(bo);
      });
    });
    t.check(!onRoster, 'C3. (' + mode + ') and they are on no roster',
            JSON.stringify(roster.map(function (row) {
              return { role: row.role, members: row.memberCount };
            })));
    const asked = ldap.groupsOfUser('mgn-bo-' + mode);
    t.check(asked.groups.length === 0,
            'C4. (' + mode + ') the directory answers no group for them',
            JSON.stringify(asked.groups));
    config.setOverride('groups.claimFromMemberOf', true);
    try {
      const claim = groupClaims.groupsOf('mgn-bo-' + mode);
      t.check(claim.values.length === 0,
              'C5. (' + mode + ') nor does a groups claim carry one, with ' +
              'the retired groups.claimFromMemberOf turned on',
              JSON.stringify(claim.values));
    } finally {
      config.clearOverride('groups.claimFromMemberOf');
    }
    const refused = await modify(bo, bo, [['add', 'memberOf',
                                           groupDn(writeCn)]]);
    t.check(refused.ok === false &&
            adminRbac.rolesOf('mgn-bo-' + mode, realmId).write === false,
            'C6. (' + mode + ') an LDAP modify of their own memberOf is ' +
            'refused, and still grants nothing',
            JSON.stringify({ ok: refused.ok, error: refused.errorName,
                             code: lastCodeFor(bo) }));
    const taken = adminRbac.revoke('mgn-ann-' + mode, 'write',
                                   { via: 'test', actor: 'test',
                                     realm: realmId });
    t.check(!!taken && taken.ok !== false &&
            adminRbac.rolesOf('mgn-ann-' + mode, realmId).write === false,
            'C7. (' + mode + ') and the control loses the role once the ' +
            'group no longer lists ' + ann, JSON.stringify(taken));
  });
  log.debug("Leaving sectionCIn().");
}

async function sectionC(t) {
  log.debug("Entering sectionC().");
  t.log.info('=== C. a self-written memberOf grants nothing, in every ' +
             'mode ===');
  for (const mode of ['development', 'product']) {
    config.setOverride('global.mode', mode);
    try {
      await sectionCIn(t, mode);
    } finally {
      config.clearOverride('global.mode');
    }
  }
  log.debug("Leaving sectionC().");
}

// ---------------------------------------------------------------------------
// D. A WRITE IN FLIGHT WHILE THE DROP RUNS.
// ---------------------------------------------------------------------------
async function sectionD(t) {
  log.debug("Entering sectionD().");
  t.log.info('=== D. a write in flight while the drop runs ===');
  await withRealm(t, 'mgn-race', async function () {
    const ida = person(t, 'mgn-ida');
    stored(ida).attributes.memberof = [groupDn('mgn-none')];
    // Started, not awaited: the modify's own awaits let the drop run in
    // between, as a scheduler run would beside a request.
    const pending = modify(ida, ida, [['replace', 'title', 'renamed']]);
    const report = ldap.dropSelfWrittenMemberOf();
    const done = await pending;
    const held = stored(ida);
    t.check(done.ok !== false && report.dropped === 1 &&
            JSON.stringify((held && held.attributes.title) || []) ===
              JSON.stringify(['renamed']) && memberOf(ida).length === 0,
            'D1. the modify keeps its title and the drop\'s removal stands',
            JSON.stringify({ ok: done.ok, report: report,
                             title: held && held.attributes.title,
                             memberOf: memberOf(ida) }));
  });
  log.debug("Leaving sectionD().");
}

async function run(t) {
  log.debug("Entering run().");
  await sectionA(t);
  await sectionB(t);
  await sectionC(t);
  await sectionD(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'memberof_grants_nothing',
  describe: 'a person\'s own memberOf grants nothing (#1622, the 1.1.x port ' +
            'of #2963): no client writes it, the drop job takes it out and ' +
            'audits what no group listed, and no role, roster, group or ' +
            'groups claim believes it, in either mode',
  run: run
};
