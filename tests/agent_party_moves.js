// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_party_moves.js
//
// ===========================================================================
// WHAT NAMES A PERSON OR A GROUP AMONG THE AGENTS, AFTER A RENAME, A DELETE
// AND SOMEBODY NEW UNDER THE OLD NAME (#3028).
//
// The real directory and registers, in a process of their own.
//
// 1. A rename: an agent, a delegation, a platform registration and a host
//    name the person where they are now, a restriction hold is still on them,
//    and a standing approval, a notice and the username a door reads are
//    theirs.
// 2. Somebody new under the old name is none of it.
// 3. A delete, and somebody new under that name: none of it either, and each
//    reference still says who it was.
// 4. The same of a group.
// 5. What was read before a rename and is written after it, with somebody new
//    under the old name by then, still names who it named. A name nobody had
//    when it was written is not whoever has it later.
//    An LDAP client that writes a DN names who has it, and once.
// 6. The delete of a sponsor suspends what they sponsored, and a person who
//    is homed in another cell has not left.
// 7. In a cell that does not hold the person, a write keeps who is named: the
//    cell they are homed in reads them. A door refuses a name nobody has, and
//    stores nothing.
// ===========================================================================

const kit = require('./agent_grant_kit.js');

function main() {
  const root = process.env.AGK_ROOT;
  require(root + '/tests/agent_grant_kit.js').inChild(async function (w) {
    const ldap = w.load('ldap/ldap_server');
    const holds = w.load('common/agent_holds');
    const notices = w.load('common/agent_notices');
    const standing = w.load('common/agent_standing');
    const standingKit = w.load('tests/tools/agent_standing_kit');
    const party = w.load('common/agent_party').AgentParty;
    const credentials = w.load('common/credentials');
    const codes = w.load('common/error_codes');
    const applications = w.load('common/applications');
    const ownership = w.load('common/ownership');
    const note = w.note;
    const ADMIN = { administrator: true, name: 'the-admin' };
    const KINDS = ['owner', 'sponsor', 'operator', 'deputy'];

    w.person('operator');
    w.load('admin-ui/admin_rbac').grant('operator-' + w.stamp, 'write',
      { via: 'test', actor: 'test' });
    const operatorDn = ldap.objectFor('operator-' + w.stamp).entry.dn;
    // The timer keeps the process up while a write waits for its commit.
    const rename = async function (dn, rdn) {
      const alive = setInterval(function () {}, 1000);
      try {
        const got = await ldap.performOperation('modifyDN', { dn: dn,
          boundDn: operatorDn, channel: 'ldaps', newRdn: rdn,
          newSuperior: '', deleteOldRdn: true });
        note(w.agents.principal(rdn + ',' + dn.replace(/^[^,]+,/, '')).kind
          !== 'none',
          'fixture: ' + dn + ' is now ' + rdn, JSON.stringify(got));
      } finally {
        clearInterval(alive);
      }
    };
    const same = function (a, b) {
      return String(a || '').toLowerCase() === String(b || '').toLowerCase();
    };

    // Everything that can name `dn`, whose owner is somebody else where it
    // has to be: an agent they own, one they stand in for and operate, a
    // delegation, a registration and a host.
    let made = 0;
    const setting = function (dn, group) {
      made += 1;
      const tag = 'pm' + made;
      const create = function (body) {
        const got = w.must(w.agents.act('create', Object.assign({
          purpose: tag }, body), 'agk'), 'an agent of ' + tag).agent.id;
        w.must(w.agents.act('activate', { id: got }, 'agk'), 'active');
        return got;
      };
      const out = { tag: tag };
      out.owned = create({ owner: dn, sponsor: group ? w.alice : dn });
      out.kept = create(Object.assign({ owner: w.alice, sponsor: w.alice,
        operators: [dn] }, group ? {} : { deputy: dn }));
      out.urn = 'urn:uuid:' + out.owned;
      const client = 'agk-' + tag + '-' + w.stamp;
      w.must(applications.createApplication({ identifier: client,
        protocols: ['oauth2'], fields: { oauthClientId: [client] } }), tag);
      w.must(w.agents.act('issueCredential', { id: out.owned,
        kind: 'oauth-client', ref: client }, 'agk'), 'its client');
      out.host = w.must(w.hosts.create({ administrator: true, name: 'agk',
        realm: 'example' }, { displayName: tag, owners: [w.alice, dn],
        operators: [dn], clientId: client }), 'its host').host.id;
      out.relationship = w.delegate(group ? w.alice : dn, { urn: out.urn },
        group ? { backupApproverGroup: dn } : {});
      if (!group) {
        out.platform = w.register({ name: tag, profile: 'wag',
          issuer: 'https://' + tag + '.agk.test/' + w.stamp,
          jwks: JSON.stringify(w.outside.issuer('https://' + tag +
            '.agk.test/' + w.stamp).jwks), sponsor: dn, host: out.host }).id;
      }
      return out;
    };
    // Who each of them names, as the registers answer it.
    const names = function (at) {
      const owned = w.agents.list({ agent: at.owned }).agent;
      const kept = w.agents.list({ agent: at.kept }).agent;
      const host = w.hosts.get(at.host).host;
      const row = w.delegations.read(at.relationship).relationship;
      return { owner: owned.owner, sponsor: owned.sponsor,
        operator: [].concat(kept.operators)[0], deputy: kept.deputy,
        delegator: row.delegator, delegationSponsor: row.sponsor,
        backup: row.backupApproverGroup,
        platform: at.platform ? w.platforms.get(at.platform).sponsor : '',
        hostOwner: host.owners.filter(function (one) {
          return !same(one, w.alice);
        })[0], hostOperator: host.operators[0] };
    };
    const PERSON = KINDS.concat(['delegator', 'delegationSponsor', 'platform',
                                 'hostOwner', 'hostOperator']);
    const GROUP = ['owner', 'operator', 'backup', 'hostOwner',
                   'hostOperator'];
    const all = function (got, keys, test) {
      return keys.every(function (key) {
        return test(got[key]);
      });
    };
    const stewarded = function (dn) {
      return w.agents.stewardedBy([ownership.dnKey(dn)]).length +
        w.hosts.stewardedBy([dn]).length;
    };
    const HOSTS = function (at) {
      return [{ id: at.host }];
    };
    const held = async function (dn, at) {
      const got = holds.check({ agentId: at.urn, userId: dn,
                                hostId: at.host, hosts: HOSTS(at) });
      return codes.codeOf(got) === 'STS-AGENT-0223';
    };

    // --- 1 and 2.
    const old = w.person('moves');
    const first = setting(old);
    const before = names(first);
    note(all(before, PERSON, function (one) {
      return same(one, old);
    }), 'fixture: each names them', JSON.stringify(before));
    w.must(await holds.place({ userId: 'moves-' + w.stamp, hostId: first.host,
      hosts: HOSTS(first) }, ADMIN), 'a hold');
    w.must(notices.record({ person: old, kind: 'hold-placed', ref: 'r-1',
      values: { host: 'h', at: '1' } }), 'a notice');
    // The register of standing approvals, with rows of its own.
    const Standing = standing.constructor;
    const clock = { now: Date.parse('2026-01-01T00:00:00Z'), risk: 'LOW',
                    rows: [], policy: Object.assign({},
                      standingKit.CHOOSING) };
    const engine = new Standing(Object.assign({
      store: Standing.localStore() }, standingKit.deps(clock), {
      now: function () {
        return clock.now;
      } }));
    const request = { id: 'pm-1', agentId: first.urn,
      relationshipId: first.relationship, sessionId: 's-1',
      scopes: [w.READ], audiences: [w.AUDIENCE], subject: old,
      hostId: first.host, risk: 'LOW',
      transaction: { transaction_id: 'one', actions: ['pay'],
        identifier: w.AUDIENCE, payee: 'Contractor', amount: '4.00',
        currency: 'USD' } };
    const given = engine.grant(request, w.must(engine.terms(request),
      'its terms'), 'moves-' + w.stamp).id;
    const theirs = function (name) {
      return engine.listFor(name).length + ' ' +
        engine.relationsTo(given, name).slice().sort().join('+') + ' ' +
        engine.forPersonOnHost(name, first.host).length;
    };
    const was = theirs('moves-' + w.stamp);
    note(/^1 \S+ 1$/.test(was), 'fixture: the standing approval is theirs',
      was);

    const told = notices.list(old).length;
    await rename(old, 'uid=moved-' + w.stamp);
    const now = 'uid=moved-' + w.stamp + old.slice(old.indexOf(','));
    const after = names(first);
    note(all(after, PERSON, function (one) {
      return same(one, now);
    }), '1. each names the person where they are now',
    JSON.stringify(after));
    note(stewarded(now) === 3 && stewarded(old) === 0,
      '1. and is found by that', stewarded(now) + ' ' + stewarded(old));
    note(await held(now, first) && await held('moved-' + w.stamp, first),
      '1. a hold is still on them');
    const listed = holds.list({ hosts: null, userId: now, state: '' }, 0, 50);
    note(listed.total === 1 && same(listed.holds[0].userId, now),
      '1. and is listed as theirs, by where they are now',
      JSON.stringify(listed));
    note(theirs('moved-' + w.stamp) === was,
      '1. a standing approval is still theirs', theirs('moved-' + w.stamp));
    note(notices.list(now).length === told && told > 0 &&
      notices.usernameOf(now) === 'moved-' + w.stamp,
    '1. and so is a notice', notices.list(now).length);

    const again = w.person('moves');
    note(same(again, old), 'fixture: somebody new has the old name');
    note(stewarded(again) === 0 && !await held(again, first) &&
      theirs('moves-' + w.stamp) === '0  0' &&
      notices.list(again).length === 0,
    '2. somebody new under the old name is none of it',
    stewarded(again) + ' ' + await held(again, first) + ' ' +
      theirs('moves-' + w.stamp) + ' ' + notices.list(again).length);

    // --- 3.
    const leaving = w.person('leaves');
    const second = setting(leaving);
    w.must(await holds.place({ userId: leaving, hostId: second.host,
      hosts: HOSTS(second) }, ADMIN), 'a hold');
    const uuid = String(w.agents.person(leaving).subject)
      .slice('urn:uuid:'.length);
    const gone = ldap.deletePerson(leaving);
    note(gone !== false && w.agents.person(leaving).kind === 'none',
      'fixture: the person is deleted', JSON.stringify(gone));
    const newcomer = w.person('leaves');
    note(same(newcomer, leaving), 'fixture: and somebody has their name');
    const left = names(second);
    const wants = party.refOf(leaving, uuid);
    note(all(left, PERSON, function (one) {
      return same(one, wants);
    }), '3. each says who it was, by a name nobody has', JSON.stringify(left));
    note(all(left, PERSON, function (one) {
      return !same(one, newcomer);
    }), '3. and none names somebody new', JSON.stringify(left));
    note(stewarded(newcomer) === 0 && !await held(newcomer, second) &&
      w.agents.principal(wants).kind === 'none',
    '3. who owns none of it, operates none of it and is not held',
    stewarded(newcomer) + ' ' + await held(newcomer, second));
    // A form sends back what it was drawn with (#3256).
    const sent = w.agents.list({ agent: second.kept }).agent;
    const saved = w.agents.act('update', { id: second.kept,
      purpose: 'saved again', owner: sent.owner, sponsor: sent.sponsor,
      deputy: sent.deputy, operators: sent.operators }, 'agk');
    note(saved.ok === true && saved.agent.purpose === 'saved again' &&
      same(saved.agent.deputy, wants) &&
      same([].concat(saved.agent.operators)[0], wants),
    '3. another field is saved with them sent back, and they stay',
    JSON.stringify(saved));
    const whole = w.agents.list({ agent: second.owned }).agent;
    const resaved = w.agents.act('update', { id: second.owned,
      purpose: 'saved again', owner: whole.owner, sponsor: whole.sponsor },
    'agk');
    note(resaved.ok === false && same(w.agents.list({
      agent: second.owned }).agent.owner, wants),
    '3. an agent whose owner left is not changed until it has another one',
    JSON.stringify(resaved));
    const named = w.agents.act('update', { id: second.owned,
      purpose: 'saved again', owner: newcomer, sponsor: whole.sponsor },
    'agk');
    note(named.ok === true && same(named.agent.owner, newcomer) &&
      same(named.agent.sponsor, wants),
    '3. with a new owner it is, and the sponsor who left stays',
    JSON.stringify(named));
    note(w.agents.act('update', { id: second.kept, owner: wants }, 'agk')
      .ok === false,
    '3. and somebody who left cannot be named where they were not');

    // --- 4.
    const groupDn = function (name) {
      const at = 'cn=' + name + '-' + w.stamp + ',ou=groups,' +
        w.alice.split(',').slice(2).join(',');
      w.must(ldap.writeGroupEntry(at, { objectclass: ['top', 'groupOfNames'],
        cn: [name + '-' + w.stamp], member: [w.bob] }), 'the group ' + name);
      return at;
    };
    const team = groupDn('team');
    const third = setting(team, true);
    note(all(names(third), GROUP, function (one) {
      return same(one, team);
    }), 'fixture: each names the group', JSON.stringify(names(third)));
    await rename(team, 'cn=crew-' + w.stamp);
    const crew = team.replace(/^cn=team/, 'cn=crew');
    note(all(names(third), GROUP, function (one) {
      return same(one, crew);
    }), '4. each names the group where it is now',
    JSON.stringify(names(third)));
    ldap.deleteGroupEntry(crew);
    groupDn('crew');
    note(w.agents.principal(names(third).owner).kind === 'none' &&
      all(names(third), GROUP, function (one) {
        return !same(one, crew) && String(one).indexOf('entryUUID=') === 0;
      }), '4. and none names a new group of that name',
    JSON.stringify(names(third)));

    // --- 5.
    const fifth = w.person('fifth');
    const last = setting(fifth);
    // The versions its delegation makes are stored after the grant.
    await require(root + '/common/agent_schemas').ensure(last.urn);
    // As a register does, over an await: read, then written back.
    const stores = [['Agent', credentials.agentStore, last.owned],
      ['Agent', credentials.agentStore, last.kept],
      ['Delegation', credentials.delegationStore, last.relationship]];
    const rows = stores.map(function (one) {
      return one[1].call(credentials, 'read' + one[0] + 'Entry', [one[2]]);
    });
    await rename(fifth, 'uid=sixth-' + w.stamp);
    const sixth = 'uid=sixth-' + w.stamp + fifth.slice(fifth.indexOf(','));
    w.person('fifth');
    stores.forEach(function (one, at) {
      note(one[1].call(credentials, 'write' + one[0] + 'Entry',
        [one[2], rows[at].attributes, rows[at].bound]) === true,
      'fixture: written back');
    });
    note(all(names(last), PERSON, function (one) {
      return same(one, sixth);
    }), '5. a row read before the rename and written after it names who it ' +
      'named', JSON.stringify(names(last)));
    const early = fifth.replace(/^uid=[^,]+/, 'uid=early-' + w.stamp);
    const mine = rows[1];
    credentials.agentStore('writeAgentEntry', [last.kept,
      Object.assign({}, mine.attributes, { stsagentoperator: [early] }),
      mine.bound]);
    const later = w.person('early');
    note(same(later, early) && stewarded(later) === 0 &&
      !same(names(last).operator, later),
    '5. nor is a name nobody had whoever has it later',
    stewarded(later) + ' ' + names(last).operator);

    // Written over LDAP, by DN, and then moved to another container.
    const written = w.person('written');
    const kin = 'cn=' + last.kept + ',ou=agents,' +
      written.split(',').slice(2).join(',');
    const modify = function (operation) {
      return ldap.performOperation('modify', { dn: kin, boundDn: operatorDn,
        channel: 'ldaps', changes: [{ operation: operation, modification: {
          type: 'stsAgentOperator', values: [written] } }] });
    };
    const wrote = [await modify('replace'), await modify('add')];
    const operators = function () {
      return w.agents.list({ agent: last.kept }).agent.operators;
    };
    note(operators().length === 1 && same(operators()[0], written) &&
      stewarded(written) === 1,
    '5. a DN written over LDAP is who has it, and is held once',
    JSON.stringify([operators(), wrote]));
    const shelf = written.replace(/,ou=users,/i, ',ou=groups,');
    await ldap.performOperation('modifyDN', { dn: written,
      boundDn: operatorDn, channel: 'ldaps',
      newRdn: written.split(',')[0],
      newSuperior: shelf.slice(shelf.indexOf(',') + 1), deleteOldRdn: true });
    const back = w.person('written');
    note(!same(operators()[0], back) && stewarded(back) === 0,
      '5. and nobody\'s who has the name after a move to another container',
      JSON.stringify(operators()));

    // --- 6.
    const states = function (at) {
      return w.agents.list({ agent: at.owned }).agent.lifecycle + ' ' +
        w.delegations.read(at.relationship).relationship.status;
    };
    note(states(second) === 'suspended suspended' &&
      states(first) === 'active active',
    '6. what a deleted sponsor sponsored is suspended, and nothing of one ' +
      'who was renamed', states(second) + ', ' + states(first));
    ldap.deletePerson(sixth, { door: 'a re-homing', moved: true });
    note(states(last) === 'active active',
      '6. nor of one who is homed in another cell', states(last));

    // --- 7.
    const homed = w.person('homed');
    const away = setting(homed);
    const entry = JSON.parse(JSON.stringify(
      ldap.locateEntry(homed).stored));
    ldap.deletePerson(homed, { door: 'a re-homing', moved: true });
    note(all(names(away), PERSON, function (one) {
      return !same(one, homed);
    }) && states(away) === 'active active',
    'fixture: this cell does not hold them', states(away));
    // Nobody answers for the agent here, so here it can only be stopped.
    const here = [w.agents.act('suspend', { id: away.owned }, 'agk'),
    w.hosts.update({ administrator: true, name: 'agk', realm: 'example' },
      away.host, { displayName: 'changed' })];
    note(here.every(function (one) {
      return one.ok === true;
    }), 'fixture: and changes what names them', JSON.stringify(here));
    ldap.directoryHooks.applyEntry('default', homed.toLowerCase(), {
      dn: homed, attributes: entry.attributes, createdAt: entry.createdAt,
      modifiedAt: entry.modifiedAt, origin: 'test' });
    note(all(names(away), PERSON, function (one) {
      return same(one, homed);
    }), '7. where they are held, each still names them',
    JSON.stringify(names(away)));
    const absent = homed.replace(/^uid=[^,]+/, 'uid=absent-' + w.stamp);
    const kept = 'cn=' + away.kept + ',ou=agents,' +
      homed.split(',').slice(2).join(',');
    const ldapWrite = async function (operation, shape) {
      try {
        const got = await ldap.performOperation(operation, Object.assign({
          boundDn: operatorDn, channel: 'ldaps' }, shape));
        return JSON.stringify(got);
      } catch (e) {
        return String((e && e.message) || e);
      }
    };
    const made7 = 'cn=00000000-0000-4000-8000-0000000000b7,ou=agents,' +
      homed.split(',').slice(2).join(',');
    const said = [await ldapWrite('modify', { dn: kept, changes: [{
      operation: 'replace', modification: { type: 'stsAgentOperator',
        values: [absent] } }] }),
    await ldapWrite('add', { dn: made7, attributes: [
      { type: 'objectClass', values: ['top', 'stsAgent'] },
      { type: 'cn', values: ['00000000-0000-4000-8000-0000000000b7'] },
      { type: 'owner', values: [absent] }] })];
    note(said.every(function (one) {
      return one.indexOf('name only entries that exist') >= 0;
    }) && same(names(away).operator, homed) && !ldap.locateEntry(made7).stored,
    '7. an LDAP write that names nobody is refused, and stores nothing',
    JSON.stringify(said));
    const refused = w.hosts.update({ administrator: true, name: 'agk',
      realm: 'example' }, away.host, { operators: [absent] });
    note(refused.ok === false && codes.codeOf(refused) === 'STS-AGENT-0872' &&
      same(names(away).hostOperator, homed),
    '7. and so is a host\'s operator', JSON.stringify(refused));
  });
}

module.exports = {
  name: 'agent_party_moves',
  describe: 'What names a person or a group among the agents follows a ' +
            'rename and is nobody\'s after a delete (#3028)',
  run: kit.child(main, 'agent-party-moves', 40)
};
