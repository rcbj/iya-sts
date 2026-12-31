// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_delegation_authority.js
//
// ===========================================================================
// A DELEGATION IS FOUND IN EVERY PROCESS AND REALM, AND CARRIES NO MORE THAN
// ITS DELEGATOR HOLDS NOW (#3028).
//
// The directory, the roles, the applications and the register are the real
// modules. ANOTHER PROCESS is `ldap.directoryHooks.applyEntry()` and
// `removeEntry()`, which is how a row another process committed reaches this
// one: the register's own write path is not used, so an index only that path
// feeds would miss it. Two requests of one process are two engines over the
// one directory.
//
//  1. A grant, a revoke and a delete another process made are seen at once,
//     after the index has been used. A register that threw is a refusal.
//  2. A realm finds its own relationships and no other realm's.
//  3. Two processes granted one ordered pair: both see one of them, the
//     other is not live, and revoking either ends both.
//  4. A revoke ends a child another process granted.
//  5. A revoke that raced a suspend stands, whichever was committed first.
//  6. A stored child that no longer fits its parent is refused at the next
//     exchange (`live()`, the register every issuance asks), and a call made
//     on the child still passes: a call decides the delegation it is made on
//     and asks of its parent only whether it is live (rcbj, 2026-12-30,
//     #3689). An agent twice on the chain, or one with no parent, is
//     refused at both.
//  7. The longest chain works, one more hop does not, and none of it lists
//     the register.
//  8. A role-gated scope: refused at the grant without the role, whatever
//     heldScopes says; once the role is gone, refused at the next exchange
//     for the child as well, and at a call made on the person's own
//     delegation, while a call made on the child still passes (#3689); back
//     with the role. The stored row does not change.
//  9. A person who is missing or disabled, a group, an application, a
//     protected scope, and an undeclared scope in product mode.
// 10. The tool policy, GNAP and AuthZEN's lookup use what is held now.
// 11. A revoke and a suspend tell the barrier token requests wait on.
// 12. An audience and a resource: refused at the grant without a role the
//     application behind them requires, allowed with one, narrowed and then
//     refused at the next exchange, for the child as well, once the role is
//     gone; a call made on the child still passes (#3689). An
//     application as delegator is asked the same, and a group holds none. One
//     nobody registered is held in development and not in product. A store
//     that cannot be read refuses.
// 13. A refresh is refused once it carries what the delegator has lost. A
//     renewal is an issuance, and decides the whole chain.
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read,o=read,run=read';

const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const realms = require('../common/realms');
const mode = require('../common/mode');
const applications = require('../common/applications');
const adminActions = require('../admin-core/admin_actions');
const credentials = require('../common/credentials');
const delegations = require('../common/agent_delegations');
const verdicts = require('../xacml/agent_verdicts');
const question = require('../common/agent_question');
const xacmlStore = require('../xacml/xacml_store');
const RevokingWrites = require('../common/revoking_writes');
const merge = require('../persistence/directory_merge');
const errorCodes = require('../common/error_codes');
const roles = require('../common/roles');
const AgentRenewal = require('../oauth-oidc/agent_renewal');
// The issuance gate's decider, as a running service has it.
require('../xacml/xacml_role_pep');

const log = require('bunyan').createLogger({
  name: 'agent_delegation_authority',
  level: process.env.LOG_LEVEL || 'info'
});

const FUTURE = '2099-01-01T00:00:00Z';
const RUN = nodeCrypto.randomBytes(4).toString('hex');
const API = 'https://ada-' + RUN + '.example/';
const PAY = API + 'pay';
const VIEW = API + 'view';
const ROLE = 'ada-payers-' + RUN;
const RESOURCE = 'ada-api-' + RUN;
const CLIENT = 'ada-client-' + RUN;
const DEPTH_MAX = 64;
// Two applications with an audience: one its users need a role for, and one
// anybody may use.
const STAFF = 'ada-staff-' + RUN;
const GATED_AUD = 'https://gated-' + RUN + '.example/api';
const OPEN_AUD = 'https://open-' + RUN + '.example/api';
const GATED_APP = 'ada-gated-' + RUN;
const OPEN_APP = 'ada-open-' + RUN;

const DIRECTION = 'STS-AGENT-0072';
const WIDEN = 'STS-AGENT-0073';
const DEPTH = 'STS-AGENT-0074';
const CYCLE = 'STS-AGENT-0075';
const NAMED = 'STS-AGENT-0076';
const EXPIRED = 'STS-AGENT-0077';
const HELD = 'STS-AGENT-0079';
const UNREADABLE = 'STS-AGENT-0330';
const STANDING = 'STS-AGENT-0331';
const TARGET = 'STS-AGENT-0416';
const RENEWAL = 'STS-AGENT-0352';

function agent() {
  log.debug('Entering agent().');
  log.debug('Leaving agent().');
  return 'urn:uuid:' + nodeCrypto.randomUUID();
}

function person(tag) {
  log.debug('Entering person().');
  const name = 'ada-' + tag + '-' + RUN;
  const made = ldap.createUser(name, { invent: false, attributes: {
    givenName: 'Ada', sn: tag, cn: 'Ada ' + tag,
    mail: name + '@example.test' } });
  log.debug('Leaving person().');
  return { name: name, dn: made && made.dn ? made.dn : '' };
}

function codeOf(result) {
  log.debug('Entering codeOf().');
  log.debug('Leaving codeOf().');
  return result && result.ok === false ? errorCodes.codeOf(result) : '';
}

function refused(t, result, code, what) {
  log.debug('Entering refused().');
  t.check(codeOf(result) === code, what + ' (' + code + ')',
    codeOf(result) + ' ' + JSON.stringify(result));
  log.debug('Leaving refused().');
}

function grant(from, to, sponsor, extra) {
  log.debug('Entering grant().');
  const made = delegations.grant(Object.assign({
    delegator: from, delegate: to, sponsor: sponsor,
    operations: ['read'],
    scopes: ['openid'], expiresAt: FUTURE
  }, extra || {}));
  log.debug('Leaving grant().');
  return made;
}

function idOf(made) {
  log.debug('Entering idOf().');
  log.debug('Leaving idOf().');
  return made && made.ok === true ? made.relationship.id : '';
}

// The row as another process would commit it: this one's copy of `id`,
// under `as`, with `change` made to it.
function elsewhere(id, change, as) {
  log.debug('Entering elsewhere().');
  const entry = credentials.delegationStore('readDelegationEntry', [id]);
  const attributes = {};
  Object.keys(entry.attributes).forEach(function (name) {
    // As the entry holds it: a DN is stored with whose it was.
    attributes[name] = entry.attributes[name].map(function (value) {
      return entry.bound[String(value).toLowerCase()] || value;
    });
  });
  let dn = entry.dn;
  if (as) {
    dn = dn.replace(id, as);
    attributes.cn = [as];
    attributes.entryuuid = [nodeCrypto.randomUUID()];
  }
  Object.keys(change || {}).forEach(function (name) {
    if (change[name].length) {
      attributes[name] = change[name];
    } else {
      delete attributes[name];
    }
  });
  ldap.directoryHooks.applyEntry(realms.currentId(), dn.toLowerCase(), {
    dn: dn, attributes: attributes, createdAt: '20260101000000Z',
    modifiedAt: '20260101000000Z', origin: 'delegation' });
  log.debug('Leaving elsewhere().');
  return as || id;
}

function gone(id) {
  log.debug('Entering gone().');
  const entry = credentials.delegationStore('readDelegationEntry', [id]);
  ldap.directoryHooks.removeEntry(realms.currentId(),
    entry.dn.toLowerCase());
  log.debug('Leaving gone().');
}

function statusOf(id) {
  log.debug('Entering statusOf().');
  const row = delegations.read(id);
  log.debug('Leaving statusOf().');
  return row.ok ? row.relationship.status : 'missing';
}

function processes(t, who) {
  log.debug('Entering processes().');
  t.log.info('=== 1. what another process wrote ===');
  const one = agent();
  const two = agent();
  const first = grant(who.dn, one, who.dn);
  t.check(first.ok && delegations.live(who.dn, one).ok &&
    !delegations.live(who.dn, two).ok, 'fixture: the index has been used',
    JSON.stringify(first));
  const theirs = elsewhere(idOf(first),
    { stsdelegationdelegate: [two] }, nodeCrypto.randomUUID());
  const seen = delegations.live(who.dn, two);
  t.check(seen.ok && seen.relationship.id === theirs,
    '1. a grant another process stored is found', JSON.stringify(seen));
  t.check(delegations.delegatorsOf(two).relationships.length === 1 &&
    delegations.sponsoredBy(who.dn).relationships.some(function (row) {
      return row.id === theirs;
    }), '1. by its delegate and by its sponsor');
  refused(t, grant(who.dn, two, who.dn), DIRECTION,
    '1. and granting that pair again is refused');
  const second = new delegations.AgentDelegations();
  elsewhere(theirs, { stsdelegationstatus: ['revoked'] });
  refused(t, delegations.live(who.dn, two), EXPIRED,
    '1. its revocation there is effective here');
  refused(t, second.live(who.dn, two), EXPIRED,
    '1. and for a second engine over the same directory');
  gone(idOf(first));
  refused(t, delegations.live(who.dn, one), DIRECTION,
    '1. a relationship deleted there is gone here');
  // A register that cannot be read.
  const real = credentials.directoryInstalled().findDelegationEntries;
  const target = grant(who.dn, one, who.dn);
  credentials.directoryInstalled().findDelegationEntries = function () {
    throw new Error('the directory is down');
  };
  let threw = false;
  let answers = [];
  try {
    answers = [delegations.live(who.dn, one),
      grant(who.dn, agent(), who.dn), delegations.delegatorsOf(one)];
    delegations.revoke(idOf(target));
  } catch (e) {
    log.debug('Caught in processes(): ' + ((e && e.message) || e));
    threw = true;
  } finally {
    credentials.directoryInstalled().findDelegationEntries = real;
  }
  t.check(answers.length === 3 && answers.every(function (one) {
    return codeOf(one) === UNREADABLE;
  }), '1. a register that cannot be read refuses a use, a grant and a ' +
    'listing (' + UNREADABLE + ')', JSON.stringify(answers.map(codeOf)));
  t.check(threw, '1. and a revoke that could not be carried out throws');
  log.debug('Leaving processes().');
}

function twoRealms(t, who) {
  log.debug('Entering twoRealms().');
  t.log.info('=== 2. two realms ===');
  const id = 'ada' + RUN;
  const made = realms.create({ id: id, name: id, domain: id + '.example' });
  const realm = realms.get(id);
  t.check(!!made && !!realm, 'fixture: a realm', JSON.stringify(made));
  const shared = agent();
  const here = grant(who.dn, shared, who.dn);
  const there = realms.run(realm, function () {
    const local = person('there');
    const before = delegations.delegatorsOf(shared);
    const row = grant(local.dn, shared, local.dn);
    return { dn: local.dn, before: before.relationships.length, row: row,
      live: delegations.live(local.dn, shared),
      foreign: delegations.live(who.dn, shared),
      stranger: grant(who.dn, agent(), local.dn),
      revoke: delegations.revoke(idOf(here)),
      after: delegations.delegatorsOf(shared).relationships.length };
  });
  t.check(here.ok && there.row.ok && there.live.ok,
    '2. each realm finds its own', JSON.stringify([here, there]));
  t.check(there.before === 0 && there.after === 1 &&
    delegations.delegatorsOf(shared).relationships.length === 1,
    '2. and only its own', JSON.stringify(there));
  refused(t, there.foreign, DIRECTION,
    '2. the other realm\'s relationship is not usable');
  refused(t, there.revoke, DIRECTION, '2. nor revocable');
  refused(t, there.stranger, STANDING,
    '2. a person of another realm does not delegate in this one');
  t.check(delegations.live(who.dn, shared).ok &&
    statusOf(idOf(here)) === 'active',
    '2. and the first realm\'s is untouched');
  refused(t, delegations.live(there.dn, shared), DIRECTION,
    '2. the default realm does not see the realm\'s');
  realms.remove(id);
  log.debug('Leaving twoRealms().');
}

function samePair(t, who) {
  log.debug('Entering samePair().');
  t.log.info('=== 3. one pair granted twice at once ===');
  ['first', 'second'].forEach(function (which) {
    const to = agent();
    const mine = idOf(grant(who.dn, to, who.dn));
    const theirs = elsewhere(mine, {}, nodeCrypto.randomUUID());
    const ids = [mine, theirs].sort();
    const live = delegations.live(who.dn, to);
    t.check(live.ok && live.relationship.id === ids[0],
      '3. every process picks the same one', JSON.stringify(live));
    refused(t, delegations.liveById(ids[1]), DIRECTION,
      '3. the other is not live');
    delegations.revoke(which === 'first' ? ids[0] : ids[1]);
    refused(t, delegations.live(who.dn, to), EXPIRED,
      '3. revoking the ' + which + ' leaves nothing to use');
    t.equal(ids.map(statusOf).join(), 'revoked,revoked',
      '3. both are stored revoked');
    t.check(grant(who.dn, to, who.dn).ok,
      '3. and the pair can be granted again');
  });
  log.debug('Leaving samePair().');
}

function family(who, extra) {
  log.debug('Entering family().');
  const a = agent();
  const b = agent();
  const parent = grant(who.dn, a, who.dn, Object.assign({
    depth: 2, delegates: [b] }, extra || {}));
  const child = grant(a, b, who.dn, { parent: idOf(parent),
    scopes: (extra || {}).scopes || ['openid'],
    operations: (extra || {}).operations || ['read'] });
  log.debug('Leaving family().');
  return { a: a, b: b, parent: idOf(parent), child: idOf(child),
           made: [parent, child] };
}

function cascade(t, who) {
  log.debug('Entering cascade().');
  t.log.info('=== 4. a child granted elsewhere ===');
  const c = agent();
  const kin = family(who);
  delegations.live(kin.a, kin.b);
  elsewhere(kin.parent, { stsdelegationdownstream: [kin.b, c] });
  const theirs = elsewhere(kin.child,
    { stsdelegationdelegate: [c] }, nodeCrypto.randomUUID());
  t.check(delegations.live(kin.a, c).ok, 'fixture: the other child is live',
    JSON.stringify(delegations.live(kin.a, c)));
  delegations.revoke(kin.parent);
  t.equal([kin.child, theirs].map(statusOf).join(), 'revoked,revoked',
    '4. revoking the parent stores both children revoked');
  refused(t, delegations.live(kin.a, c), EXPIRED,
    '4. and the one granted elsewhere is refused');
  // A child committed after the revoke that did not see it.
  const late = elsewhere(theirs, { stsdelegationstatus: ['active'],
    stsdelegationdelegate: [kin.b] }, nodeCrypto.randomUUID());
  refused(t, delegations.liveById(late), EXPIRED,
    '4. a child granted while its parent was revoked is refused');
  log.debug('Leaving cascade().');
}

function races(t) {
  log.debug('Entering races().');
  t.log.info('=== 5. a revoke against a suspend or a resume ===');
  const row = function (status) {
    return { dn: 'cn=x,ou=delegations,dc=t', attributes: {
      cn: ['x'], entryuuid: ['u'], stsdelegationstatus: [status],
      stsdelegationhistory: ['["' + status + '"]'] } };
  };
  [['active', 'suspended'], ['suspended', 'active']].forEach(
    function (pair) {
      [[pair[1], 'revoked'], ['revoked', pair[1]]].forEach(function (two) {
        const out = merge.mergeEntry(row(pair[0]), row(two[0]),
          row(two[1])).entry.attributes;
        t.check(out.stsdelegationstatus[0] === 'revoked' &&
          out.stsdelegationhistory[0] === '["revoked"]',
          '5. from ' + pair[0] + ': ' + two[0] + ' over a stored ' +
            two[1] + ' is revoked', JSON.stringify(out));
      });
    });
  const kept = merge.mergeEntry(row('active'), row('suspended'),
    row('active')).entry.attributes;
  t.equal(kept.stsdelegationstatus[0], 'suspended',
    '5. with no race the suspend stands');
  log.debug('Leaving races().');
}

// What a call made on the delegation `id` says of some questions: the
// chain as a runtime door gathers it (`leafOnly`, #3689), asked as
// AuthZEN's unnamed question is. Null is a pass; otherwise the reason.
function atCall(id, questions) {
  log.debug('Entering atCall().');
  const got = verdicts.ask({ action: verdicts.ACTION.STAND,
    about: question.gather({ relationshipId: id, only: 'chain',
                             leafOnly: true }),
    questions: questions || [{ operation: 'o' }] });
  const out = got.ok && !got.dropped.length ? null
    : String((got.refused || got.dropped[0]).reason);
  log.debug('Leaving atCall().');
  return out;
}

function outgrown(t, who) {
  log.debug('Entering outgrown().');
  t.log.info('=== 6. a stored child outside its parent ===');
  const AUD = 'https://aud.example';
  [['a scope', WIDEN, { stsdelegationscope: ['email'] }, {}],
    ['an audience', WIDEN, { stsdelegationaudience: [] }, {}],
    ['a resource', WIDEN, { stsdelegationresource: ['other'] }, {}],
    ['an operation', WIDEN, { stsdelegationoperation: ['other'] }, {}],
    ['its approval', WIDEN, { stsdelegationapproval: ['webauthn'] }, {}],
    ['its expiry', WIDEN,
      { stsdelegationexpiresat: ['2098-01-01T00:00:00Z'] }, {}],
    ['its start', WIDEN,
      { stsdelegationnotbefore: ['2020-01-01T00:00:00Z'] }, {}],
    ['its downstream list', WIDEN, {},
      { stsdelegationdownstream: [agent()] }],
    ['its depth', DEPTH, { stsdelegationdepth: ['1'] }, {}],
    ['the delegates it named', NAMED,
      { stsdelegationdownstream: [agent()] }, {}]
  ].forEach(function (one) {
    const kin = family(who, { audiences: [AUD], resources: ['r'],
      operations: ['o'], scopes: ['openid', 'email'] });
    t.check(delegations.live(kin.a, kin.b).ok, 'fixture: a live child',
      JSON.stringify(kin.made));
    elsewhere(kin.parent, one[2]);
    if (Object.keys(one[3]).length) {
      elsewhere(kin.child, one[3]);
    }
    refused(t, delegations.live(kin.a, kin.b), one[1],
      '6. the parent narrowed ' + one[0] + ': the next exchange is refused');
    const call = atCall(kin.child);
    t.check(call === null, '6. the parent narrowed ' + one[0] +
      ': a call made on the child still passes', String(call));
  });
  const looped = family(who);
  elsewhere(looped.child, { stsdelegationdelegate: [looped.a] });
  elsewhere(looped.parent, { stsdelegationdownstream: [looped.a] });
  refused(t, delegations.liveById(looped.child), CYCLE,
    '6. an agent twice on the chain');
  t.equal(atCall(looped.child), 'cycle', '6. and a call made on it too');
  const rootless = family(who);
  elsewhere(rootless.child, { stsdelegationparent: [] });
  refused(t, delegations.live(rootless.a, rootless.b), DIRECTION,
    '6. an agent with no parent delegation');
  t.equal(atCall(rootless.child), 'direction',
    '6. and a call made on it too');
  log.debug('Leaving outgrown().');
}

function longest(t, who) {
  log.debug('Entering longest().');
  t.log.info('=== 7. the longest chain ===');
  const hooks = credentials.directoryInstalled();
  const real = hooks.listDelegationEntries;
  let lists = 0;
  hooks.listDelegationEntries = function () {
    lists += 1;
    return real();
  };
  const chain = [];
  for (let i = 0; i <= DEPTH_MAX; i++) {
    chain.push(agent());
  }
  let from = who.dn;
  let parent = '';
  let all = true;
  let last = null;
  let deeper = null;
  try {
    refused(t, grant(who.dn, agent(), who.dn, { depth: DEPTH_MAX + 1 }),
      DEPTH, '7. a deeper relationship is not granted');
    for (let i = 0; i < DEPTH_MAX; i++) {
      const made = grant(from, chain[i], who.dn, Object.assign({
        depth: DEPTH_MAX - i, delegates: chain.slice(i + 1)
      }, parent ? { parent: parent } : {}));
      all = all && made.ok === true;
      from = chain[i];
      parent = idOf(made);
    }
    last = delegations.live(chain[DEPTH_MAX - 2], chain[DEPTH_MAX - 1]);
    deeper = grant(from, chain[DEPTH_MAX], who.dn, { parent: parent });
  } finally {
    hooks.listDelegationEntries = real;
  }
  t.check(all && last.ok === true,
    '7. a chain of ' + DEPTH_MAX + ' is granted and used',
    JSON.stringify(last));
  refused(t, deeper, DEPTH, '7. the next hop is refused');
  t.equal(lists, 0, '7. and the register was never listed');
  log.debug('Leaving longest().');
}

function action(body) {
  log.debug('Entering action(). ' + body.action);
  log.debug('Leaving action().');
  return adminActions.rolesAction(body, { actor: 'test', via: 'test' });
}

function member(who, on, role, kind) {
  log.debug('Entering member().');
  const done = action({ action: on ? 'add-member' : 'remove-member',
    role: role || ROLE, kind: kind || 'user', member: who.name });
  log.debug('Leaving member().');
  return done.ok === true;
}

function permissions(t) {
  log.debug('Entering permissions().');
  const set = [
    applications.createApplication({ identifier: RESOURCE,
      protocols: ['oauth2'], fields: {
        oauthPermissionBaseUri: API,
        oauthPermission: ['pay|Pay', 'view|View'] } }),
    applications.createApplication({ identifier: CLIENT,
      protocols: ['oauth2'], fields: {
        oauthClientId: CLIENT, oauthAllowedScope: ['email', PAY] } }),
    applications.updateApplication(RESOURCE, { mode: 'add',
      attribute: 'oauthRoleGatedPermission', value: 'pay' })
  ];
  set.push(action({ action: 'create-role', role: ROLE }));
  set.push(action({ action: 'add-permission', role: ROLE,
    permission: PAY }));
  t.check(set.every(function (one) {
    return one.ok === true;
  }), 'fixture: a role-gated permission, one that is not, and a client',
  JSON.stringify(set));
  log.debug('Leaving permissions().');
}

function judged(kin) {
  log.debug('Entering judged().');
  const got = verdicts.ask({ action: verdicts.ACTION.STAND,
    about: question.gather({ relationshipId: kin.parent, only: 'chain',
                             leafOnly: true }),
    questions: [{ operation: PAY, resource: 'ledger' }] });
  const answer = got.ok ? null : got.refused;
  log.debug('Leaving judged().');
  return answer;
}

function roleLost(t) {
  log.debug('Entering roleLost().');
  t.log.info('=== 8. a scope a role authorizes ===');
  const who = person('payer');
  const extra = { scopes: [PAY, VIEW], operations: [PAY, 'run'],
    resources: ['ledger'],
    heldScopes: [PAY, VIEW] };
  refused(t, grant(who.dn, agent(), who.dn, extra), HELD,
    '8. without the role the grant is refused, whatever heldScopes says');
  refused(t, grant(who.dn, agent(), who.dn,
    { scopes: [VIEW], operations: [PAY] }), HELD,
    '8. and so is that permission as an operation');
  t.check(member(who, true), 'fixture: the person has the role');
  refused(t, grant(who.dn, agent(), who.dn,
    { scopes: [PAY, VIEW], heldScopes: [VIEW] }), HELD,
    '8. heldScopes still takes away');
  const kin = family(who, extra);
  const only = family(who, { scopes: [PAY] });
  const full = delegations.live(kin.a, kin.b);
  t.check(full.ok && full.relationship.scopes.join() === [PAY, VIEW].join(),
    '8. with the role the child carries both', JSON.stringify(kin.made));
  t.check(judged(kin) === null,
    '10. the agent decision allows the operation while it is held',
    JSON.stringify(judged(kin)));
  t.check(member(who, false), 'fixture: the role is taken away');
  const parent = delegations.live(who.dn, kin.a);
  const child = delegations.live(kin.a, kin.b);
  t.check(parent.ok && parent.relationship.scopes.join() === VIEW &&
    parent.relationship.operations.join() === 'run',
    '8. the relationship carries what is still held',
    JSON.stringify(parent));
  t.check(child.ok && child.relationship.scopes.join() === VIEW,
    '8. and so does the child', JSON.stringify(child));
  refused(t, delegations.live(who.dn, only.a), HELD,
    '8. one with nothing left is refused');
  refused(t, delegations.live(only.a, only.b), HELD,
    '8. and its child, at the next exchange');
  const pay = [{ scope: PAY }];
  t.check(atCall(kin.parent, pay) !== null,
    '8. a call made on the person\'s own delegation is refused the scope',
    String(atCall(kin.parent, pay)));
  t.check(atCall(kin.child, pay) === null,
    '8. a call made on the child still has it until the next exchange',
    String(atCall(kin.child, pay)));
  t.check(atCall(only.child, pay) === null,
    '8. and so does the child of one with nothing left',
    String(atCall(only.child, pay)));
  t.check(!delegations.use(who.dn, kin.a,
    { scopes: [PAY], heldScopes: [PAY] }).ok,
    '8. a caller that says it is held does not bring it back');
  refused(t, grant(kin.a, kin.b, who.dn, { parent: kin.parent,
    operations: ['run'], scopes: [PAY] }), HELD, '8. nor does a new child of that parent');
  t.equal(delegations.read(kin.parent).relationship.scopes.join(),
    [PAY, VIEW].join(), '8. the stored row is as it was granted');
  t.log.info('=== 10. what the other doors use ===');
  t.check(!!judged(kin),
    '10. and denies it once it is not', JSON.stringify(judged(kin)));
  const gnap = require('../gnap/gnap_grants');
  const grants = new gnap.GnapGrants(gnap.GnapGrants.defaultDeps());
  const derived = grants.relationshipFor(kin.a, '',
    { username: who.name });
  t.check(!!derived && derived.scopes.join() === VIEW,
    '10. GNAP derives from what is held', JSON.stringify(derived));
  const asked = delegations.liveById(kin.parent);
  t.check(asked.ok && asked.relationship.operations.join() === 'run',
    '10. AuthZEN decides on what is held', JSON.stringify(asked));
  t.check(member(who, true) && delegations.live(only.a, only.b).ok,
    '8. the role back, the scope is back');
  gnapRights(t);
  log.debug('Leaving roleLost().');
}

// A GNAP right names a permission by its bare name at the API that defines
// it, and the delegation has the identifier. Nothing else is that action.
function gnapRights(t) {
  log.debug('Entering gnapRights().');
  t.log.info('=== 10. a permission as a GNAP action ===');
  const gnap = require('../gnap/gnap_grants');
  const grants = new gnap.GnapGrants(gnap.GnapGrants.defaultDeps());
  const right = function (actions, locations) {
    return { type: 'api', actions: actions, locations: locations };
  };
  const other = 'https://elsewhere-' + RUN + '.example/';
  t.equal(JSON.stringify(AgentRenewal.rights([right(['pay', 'view'],
    [API])])), JSON.stringify({ scopes: [PAY, VIEW],
    actions: [PAY, VIEW], targets: [API] }),
  '10. a right\'s actions are the permissions of the API it is at');
  t.equal(AgentRenewal.rights([right(['pay'], [API, other])]).scopes.join(),
    [PAY, 'pay'].join(), '10. and at another API the action is itself, ' +
    'which has to be delegated too');
  const kept = function (access, scopes, at) {
    return JSON.stringify(grants.accessWithin([access],
      { scopes: scopes, targets: at }));
  };
  t.equal(kept(right(['pay', 'view'], [API]), [VIEW], [API]),
    JSON.stringify([right(['view'], [API])]),
    '10. a right keeps the actions whose permissions are delegated');
  t.equal(kept({ type: 'api', locations: [API] }, [VIEW], [API]),
    JSON.stringify([{ type: 'api', locations: [API], actions: ['view'] }]),
    '10. one that names no action has their bare names');
  t.equal(kept(right(['view'], [other]), [VIEW], [other]), '[]',
    '10. a permission is no action of another API\'s');
  t.equal(kept(right(['view'], [API]), ['view'], [API]), '[]',
    '10. nor is a scope of the same name the permission');
  // What an operation may do alone is said of its name.
  const rights = AgentRenewal.rights([right(['pay'], [API])]);
  const issuance = require('../common/agent_issuance');
  const ask = verdicts.ask;
  const acts = [];
  verdicts.ask = function (asked) {
    asked.questions.forEach(function (one) {
      if (one.scope !== undefined) {
        acts.push(one.scope + '=' + one.acts);
      }
    });
    return ask(asked);
  };
  try {
    issuance.wouldIssue({ agentId: agent(), relationshipId: 'none',
      scopes: rights.scopes, actions: rights.actions,
      targets: rights.targets, door: 'gnap', grant: 'gnap' });
    AgentRenewal.refusal({ relationshipId: 'none', renews: rights }, []);
  } finally {
    verdicts.ask = ask;
  }
  t.equal(acts.join(), [PAY + '=pay', PAY + '=pay'].join(),
    '10. the class of an action that is a permission is that of its name, ' +
    'at issue and at renewal');
  log.debug('Leaving gnapRights().');
}

function kinds(t, who) {
  log.debug('Entering kinds().');
  t.log.info('=== 9. each kind of delegator ===');
  const base = who.dn.split(',').slice(1).join(',');
  refused(t, grant('uid=nobody-' + RUN + ',' + base, agent(), who.dn),
    STANDING, '9. a person who is not in the directory');
  const leaver = person('leaver');
  const to = agent();
  t.check(grant(leaver.dn, to, who.dn, { scopes: [] }).ok &&
    delegations.live(leaver.dn, to).ok, 'fixture: a person delegates');
  credentials.setAccountDisabled(leaver.name, true);
  refused(t, delegations.live(leaver.dn, to), STANDING,
    '9. a disabled person\'s delegation is refused at use');
  refused(t, grant(leaver.dn, agent(), who.dn), STANDING,
    '9. and a disabled person grants nothing');
  refused(t, grant(who.dn, agent(), who.dn,
    { scopes: ['scim:write'] }), HELD,
    '9. a protected scope no role authorizes is not a person\'s');
  t.check(grant(who.dn, agent(), who.dn, { scopes: ['made.up'] }).ok,
    '9. development grants a scope nobody defines');
  const undeclared = mode.grantsUndeclaredScopes;
  mode.grantsUndeclaredScopes = function () {
    return false;
  };
  try {
    refused(t, grant(who.dn, agent(), who.dn, { scopes: ['made.up'] }),
      'STS-AGENT-0740', '9. and product does not, and says why');
    refused(t, grant(who.dn, agent(), who.dn, { scopes: ['scim:write'] }),
      HELD, '9. which is not said of a scope that is declared');
    t.check(grant(who.dn, agent(), who.dn, { scopes: [VIEW] }).ok,
      '9. where a permission an application defines is still held');
  } finally {
    mode.grantsUndeclaredScopes = undeclared;
  }
  const group = 'ada-group-' + RUN;
  ldap.createGroup(group, { members: [] });
  const groupDn = 'cn=' + group + ',ou=groups,' +
    base.split(',').slice(1).join(',');
  refused(t, grant(groupDn, agent(), who.dn), HELD,
    '9. a group holds no scope');
  t.check(grant(groupDn, agent(), who.dn, { scopes: [] }).ok,
    '9. and may delegate without one');
  const appDn = credentials.directoryInstalled().applicationDnOf(CLIENT);
  t.check(grant(appDn, agent(), who.dn, { scopes: ['email'] }).ok,
    '9. an application holds a scope it declares',
    JSON.stringify(grant(appDn, agent(), who.dn, { scopes: ['email'] })));
  refused(t, grant(appDn, agent(), who.dn, { scopes: ['scim:write'] }),
    HELD, '9. and not one it does not');
  refused(t, grant(appDn, agent(), who.dn, { scopes: [PAY] }), HELD,
    '9. nor a permission its roles do not authorize');
  log.debug('Leaving kinds().');
}

function held(from, to) {
  log.debug('Entering held().');
  const live = delegations.live(from, to);
  log.debug('Leaving held().');
  return live.ok ? live.relationship.audiences.join() + ' / ' +
    live.relationship.resources.join() : codeOf(live);
}

function apis(t) {
  log.debug('Entering apis().');
  const set = [
    applications.createApplication({ identifier: GATED_APP,
      protocols: ['oauth2'], fields: { oauthAudience: [GATED_AUD] } }),
    applications.createApplication({ identifier: OPEN_APP,
      protocols: ['oauth2'], fields: { oauthAudience: [OPEN_AUD] } }),
    action({ action: 'create-role', role: STAFF }),
    applications.updateApplication(GATED_APP, { mode: 'add',
      attribute: 'appRequiredRole', value: STAFF })
  ];
  t.check(set.every(function (one) {
    return one.ok === true;
  }), 'fixture: an application that requires a role, and one that does not',
  JSON.stringify(set));
  log.debug('Leaving apis().');
}

function targets(t) {
  log.debug('Entering targets().');
  t.log.info('=== 12. an audience and a resource ===');
  apis(t);
  const who = person('caller');
  const both = { audiences: [GATED_AUD, OPEN_AUD],
    resources: [GATED_AUD, OPEN_AUD, 'ledger'] };
  refused(t, grant(who.dn, agent(), who.dn, { audiences: [GATED_AUD] }),
    TARGET, '12. an audience whose role the delegator lacks');
  refused(t, grant(who.dn, agent(), who.dn, { resources: [GATED_AUD] }),
    TARGET, '12. the same as a resource');
  refused(t, grant(who.dn, agent(), who.dn, { audiences: [GATED_APP] }),
    TARGET, '12. or named by its identifier');
  // Each list alone, so that neither check stands in for the other.
  refused(t, grant(who.dn, agent(), who.dn, { audiences: both.audiences }),
    TARGET, '12. or beside an audience the delegator may use');
  refused(t, grant(who.dn, agent(), who.dn, { resources: both.resources }),
    TARGET, '12. and a resource beside others they may use');
  t.check(grant(who.dn, agent(), who.dn, { audiences: [OPEN_AUD] }).ok,
    '12. an application that requires no role is anybody\'s');
  t.check(member(who, true, STAFF), 'fixture: the role is given');
  const kin = family(who, both);
  t.equal(kin.made.map(function (one) {
    return one.ok;
  }).join(), 'true,true', '12. with the role both are granted');
  // family() gives a child no target, so this one is granted here.
  const b = agent();
  const a = agent();
  const top = grant(who.dn, a, who.dn, Object.assign({ depth: 2,
    delegates: [b] }, both));
  const child = grant(a, b, who.dn, Object.assign({ parent: idOf(top) },
    both));
  const lone = agent();
  grant(who.dn, lone, who.dn, { audiences: [GATED_AUD] });
  const whole = both.audiences.join() + ' / ' + both.resources.join();
  t.equal(held(who.dn, a), whole, '12. the delegation carries them');
  t.equal(held(a, b), whole, '12. and so does its child',
    JSON.stringify(child));
  t.equal(held(who.dn, lone), GATED_AUD + ' / ',
    '12. and one with that audience alone');
  renewed(t, idOf(top), a, null);
  const rolesOf = roles.rolesOf;
  roles.rolesOf = function () {
    throw new Error('the roles are down');
  };
  try {
    t.equal(held(who.dn, a), STANDING,
      '12. roles that cannot be read refuse the use');
  } finally {
    roles.rolesOf = rolesOf;
  }
  const requires = applications.requiredRolesOf;
  applications.requiredRolesOf = function () {
    throw new Error('the applications are down');
  };
  try {
    t.equal(held(who.dn, a), STANDING,
      '12. and so do applications that cannot be read');
  } finally {
    applications.requiredRolesOf = requires;
  }
  t.check(member(who, false, STAFF), 'fixture: the role is taken away');
  const left = OPEN_AUD + ' / ' + OPEN_AUD + ',ledger';
  t.equal(held(who.dn, a), left,
    '12. without the role the delegation carries the rest');
  t.equal(held(a, b), left, '12. and so does its child, at the next ' +
    'exchange');
  const gated = [{ target: GATED_AUD }];
  t.check(atCall(idOf(top), gated) !== null,
    '12. a call made on the person\'s own delegation is refused the audience',
    String(atCall(idOf(top), gated)));
  t.check(atCall(idOf(child), gated) === null,
    '12. a call made on the child still has it until the next exchange',
    String(atCall(idOf(child), gated)));
  t.equal(held(who.dn, lone), TARGET, '12. nothing left is refused');
  refused(t, grant(a, b, who.dn, { parent: idOf(top),
    audiences: [GATED_AUD] }), TARGET, '12. nor may a new child have it');
  renewed(t, idOf(top), a, RENEWAL);
  t.check(member(who, true, STAFF) && held(who.dn, lone) === GATED_AUD +
    ' / ', '12. the role back, the audience is back');
  otherKinds(t, who);
  log.debug('Leaving targets().');
}

// The refresh grant's question of a token issued on `id`.
function renewed(t, id, delegate, code) {
  log.debug('Entering renewed().');
  const ask = function (targetsNow) {
    const out = AgentRenewal.refusal({ relationshipId: id, agentId: delegate,
      renews: { scopes: [], targets: targetsNow } }, ['none']);
    return out ? out.code : null;
  };
  // Neither agent is registered, so a renewal that gets past the lists is
  // refused by the agent register instead. That is the baseline.
  const base = ask([OPEN_AUD]);
  t.check(base !== RENEWAL, 'fixture: a renewal reaches the next check',
    String(base));
  t.equal(ask([GATED_AUD]), code || base, code ?
    '13. a refresh that carries the lost audience is refused' :
    '13. a refresh is judged further while the audience is held');
  log.debug('Leaving renewed().');
}

function otherKinds(t, who) {
  log.debug('Entering otherKinds().');
  const appDn = credentials.directoryInstalled().applicationDnOf(CLIENT);
  const asApp = { scopes: ['email'], audiences: [GATED_AUD] };
  refused(t, grant(appDn, agent(), who.dn, asApp), TARGET,
    '12. an application without the role');
  t.check(member({ name: CLIENT }, true, STAFF, 'application') &&
    grant(appDn, agent(), who.dn, asApp).ok,
    '12. and with it');
  const groupDn = 'cn=ada-group-' + RUN + ',ou=groups,' +
    who.dn.split(',').slice(2).join(',');
  refused(t, grant(groupDn, agent(), who.dn, { scopes: [],
    audiences: [OPEN_AUD] }), TARGET, '12. a group holds no audience');
  const unknown = 'https://nobody-' + RUN + '.example';
  t.check(grant(who.dn, agent(), who.dn, { audiences: [unknown],
    resources: [unknown] }).ok,
    '12. development takes one no application registers');
  const real = mode.issuesToUnregisteredApplications;
  mode.issuesToUnregisteredApplications = function () {
    return false;
  };
  try {
    refused(t, grant(who.dn, agent(), who.dn, { audiences: [unknown] }),
      TARGET, '12. product does not, as an audience');
    refused(t, grant(who.dn, agent(), who.dn, { resources: [unknown] }),
      TARGET, '12. nor as a resource');
    t.check(grant(who.dn, agent(), who.dn, { audiences: [OPEN_AUD],
      resources: ['ledger'] }).ok,
      '12. where a registered one, and a tool\'s own name, are held');
  } finally {
    mode.issuesToUnregisteredApplications = real;
  }
  log.debug('Leaving otherKinds().');
}

function barrier(t, who) {
  log.debug('Entering barrier().');
  t.log.info('=== 11. the barrier ===');
  const installed = RevokingWrites.installed();
  t.check(!installed, 'fixture: this process has no marker');
  const said = [];
  const id = idOf(grant(who.dn, agent(), who.dn));
  RevokingWrites.install(function (what) {
    said.push(what);
  });
  try {
    delegations.suspend(id);
    delegations.revoke(id);
  } finally {
    RevokingWrites.install(null);
  }
  t.equal(said.join('; '), 'a delegation suspended; a delegation revoked',
    '11. a suspend and a revoke are said');
  log.debug('Leaving barrier().');
}

async function run(t) {
  log.debug('Entering run().');
  const who = person('owner');
  t.check(!!who.dn, 'fixture: a person', who.dn);
  processes(t, who);
  twoRealms(t, who);
  samePair(t, who);
  cascade(t, who);
  races(t);
  outgrown(t, who);
  longest(t, who);
  permissions(t);
  await xacmlStore.settleRevisions();
  roleLost(t);
  kinds(t, who);
  targets(t);
  barrier(t, who);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_delegation_authority',
  describe: 'A delegation is found in every process and realm, and ' +
    'carries no more than its delegator holds now (#3028)',
  run: require('./tools/operation_classes').during('read=read,o=read,run=read',
    require('./tools/agents_all_registered')
      .during(run))
};
