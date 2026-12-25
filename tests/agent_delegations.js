// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_delegations.js
//
// ===========================================================================
// DELEGATION RELATIONSHIPS (#3028, sections 6 and 7), in process.
//
// The assertions call the module. Reversing a control fails the
// assertion that names it. Nothing here reads the source, and nothing
// stubs the module.
//
//   1. one direction, and which names are parties;
//   2. a child cannot widen, and a delegate the parent did not name;
//   3. depth, including the default of one;
//   4. a cycle;
//   5. revoking a parent stores every child revoked;
//   6. resuming an agent does not resume a relationship;
//   7. expiry is required, and an expired row is refused at use;
//   8. intersection returns the overlap or refuses;
//   9. a scope the delegator no longer holds is refused at use;
//  10. the internal map evicts dead rows and keeps a live one;
//  11. which text is an agent: the exchange policy's answer is the same for
//      one and for anybody else, the agent policies being asked after it.
//      What an agent has is that one direction's hop, then the overlap.
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const delegations = require('../common/agent_delegations');
const credentials = require('../common/credentials');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'agent_delegations',
  level: process.env.LOG_LEVEL || 'info'
});

const BASE = 'dc=example,dc=com';
const PERSON = 'uid=alice,ou=users,' + BASE;
const SPONSOR = 'uid=bob,ou=users,' + BASE;
const GROUP = 'cn=staff,ou=groups,' + BASE;
const APP = 'cn=payroll,ou=applications,' + BASE;
const NESTED = 'uid=carol,ou=users,ou=agents,' + BASE;
const SECRET = 'cn=carol,ou=secret-agents,' + BASE;
const SMITH = 'cn=carol,ou=agentsmith,' + BASE;
const AGENT_A = 'urn:uuid:00000000-0000-4000-8000-00000000000a';
const AGENT_B = 'urn:uuid:00000000-0000-4000-8000-00000000000b';
const AGENT_C = 'urn:uuid:00000000-0000-4000-8000-00000000000c';
const AGENT_D = 'urn:uuid:00000000-0000-4000-8000-00000000000d';
const EXTRA = 'urn:uuid:00000000-0000-4000-8000-00000000000e';
const FOLDED = 'urn:uuid:00000000-0000-4000-8000-00000000000f';
const CLIENT = 'payroll-client';
const FUTURE = '2099-01-01T00:00:00Z';
const LATER = '2099-06-01T00:00:00Z';
const SOONER = '2098-01-01T00:00:00Z';
const PAST = '2000-01-01T00:00:00Z';
const NOT_BEFORE = '2024-01-01T00:00:00Z';
const EARLIER = '2020-01-01T00:00:00Z';
const AFTER = '2025-01-01T00:00:00Z';
const AUDIENCE = 'https://payroll.example/api';
const RESOURCE = 'https://payroll.example/records';
const OPERATION = 'read';
const OTHER = 'https://other.example/api';

const NAME = 'Name the delegator, the delegate, and the sponsor.';
const PARTY = 'That party is not a person, a group, an application, ' +
  'or an agent.';
const SPONSOR_SENTENCE = 'The sponsor is not a person, a group, or ' +
  'an application.';
const DELEGATE = 'The delegate is not an agent registered in this realm.';
const DIRECTION = 'There is no delegation in that direction.';
const UNREADABLE_CODE = 'STS-AGENT-0330';
const UNREADABLE = 'The delegations could not be read.';
const ALREADY = 'There is already a delegation in that direction.';
const NOT_LIVE = 'That delegation is not live.';
const WIDEN = 'A child delegation cannot widen a scope, an audience, ' +
  'a resource, an operation, an approval, a time, or the downstream list.';
const REJECTED = 'That constraint was rejected.';
const DEPTH = 'That delegation is deeper than the parent allows.';
const CYCLE = 'That delegation would repeat an agent already on ' +
  'the chain.';
const NAMED = 'That delegate is not one the parent delegation names.';
const EXPIRED = 'That delegation is expired or revoked.';
const NO_EXPIRY = 'A delegation must say when it expires.';
const HELD = 'That scope is not one the delegator holds.';
const EMPTY = 'Those scopes, audiences, resources, and operations do ' +
  'not overlap the delegation.';

const MISSING_CODE = 'STS-AGENT-0081';
const DELEGATE_CODE = 'STS-AGENT-0717';
const DIRECTION_CODE = 'STS-AGENT-0072';
const WIDEN_CODE = 'STS-AGENT-0073';
const DEPTH_CODE = 'STS-AGENT-0074';
const CYCLE_CODE = 'STS-AGENT-0075';
const NAMED_CODE = 'STS-AGENT-0076';
const EXPIRED_CODE = 'STS-AGENT-0077';
const NO_EXPIRY_CODE = 'STS-AGENT-0078';
const HELD_CODE = 'STS-AGENT-0079';
const EMPTY_CODE = 'STS-AGENT-0080';
const LONG_CODE = 'STS-AGENT-0421';
const LONG = 'A list of a delegation has at most 64 values, of at most ' +
  '1024 characters each.';

function codeOf(result) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(result);
  log.debug('Leaving codeOf().');
  return code;
}

function clean(result) {
  log.debug('Entering clean().');
  const text = JSON.stringify(result);
  log.debug('Leaving clean().');
  return text.indexOf('STS-') < 0;
}

function expect(t, result, code, sentence, what) {
  log.debug('Entering expect().');
  const errors = result && result.errors;
  t.check(codeOf(result) === code && result.ok === false &&
    errors && errors.length === 1 && errors[0] === sentence &&
    clean(result), what, JSON.stringify(result));
  log.debug('Leaving expect().');
}

function memory() {
  log.debug('Entering memory().');
  const rows = new Map();
  const stats = { writes: 0 };
  const api = {
    list: function () {
      const out = [];
      rows.forEach(function (row) {
        out.push(row);
      });
      return out;
    },
    write: function (row) {
      stats.writes += 1;
      rows.set(row.id, row);
    },
    read: function (id) {
      return rows.has(id) ? rows.get(id) : null;
    },
    delete: function (id) {
      rows.delete(id);
    }
  };
  log.debug('Leaving memory().');
  return { api: api, stats: stats, read: api.read };
}

function engine() {
  log.debug('Entering engine().');
  const store = memory();
  const eng = new delegations.AgentDelegations({
    log: log,
    errorCodes: errorCodes,
    // This file's agents are names only.
    registered: () => true,
    store: store.api
  });
  log.debug('Leaving engine().');
  return { eng: eng, store: store };
}

function grant(eng, extra, omit) {
  log.debug('Entering grant().');
  const body = Object.assign({
    delegator: PERSON,
    delegate: AGENT_A,
    sponsor: SPONSOR,
    scopes: ['payroll.read'],
    heldScopes: ['payroll.read'],
    expiresAt: FUTURE, operations: ['read']
  }, extra || {});
  const drop = omit || [];
  for (let i = 0; i < drop.length; i++) {
    delete body[drop[i]];
  }
  const result = eng.grant(body);
  log.debug('Leaving grant().');
  return result;
}

function agentDn(urn) {
  log.debug('Entering agentDn().');
  const id = urn.slice('urn:uuid:'.length);
  const dn = 'cn=' + id + ',ou=agents,' + BASE;
  log.debug('Leaving agentDn().');
  return dn;
}

function childOf(parentId, extra) {
  log.debug('Entering childOf().');
  const body = Object.assign({
    delegator: agentDn(AGENT_A),
    delegate: AGENT_B,
    sponsor: SPONSOR,
    parent: parentId,
    scopes: ['payroll.read'],
    audiences: [AUDIENCE],
    resources: [RESOURCE],
    operations: [OPERATION],
    delegates: [AGENT_C],
    approval: 'webauthn',
    depth: 1,
    expiresAt: SOONER,
    notBefore: AFTER,
    heldScopes: ['payroll.read', 'payroll.pay']
  }, extra || {});
  log.debug('Leaving childOf().');
  return body;
}

function urnOf(n) {
  log.debug('Entering urnOf().');
  const hex = n.toString(16).padStart(12, '0');
  const urn = 'urn:uuid:00000000-0000-4000-8000-' + hex;
  log.debug('Leaving urnOf().');
  return urn;
}

function statusOf(list, id) {
  log.debug('Entering statusOf().');
  let status = '';
  const rows = list.relationships || [];
  for (let i = 0; i < rows.length; i++) {
    if (rows[i].id === id) {
      status = rows[i].status;
    }
  }
  log.debug('Leaving statusOf().');
  return status;
}

function oneWay(t) {
  log.debug('Entering oneWay().');
  const made = engine();
  const eng = made.eng;
  expect(t, eng.grant({
    delegator: PERSON,
    delegate: AGENT_A,
    expiresAt: FUTURE,
    scopes: ['payroll.read'],
    heldScopes: ['payroll.read'], operations: ['read']
  }), MISSING_CODE, NAME, '1. a grant without a sponsor names the parties');
  expect(t, grant(eng, { delegator: CLIENT }), MISSING_CODE, PARTY,
    '1. a client id is not resolved to an agent');
  expect(t, grant(eng, { delegate: CLIENT }), MISSING_CODE, PARTY,
    '1. a client id delegate is not an agent');
  expect(t, eng.directHop(CLIENT, AGENT_A), MISSING_CODE, PARTY,
    '1. directHop does not resolve a client id');
  expect(t, grant(eng, { delegator: SECRET }), MISSING_CODE, PARTY,
    '1. ou=secret-agents is not ou=agents');
  expect(t, grant(eng, { delegate: SMITH }), MISSING_CODE, PARTY,
    '1. ou=agentsmith is not ou=agents');
  expect(t, grant(eng, { sponsor: AGENT_C }), MISSING_CODE, SPONSOR_SENTENCE,
    '1. an agent is not a sponsor');
  const hop = grant(eng, {});
  t.check(hop.ok === true && hop.authority === false &&
    hop.relationship.delegator === PERSON &&
    hop.relationship.delegate === AGENT_A &&
    hop.relationship.status === 'active' &&
    hop.relationship.depth === 1 &&
    hop.relationship.seq === undefined &&
    hop.relationship.heldScopes === undefined &&
    hop.relationship.history.length === 1 &&
    hop.relationship.history[0].act === 'grant' &&
    hop.relationship.history[0].to === 'active' &&
    hop.relationship.dn.indexOf('ou=delegations') > 0,
    '1. a person-to-agent hop is stored in that order',
    JSON.stringify(hop));
  const forward = eng.live(PERSON, AGENT_A);
  const back = eng.live(AGENT_A, PERSON);
  const backHop = eng.directHop(AGENT_A, PERSON);
  t.check(forward.ok === true && forward.authority === false &&
    forward.relationship.delegator === PERSON &&
    !back.relationship && !backHop.relationship,
    '1. the reverse order is not returned as a swapped row',
    JSON.stringify([forward, back, backHop]));
  expect(t, back, DIRECTION_CODE, DIRECTION,
    '1. live refuses the reverse direction');
  expect(t, backHop, DIRECTION_CODE, DIRECTION,
    '1. directHop refuses the reverse direction');
  expect(t, grant(eng, { delegator: AGENT_A, delegate: PERSON }),
    DELEGATE_CODE, DELEGATE,
    '1. nor may one be granted that way, or be told of the other');
  const grouped = grant(eng, { delegator: GROUP, delegate: AGENT_B });
  const app = grant(eng, { delegator: APP, delegate: AGENT_C });
  const dn = grant(eng, { delegate: agentDn(AGENT_D) });
  const nested = grant(eng, { delegator: NESTED, delegate: EXTRA });
  t.check(grouped.ok === true && app.ok === true && dn.ok === true &&
    eng.live(PERSON, AGENT_D).ok === true &&
    nested.ok === true && nested.relationship.depth === 1,
    '1. a group, an application, an agent DN, and a nested person',
    JSON.stringify([grouped, app, dn, nested]));
  const folded = grant(eng, {
    delegator: 'UID=Alice,OU=Users,DC=Example,DC=Com',
    delegate: FOLDED
  });
  const foldedLive = eng.live(
    'uid=alice,ou=users,dc=example,dc=com',
    'URN:UUID:00000000-0000-4000-8000-00000000000F');
  t.check(folded.ok === true && foldedLive.ok === true,
    '1. party names match without regard to case',
    JSON.stringify([folded, foldedLive]));
  expect(t, grant(eng, {}), DIRECTION_CODE, ALREADY,
    '1. a second grant of the same direction is refused');
  log.debug('Leaving oneWay().');
}

function widen(t) {
  log.debug('Entering widen().');
  const made = engine();
  const eng = made.eng;
  const parent = grant(eng, {
    depth: 2,
    delegates: [AGENT_B, AGENT_C],
    audiences: [AUDIENCE],
    resources: [RESOURCE],
    operations: [OPERATION],
    approval: 'ciba',
    notBefore: NOT_BEFORE,
    heldScopes: ['payroll.read', 'payroll.pay']
  });
  t.check(parent.ok === true, '2. the parent hop exists',
    JSON.stringify(parent));
  const id = parent.relationship.id;
  expect(t, grant(eng, childOf(id, {
    scopes: ['payroll.read', 'payroll.pay'],
    heldScopes: ['payroll.read']
  })), WIDEN_CODE, WIDEN,
    '2. a wider scope is refused before the held-scope check');
  expect(t, grant(eng, childOf(id, {
    audiences: [AUDIENCE, OTHER]
  })), WIDEN_CODE, WIDEN, '2. a wider audience is refused');
  expect(t, grant(eng, childOf(id, {
    resources: [RESOURCE, OTHER]
  })), WIDEN_CODE, WIDEN, '2. a wider resource is refused');
  expect(t, grant(eng, childOf(id, {
    operations: [OPERATION, 'pay']
  })), WIDEN_CODE, WIDEN, '2. a wider operation is refused');
  expect(t, grant(eng, childOf(id, { approval: 'none' })),
    WIDEN_CODE, WIDEN, '2. a weaker approval is refused');
  expect(t, grant(eng, childOf(id, { expiresAt: LATER })),
    WIDEN_CODE, WIDEN, '2. a later expiry is refused');
  expect(t, grant(eng, childOf(id, { notBefore: EARLIER })),
    WIDEN_CODE, WIDEN, '2. an earlier notBefore is refused');
  expect(t, grant(eng, childOf(id, {
    delegates: [AGENT_C, AGENT_D]
  })), WIDEN_CODE, WIDEN, '2. a larger downstream list is refused');
  expect(t, grant(eng, childOf(id, {
    delegate: AGENT_D,
    delegates: []
  })), NAMED_CODE, NAMED,
    '2. a delegate the parent did not name is refused');
  const kept = grant(eng, childOf(id, {}));
  const byUrn = eng.live(AGENT_A, AGENT_B);
  const byDn = eng.live(agentDn(AGENT_A), agentDn(AGENT_B));
  t.check(kept.ok === true && kept.authority === false &&
    kept.relationship.depth === 1 &&
    kept.relationship.approval === 'webauthn' &&
    byUrn.ok === true && byDn.ok === true,
    '2. a contained child is the same hop in either name',
    JSON.stringify([kept, byUrn, byDn]));
  log.debug('Leaving widen().');
}

function depth(t) {
  log.debug('Entering depth().');
  const made = engine();
  const eng = made.eng;
  const root = grant(eng, { delegates: [AGENT_B] });
  t.equal(root.relationship.depth, 1,
    '3. an omitted human-to-agent depth is 1');
  expect(t, grant(eng, {
    delegator: AGENT_A,
    delegate: AGENT_B,
    parent: root.relationship.id,
    delegates: []
  }), DEPTH_CODE, DEPTH, '3. a child of a one-hop grant is refused');
  const deep = grant(eng, {
    delegate: AGENT_C,
    depth: 2,
    delegates: [AGENT_B]
  });
  t.equal(deep.relationship.depth, 2,
    '3. an explicit human depth is stored as given');
  expect(t, grant(eng, {
    delegator: AGENT_C,
    delegate: AGENT_D,
    parent: deep.relationship.id,
    depth: 2,
    delegates: []
  }), DEPTH_CODE, DEPTH,
    '3. a child as deep as the parent is refused before the name');
  expect(t, grant(eng, { depth: 0 }), WIDEN_CODE, REJECTED,
    '3. a depth of zero is rejected');
  const child = grant(eng, {
    delegator: AGENT_C,
    delegate: AGENT_B,
    parent: deep.relationship.id,
    depth: 1,
    delegates: []
  });
  t.check(child.ok === true && child.authority === false &&
    child.relationship.depth === 1,
    '3. a child at the remaining depth is kept',
    JSON.stringify(child));
  log.debug('Leaving depth().');
}

function cycle(t) {
  log.debug('Entering cycle().');
  const made = engine();
  const eng = made.eng;
  const root = grant(eng, {
    depth: 3,
    delegates: [AGENT_A, AGENT_B]
  });
  const mid = grant(eng, {
    delegator: AGENT_A,
    delegate: AGENT_B,
    parent: root.relationship.id,
    depth: 2,
    delegates: [AGENT_A]
  });
  t.check(root.ok === true && mid.ok === true,
    '4. the chain to the repeated agent exists',
    JSON.stringify([root, mid]));
  expect(t, grant(eng, {
    delegator: AGENT_B,
    delegate: AGENT_A,
    parent: mid.relationship.id,
    depth: 1,
    delegates: []
  }), CYCLE_CODE, CYCLE,
    '4. returning to an agent on the chain is refused');
  expect(t, grant(eng, {
    delegator: AGENT_A,
    delegate: AGENT_A,
    scopes: [],
    heldScopes: []
  }), CYCLE_CODE, CYCLE,
    '4. an agent delegating to itself is refused');
  log.debug('Leaving cycle().');
}

function cascade(t) {
  log.debug('Entering cascade().');
  const made = engine();
  const eng = made.eng;
  const root = grant(eng, {
    depth: 3,
    delegates: [AGENT_B, AGENT_C]
  });
  const mid = grant(eng, {
    delegator: AGENT_A,
    delegate: AGENT_B,
    parent: root.relationship.id,
    depth: 2,
    delegates: [AGENT_C]
  });
  const leaf = grant(eng, {
    delegator: AGENT_B,
    delegate: AGENT_C,
    parent: mid.relationship.id,
    depth: 1,
    delegates: []
  });
  t.check(root.ok === true && mid.ok === true && leaf.ok === true,
    '5. three hops were stored',
    JSON.stringify([root, mid, leaf]));
  const revoked = eng.revoke(root.relationship.id);
  const midRow = eng.read(mid.relationship.id);
  const leafRow = eng.read(leaf.relationship.id);
  t.check(revoked.ok === true &&
    revoked.relationship.status === 'revoked' &&
    midRow.relationship.status === 'revoked' &&
    leafRow.relationship.status === 'revoked',
    '5. the parent and every child are stored revoked',
    JSON.stringify([revoked, midRow, leafRow]));
  expect(t, eng.live(AGENT_A, AGENT_B), EXPIRED_CODE, EXPIRED,
    '5. the child is refused at the next read of the hop');
  expect(t, eng.use(AGENT_A, AGENT_B, {
    scopes: ['payroll.read'],
    heldScopes: ['payroll.read']
  }), EXPIRED_CODE, EXPIRED, '5. use refuses the revoked child');
  log.debug('Leaving cascade().');
}

function resumeDoesNotRevive(t) {
  log.debug('Entering resumeDoesNotRevive().');
  const made = engine();
  const eng = made.eng;
  const store = made.store;
  const root = grant(eng, { depth: 2, delegates: [AGENT_B] });
  const child = grant(eng, {
    delegator: AGENT_A,
    delegate: AGENT_B,
    parent: root.relationship.id,
    depth: 1,
    delegates: []
  });
  t.check(root.ok === true && child.ok === true, '6. precondition',
    JSON.stringify([root, child]));
  const suspended = eng.suspend(root.relationship.id);
  const childRow = eng.read(child.relationship.id);
  const hop = eng.directHop(PERSON, AGENT_A);
  t.check(suspended.ok === true &&
    suspended.relationship.status === 'suspended' &&
    childRow.relationship.status === 'active' &&
    hop.ok === true && hop.relationship.status === 'suspended',
    '6. suspend stores the parent only',
    JSON.stringify([suspended, childRow]));
  expect(t, eng.live(AGENT_A, AGENT_B), DIRECTION_CODE, NOT_LIVE,
    '6. a child of a suspended parent is not live');
  const writes = store.stats.writes;
  expect(t, eng.resume(AGENT_A), DIRECTION_CODE, DIRECTION,
    '6. resuming an agent is not a relationship');
  const after = eng.read(root.relationship.id);
  const childAfter = eng.read(child.relationship.id);
  t.check(store.stats.writes === writes &&
    after.relationship.status === 'suspended' &&
    childAfter.relationship.status === 'active',
    '6. resuming the agent wrote nothing',
    JSON.stringify([after, childAfter]));
  const resumed = eng.resume(root.relationship.id);
  const childLive = eng.live(AGENT_A, AGENT_B);
  t.check(resumed.ok === true &&
    resumed.relationship.status === 'active' &&
    childLive.ok === true,
    '6. resuming the relationship id makes the hop live',
    JSON.stringify([resumed, childLive]));
  eng.revoke(root.relationship.id);
  const beforeDead = store.stats.writes;
  expect(t, eng.resume(root.relationship.id), EXPIRED_CODE, EXPIRED,
    '6. a revoked relationship stays revoked');
  expect(t, eng.resume(AGENT_B), DIRECTION_CODE, DIRECTION,
    '6. resuming the delegate does not revive a revoked hop');
  const rootDead = eng.read(root.relationship.id);
  const childDead = eng.read(child.relationship.id);
  t.check(store.stats.writes === beforeDead &&
    rootDead.relationship.status === 'revoked' &&
    childDead.relationship.status === 'revoked',
    '6. resume wrote nothing after revoke',
    JSON.stringify([rootDead, childDead]));
  log.debug('Leaving resumeDoesNotRevive().');
}

function expiry(t) {
  log.debug('Entering expiry().');
  const made = engine();
  const eng = made.eng;
  expect(t, grant(eng, {}, ['expiresAt']), NO_EXPIRY_CODE, NO_EXPIRY,
    '7. a grant with no expiry is refused');
  expect(t, grant(eng, { expiresAt: '' }), NO_EXPIRY_CODE, NO_EXPIRY,
    '7. an empty expiry is refused');
  expect(t, grant(eng, { expiresAt: 'tomorrow' }),
    NO_EXPIRY_CODE, NO_EXPIRY, '7. an unreadable expiry is refused');
  expect(t, grant(eng, { expiresAt: PAST }), EXPIRED_CODE, EXPIRED,
    '7. an expiry already past is refused');
  t.equal(eng.list().relationships.length, 0,
    '7. a refused grant is not stored');
  const row = grant(eng, {});
  const stored = made.store.read(row.relationship.id);
  stored.expiresAt = PAST;
  const hop = eng.directHop(PERSON, AGENT_A);
  t.check(hop.ok === true && hop.relationship.expiresAt === PAST,
    '7. directHop re-reads the stored expiry', JSON.stringify(hop));
  expect(t, eng.live(PERSON, AGENT_A), EXPIRED_CODE, EXPIRED,
    '7. an expired relationship is refused at use');
  expect(t, eng.use(PERSON, AGENT_A, {
    scopes: ['payroll.read'],
    heldScopes: ['payroll.read']
  }), EXPIRED_CODE, EXPIRED, '7. use refuses an expired relationship');
  const stale = Object.assign({}, row.relationship, {
    expiresAt: PAST,
    status: 'revoked'
  });
  const still = eng.intersect(stale, { scopes: ['payroll.read'] });
  t.check(still.ok === false && still.authority !== true && !still.scopes,
    '7. intersect passes on nothing of one that has expired',
    JSON.stringify(still));
  log.debug('Leaving expiry().');
}

function intersection(t) {
  log.debug('Entering intersection().');
  const made = engine();
  const eng = made.eng;
  const row = grant(eng, {
    audiences: [AUDIENCE],
    resources: [RESOURCE],
    operations: [OPERATION]
  });
  const pay = eng.intersect(row.relationship, {
    scopes: ['payroll.pay']
  });
  expect(t, pay, EMPTY_CODE, EMPTY,
    '8. payroll.pay does not overlap payroll.read');
  t.check(!pay.scopes && JSON.stringify(pay).indexOf('payroll.pay') < 0,
    '8. an empty overlap is not the requested set', JSON.stringify(pay));
  const both = eng.intersect(row.relationship, {
    scopes: ['payroll.read', 'payroll.pay']
  });
  t.check(both.ok === true && both.scopes.length === 1 &&
    both.scopes[0] === 'payroll.read' &&
    both.scopes.indexOf('payroll.pay') < 0,
    '8. a partial overlap returns only the overlap',
    JSON.stringify(both));
  const one = eng.intersect(row.relationship, {
    scopes: ['payroll.read']
  });
  t.check(one.ok === true && one.scopes.join(',') === 'payroll.read',
    '8. a matching scope is the overlap', JSON.stringify(one));
  expect(t, eng.intersect(row.relationship, { audiences: [OTHER] }),
    EMPTY_CODE, EMPTY, '8. an audience outside the list is empty');
  const aud = eng.intersect(row.relationship, {
    audiences: [AUDIENCE, OTHER]
  });
  t.check(aud.ok === true && aud.audiences.length === 1 &&
    aud.audiences[0] === AUDIENCE,
    '8. an audience overlap drops the rest', JSON.stringify(aud));
  expect(t, eng.intersect(row.relationship, {}), EMPTY_CODE, EMPTY,
    '8. a request that names no dimension is empty');
  expect(t, eng.use(PERSON, AGENT_A, { scopes: ['payroll.pay'] }),
    EMPTY_CODE, EMPTY, '8. use refuses payroll.pay');
  log.debug('Leaving intersection().');
}

function held(t) {
  log.debug('Entering held().');
  const made = engine();
  const eng = made.eng;
  expect(t, grant(eng, { heldScopes: ['other'] }), HELD_CODE, HELD,
    '9. a scope outside heldScopes is refused at write');
  t.equal(eng.list().relationships.length, 0,
    '9. a refused scope is not stored');
  const row = grant(eng, {});
  t.check(row.ok === true &&
    row.relationship.scopes.join(',') === 'payroll.read',
    '9. a held scope is stored', JSON.stringify(row));
  expect(t, eng.use(PERSON, AGENT_A, {
    scopes: ['payroll.read'],
    heldScopes: []
  }), EMPTY_CODE, EMPTY,
    '9. a scope dropped before use does not overlap');
  const still = eng.read(row.relationship.id);
  t.check(still.relationship.scopes.join(',') === 'payroll.read',
    '9. use does not rewrite the stored scopes', JSON.stringify(still));
  expect(t, eng.use(PERSON, AGENT_A, {
    scopes: ['payroll.read'],
    heldScopes: ['other']
  }), EMPTY_CODE, EMPTY, '9. a different held set is an empty overlap');
  const used = eng.use(PERSON, AGENT_A, {
    scopes: ['payroll.read'],
    heldScopes: ['payroll.read']
  });
  t.check(used.ok === true && used.authority === false &&
    used.scopes.join(',') === 'payroll.read',
    '9. use intersects the scopes the delegator still holds',
    JSON.stringify(used));
  expect(t, grant(eng, {}), DIRECTION_CODE, ALREADY,
    '9. the live pair cannot be granted twice');
  const silent = grant(eng, { delegate: AGENT_B }, ['heldScopes']);
  t.check(silent.ok === true &&
    silent.relationship.scopes.join(',') === 'payroll.read',
    '9. heldScopes may be left out: it only takes away',
    JSON.stringify(silent));
  log.debug('Leaving held().');
}

// A review may ask for a stronger approval and never for a weaker one.
function reviewed(t) {
  log.debug('Entering reviewed().');
  const kinds = ['none', 'ciba', 'webauthn'];
  // What is stored, what the review names, and whether it stands.
  const cases = kinds.flatMap((was, i) => kinds.map((then, j) =>
    [was, then, j >= i])).concat([['', 'none', false],
    ['a word', 'webauthn', false], ['a word', 'a word', false],
    ['none', 'a word', false]]);
  cases.forEach(function (one) {
    const made = engine();
    const id = grant(made.eng, { approval: 'none' }).relationship.id;
    const row = made.store.api.read(id);
    made.store.api.write(Object.assign({}, row, { approval: one[0] }));
    const said = made.eng.narrow(id, { approval: one[1] });
    const what = '9a. "' + one[1] + '" in the place of "' + one[0] + '"';
    if (one[2]) {
      t.check(said.ok === true && said.relationship.approval === one[1],
        what + ' stands', JSON.stringify(said));
      return;
    }
    t.check(said.ok === false && codeOf(said) === WIDEN_CODE &&
      made.store.api.read(id).approval === one[0], what + ' is refused',
    JSON.stringify(said));
  });
  log.debug('Leaving reviewed().');
}

// A register that cannot be read is not one without the delegation: that
// answer would tell a caller there is nothing left to end.
async function unreadable(t) {
  log.debug('Entering unreadable().');
  const made = engine();
  const eng = made.eng;
  const id = grant(eng, { depth: 2, delegates: [AGENT_B] }).relationship.id;
  const child = grant(eng, { delegator: AGENT_A, delegate: AGENT_B,
    parent: id, depth: 1 }).relationship;
  const real = made.store.api.read;
  const calls = {
    read: (one) => eng.read(one),
    chainOf: (one) => eng.chainOf(one),
    liveById: (one) => eng.liveById(one),
    suspend: (one) => eng.suspend(one),
    resume: (one) => eng.resume(one),
    revoke: (one) => eng.revoke(one),
    narrow: (one) => eng.narrow(one, { operations: [] }),
    takeSponsor: (one) => eng.takeSponsor(one, SPONSOR),
    complete: (one) => eng.complete(one, ['read']),
    intersect: (one) => eng.intersect({ id: one }, { operations: ['read'] })
  };
  for (const name of Object.keys(calls)) {
    made.store.api.read = function () {
      throw new Error('the store is away');
    };
    let away = null;
    try {
      away = await calls[name](id);
    } finally {
      made.store.api.read = real;
    }
    expect(t, away, UNREADABLE_CODE, UNREADABLE,
      '9b. ' + name + '() says that the register could not be read');
  }
  // Only the link above is away.
  made.store.api.read = function (one) {
    if (one === id) {
      throw new Error('the store is away');
    }
    return real.call(made.store.api, one);
  };
  const above = eng.chainOf(child.id);
  made.store.api.read = real;
  expect(t, above, UNREADABLE_CODE, UNREADABLE,
    '9b. and so does a chain whose first link cannot be read');
  t.check(eng.read(id).relationship.status === 'active' &&
    eng.chainOf(child.id).rows.length === 2,
  '9b. nothing was stored meanwhile');
  expect(t, eng.read('nobody'), DIRECTION_CODE, DIRECTION,
    '9b. one that is not there is still said to be missing');
  log.debug('Leaving unreadable().');
}

function cap(t) {
  log.debug('Entering cap().');
  // The capped Map is what a process with no directory keeps. Another
  // test in this process may have installed the directory's hooks, and
  // its rows would then be the ones counted.
  const installed = credentials.directoryInstalled;
  credentials.directoryInstalled = function () {
    return null;
  };
  try {
    capped(t);
  } finally {
    credentials.directoryInstalled = installed;
  }
  log.debug('Leaving cap().');
}

function capped(t) {
  log.debug('Entering capped().');
  const eng = new delegations.AgentDelegations({
    log: log,
    // This file's agents are names only.
    registered: () => true,
    errorCodes: errorCodes
  });
  const first = grant(eng, { delegate: urnOf(0), scopes: ['read'],
    heldScopes: ['read'] });
  t.check(first.ok === true && first.authority === false,
    '10. the first live row is granted', JSON.stringify(first));
  const doomed = grant(eng, { delegate: urnOf(1), scopes: ['read'],
    heldScopes: ['read'] });
  const doomedRevoke = eng.revoke(doomed.relationship.id);
  t.check(doomed.ok === true && doomedRevoke.ok === true,
    '10. one revoked row is the oldest dead row',
    JSON.stringify([doomed, doomedRevoke]));
  let filled = true;
  let problem = '';
  for (let n = 2; n < 10000; n++) {
    const made = grant(eng, {
      delegate: urnOf(n),
      scopes: ['read'],
      heldScopes: ['read']
    });
    if (made.ok !== true) {
      filled = false;
      problem = JSON.stringify(made);
      break;
    }
    const revoked = eng.revoke(made.relationship.id);
    if (revoked.ok !== true) {
      filled = false;
      problem = JSON.stringify(revoked);
      break;
    }
  }
  t.check(filled, '10. dead rows fill the cap', problem);
  const full = eng.list();
  t.equal(full.relationships.length, 10000,
    '10. the cap is full before the next live row');
  const extra = grant(eng, { delegate: urnOf(10000), scopes: ['read'],
    heldScopes: ['read'] });
  const after = eng.list();
  t.check(extra.ok === true && extra.authority === false &&
    extra.relationship.status === 'active' &&
    after.relationships.length === 10000 &&
    statusOf(after, first.relationship.id) === 'active' &&
    statusOf(after, extra.relationship.id) === 'active' &&
    statusOf(after, doomed.relationship.id) === '',
    '10. a new live row evicts the oldest dead row and keeps the live one',
    JSON.stringify({
      ok: extra.ok,
      length: after.relationships.length,
      first: statusOf(after, first.relationship.id),
      extra: statusOf(after, extra.relationship.id),
      doomed: statusOf(after, doomed.relationship.id)
    }));
  log.debug('Leaving capped().');
}

function policyHook(t) {
  log.debug('Entering policyHook().');
  // Required here, after agent_delegations has finished loading, so the
  // two modules do not load each other at the top.
  const policyMod = require('../common/delegation_policy');
  const HOOK = 'dc=hook,dc=example';
  // Somebody of the directory: a relationship names who has the DN.
  const personDn = require('../ldap/ldap_server').createUser('hook-alice', {
    invent: false, attributes: { cn: 'hook-alice', givenName: 'Alice',
      sn: 'Hook', mail: 'hook-alice@example.test' } }).dn;
  const nested = 'uid=carol,ou=users,ou=agents,' + HOOK;
  const secret = 'cn=carol,ou=secret-agents,' + HOOK;
  const smith = 'cn=carol,ou=agentsmith,' + HOOK;
  const idA = '00000000-0000-4000-8000-0000000000a1';
  const idB = '00000000-0000-4000-8000-0000000000a2';
  const urnA = 'urn:uuid:' + idA;
  const urnB = 'urn:uuid:' + idB;
  const dnA = 'cn=' + idA + ',ou=agents,' + HOOK;
  const audience = 'https://payroll.example/api';
  const known = {};
  known[idA] = true;
  known[idB] = true;
  let verdict = 'allow';
  const policy = new policyMod.DelegationPolicy({
    log: log,
    config: {
      value: function () {
        return '';
      }
    },
    mode: {
      current: function () {
        return 'development';
      },
      authorizesDelegation: function () {
        return false;
      },
      issuesToUnregisteredApplications: function () {
        return true;
      }
    },
    applications: {
      get: function () {
        return null;
      },
      forClientId: function () {
        return null;
      },
      forAudience: function () {
        return null;
      },
      forAppliesTo: function () {
        return null;
      },
      isResourceServer: function () {
        return false;
      },
      requiredRolesOf: function () {
        return [];
      }
    },
    credentials: {
      delegationFactsFor: function (name) {
        if (name === 'alice') {
          return { found: true, person: true, dn: personDn };
        }
        return { found: false };
      },
      agentStore: function (op, args) {
        if (op !== 'readAgentEntry') {
          return null;
        }
        const id = String((args && args[0]) || '').toLowerCase();
        if (!known[id]) {
          return null;
        }
        return {
          dn: 'cn=' + id + ',ou=agents,' + HOOK,
          attributes: { cn: [id] }
        };
      }
    },
    roles: {
      CONSOLE_GROUP_SETTINGS: require('../common/roles')
        .CONSOLE_GROUP_SETTINGS,
      rolesOf: function () {
        return [];
      }
    },
    gate: {
      checkExchange: function () {
        return {
          verdict: verdict,
          semantics: 'delegation',
          audience: 'aud',
          enforced: false,
          decidedBy: 'test',
          refusal: ''
        };
      }
    }
  });

  // The exchange policy's own answer, whoever the parties are.
  function unchanged(what) {
    log.debug('Entering unchanged().');
    [{ actor: 'payroll-client' }, { actor: urnA }, { actor: dnA },
      { subject: urnA, actor: urnB }].forEach(function (one) {
      const decision = policy.decide(Object.assign({
        protocol: 'OAuth 2.0', subject: 'alice', targets: ['aud'],
        targetKind: 'audience' }, one));
      t.check(decision.allowed === (verdict === 'allow') &&
        decision.enforced === false && codeOf(decision) === '' &&
        !Object.prototype.hasOwnProperty.call(decision, 'scopes'),
      what, JSON.stringify([one, decision]));
    });
    log.debug('Leaving unchanged().');
  }

  // One hop as an issuance reads it: live in that direction, then the
  // overlap with what is asked.
  function ask(extra) {
    log.debug('Entering ask().');
    const asked = Object.assign({ subject: personDn }, extra);
    const hop = delegations.live(asked.subject, asked.actor);
    const lists = Object.assign({}, asked);
    delete lists.subject;
    delete lists.actor;
    const hit = hop.ok === true
      ? delegations.intersect(hop.relationship, lists) : hop;
    log.debug('Leaving ask().');
    return hit.ok === true ? Object.assign({ hop: hop.relationship.id }, hit)
      : hit;
  }

  function refused(answer, code, sentence, what) {
    log.debug('Entering refused().');
    expect(t, answer, code, sentence, what);
    log.debug('Leaving refused().');
  }

  [['payroll-client', false, 'a client id is not an agent'],
    [idA, false, 'a bare UUID equal to an agent id is not an agent'],
    [secret, false, 'ou=secret-agents is not an agent'],
    [smith, false, 'ou=agentsmith is not an agent'],
    [nested, false, 'a person under ou=agents is not an agent'],
    ['urn:uuid:00000000-0000-4000-8000-0000000000aa', false,
      'a urn the register does not hold is not an agent'],
    [urnA, true, 'a urn the register holds is an agent'],
    [dnA, true, 'and so is a DN directly under ou=agents']
  ].forEach(function (one) {
    t.check(policy.agentParty(one[0]) === one[1], '11. ' + one[2], one[0]);
  });
  unchanged('11. the exchange policy says the same of an agent');
  refused(ask({ actor: urnA, scopes: ['payroll.read'] }),
    DIRECTION_CODE, DIRECTION,
    '11. a registered agent with no hop is refused');
  refused(ask({ actor: dnA, scopes: ['payroll.read'] }),
    DIRECTION_CODE, DIRECTION,
    '11. a DN directly under ou=agents is an agent before any grant');

  let parentId = '';
  try {
    const parent = delegations.grant({
      delegator: personDn,
      delegate: urnA,
      sponsor: 'uid=bob,ou=users,' + HOOK,
      scopes: ['payroll.read'],
      heldScopes: ['payroll.read', 'payroll.pay'],
      audiences: [audience],
      depth: 2,
      delegates: [urnB],
      expiresAt: FUTURE,
      approval: 'none', operations: ['read']
    });
    t.check(parent.ok === true && parent.authority === false,
      '11. the person-to-agent hop is granted on the engine',
      JSON.stringify(parent));
    if (parent.ok === true) {
      parentId = parent.relationship.id;
    }
    const allowed = ask({ actor: urnA, scopes: ['payroll.read'] });
    t.check(allowed.ok === true && allowed.hop === parentId &&
      allowed.scopes.join(',') === 'payroll.read' && clean(allowed),
      '11. the allowed scope is the overlap', JSON.stringify(allowed));
    [dnA, urnA.toUpperCase()].forEach(function (one) {
      const same = ask({ actor: one, scopes: ['payroll.read'] });
      t.check(same.ok === true && same.hop === parentId,
        '11. the agent DN, and the urn in either case, is the same hop',
        JSON.stringify([one, same]));
    });
    refused(ask({ actor: urnA, scopes: ['payroll.pay'] }),
      EMPTY_CODE, EMPTY,
      '11. payroll.pay does not overlap payroll.read');
    refused(ask({
      actor: urnA,
      scopes: ['payroll.read'],
      heldScopes: []
    }), EMPTY_CODE, EMPTY,
      '11. a scope dropped from heldScopes is an empty overlap');
    refused(ask({
      actor: urnA,
      scopes: ['payroll.read'],
      audiences: ['https://other.example/api']
    }), EMPTY_CODE, EMPTY,
      '11. an audience the relationship does not name is refused');
    const namedAudience = ask({
      actor: urnA,
      scopes: ['payroll.read'],
      audiences: [audience]
    });
    t.check(namedAudience.ok === true &&
      namedAudience.audiences.join(',') === audience &&
      namedAudience.scopes.join(',') === 'payroll.read',
      '11. a named audience is the overlap',
      JSON.stringify(namedAudience));
    refused(ask({
      subject: urnA,
      actor: personDn,
      scopes: ['payroll.read']
    }), DIRECTION_CODE, DIRECTION,
      '11. the reverse is refused');
    refused(ask({ actor: urnB, scopes: ['payroll.read'] }),
      DIRECTION_CODE, DIRECTION,
      '11. the parent hop does not cover a skipped delegate');
    refused(ask({
      subject: urnA,
      actor: 'payroll-client',
      scopes: ['payroll.read']
    }), MISSING_CODE, PARTY,
      '11. a client id is not the agent on the other side of the hop');

    verdict = 'deny';
    unchanged('11. and nor does an agent change a refusal of its');
    verdict = 'allow';

    const child = delegations.grant({
      delegator: dnA,
      delegate: urnB,
      sponsor: 'uid=bob,ou=users,' + HOOK,
      parent: parentId,
      scopes: ['payroll.read'],
      heldScopes: ['payroll.read'],
      depth: 1,
      expiresAt: SOONER, operations: ['read']
    });
    t.check(child.ok === true && child.authority === false,
      '11. the child hop is granted', JSON.stringify(child));
    const childId = child.ok === true ? child.relationship.id : '';
    const forward = ask({
      subject: urnA,
      actor: urnB,
      scopes: ['payroll.read']
    });
    t.check(child.ok === true && forward.ok === true &&
      forward.hop === childId &&
      forward.scopes.join(',') === 'payroll.read',
      '11. the child hop is allowed in that direction',
      JSON.stringify(forward));
    refused(ask({
      subject: urnB,
      actor: urnA,
      scopes: ['payroll.read']
    }), DIRECTION_CODE, DIRECTION,
      '11. the child hop does not cover the parent');

    const suspended = delegations.suspend(childId);
    t.check(suspended.ok === true &&
      suspended.relationship.status === 'suspended',
      '11. the child relationship is suspended',
      JSON.stringify(suspended));
    refused(ask({
      subject: urnA,
      actor: urnB,
      scopes: ['payroll.read']
    }), DIRECTION_CODE, NOT_LIVE,
      '11. a suspended hop is not live');
    const byAgent = delegations.resume(urnA);
    expect(t, byAgent, DIRECTION_CODE, DIRECTION,
      '11. resuming an agent id does not resume the relationship');
    refused(ask({
      subject: urnA,
      actor: urnB,
      scopes: ['payroll.read']
    }), DIRECTION_CODE, NOT_LIVE,
      '11. the hop stays suspended after the agent id is resumed');
    const resumed = delegations.resume(childId);
    t.check(resumed.ok === true &&
      resumed.relationship.status === 'active',
      '11. resume takes the relationship id', JSON.stringify(resumed));
    const again = ask({
      subject: urnA,
      actor: urnB,
      scopes: ['payroll.read']
    });
    t.check(again.ok === true && again.hop === childId,
      '11. the resumed relationship is live again',
      JSON.stringify(again));

    const revoked = delegations.revoke(parentId);
    t.check(revoked.ok === true &&
      revoked.relationship.status === 'revoked',
      '11. revoking the parent stores it revoked',
      JSON.stringify(revoked));
    const childNow = delegations.read(childId);
    t.check(childNow.ok === true &&
      childNow.relationship.status === 'revoked',
      '11. the child is stored revoked with the parent',
      JSON.stringify(childNow));
    const revive = delegations.resume(urnB);
    expect(t, revive, DIRECTION_CODE, DIRECTION,
      '11. resuming the delegate\'s agent id revives nothing');
    const reviveChild = delegations.resume(childId);
    expect(t, reviveChild, EXPIRED_CODE, EXPIRED,
      '11. a revoked child is not resumed by its relationship id');
    refused(ask({
      subject: urnA,
      actor: urnB,
      scopes: ['payroll.read']
    }), EXPIRED_CODE, EXPIRED,
      '11. the revoked child is refused at use');
    parentId = '';
  } finally {
    if (parentId) {
      delegations.revoke(parentId);
    }
  }
  log.debug('Leaving policyHook().');
}

// How long a list may be, for a person's delegation and a passed-on one.
function longLists(t) {
  log.debug('Entering longLists().');
  t.log.info('=== 12. how long a list may be ===');
  const made = engine();
  const eng = made.eng;
  const words = (n) => Array.from({ length: n }, (_, i) => 'v' + i);
  const agent = (_, i) => 'urn:uuid:00000000-0000-4000-8000-' +
    String(i).padStart(12, '0');
  const lists = { scopes: words, audiences: words, resources: words,
    operations: words, heldScopes: words,
    delegates: (n) => Array.from({ length: n }, agent) };
  const top = grant(eng, { depth: 2, delegates: [AGENT_B] });
  Object.keys(lists).forEach(function (name) {
    expect(t, grant(eng, { delegate: AGENT_C, [name]: lists[name](65) }),
      LONG_CODE, LONG, '12. 65 ' + name);
    expect(t, eng.grant({ parent: top.relationship.id, delegator: AGENT_A,
      delegate: AGENT_B, sponsor: SPONSOR, [name]: lists[name](65) }),
    LONG_CODE, LONG, '12. 65 ' + name + ' passed on');
  });
  // grant() itself refuses, whatever the policy would say: here it permits
  // everything, and a list of 64 is stored.
  const open = function () {
    const one = engine();
    one.top = grant(one.eng, { depth: 2, delegates: [AGENT_B] }).relationship;
    one.eng.judge = () => ({ ok: true, kept: [{}], dropped: [] });
    return one;
  };
  Object.keys(lists).forEach(function (name) {
    [false, true].forEach(function (passed) {
      const one = open();
      const what = name + (passed ? ' passed on' : '');
      const before = one.store.stats.writes;
      const got = grant(one.eng, Object.assign({ [name]: lists[name](65) },
        passed ? { parent: one.top.id, delegator: AGENT_A, delegate: AGENT_B }
          : { delegate: AGENT_C }));
      expect(t, got, LONG_CODE, LONG, '12. grant() refuses 65 ' + what);
      t.equal(one.store.stats.writes, before,
        '12. and stores nothing: ' + what);
    });
  });
  t.equal(grant(open().eng, { delegate: AGENT_C, scopes: words(64) }).ok,
    true, '12. which that policy lets through at 64');
  expect(t, grant(eng, { delegate: AGENT_C, resources: ['x'.repeat(1025)] }),
    LONG_CODE, LONG, '12. one value that is too long');
  const most = grant(eng, { delegate: AGENT_C, scopes: words(64),
    heldScopes: words(64), audiences: words(64),
    resources: words(63).concat('x'.repeat(1024)), operations: words(64) });
  t.check(most.ok === true, '12. the most there may be',
          JSON.stringify(most).slice(0, 300));
  const id = most.relationship.id;
  made.store.read(id).scopes = words(65);
  expect(t, eng.liveById(id), LONG_CODE, LONG,
    '12. a stored row with more is not live');
  t.check(eng.read(id).relationship.scopes.length === 65,
    '12. it can be read');
  t.check(eng.revoke(id).ok === true &&
    eng.read(id).relationship.status === 'revoked', '12. and ended');
  log.debug('Leaving longLists().');
}

async function run(t) {
  log.debug('Entering run().');
  t.equal(delegations.instanceOrigin(), 'default',
    'the module builds its transitional instance');
  t.check(typeof delegations.live === 'function' &&
    typeof delegations.intersect === 'function' &&
    typeof delegations.AgentDelegations === 'function',
    'live and intersect are exported');
  oneWay(t);
  widen(t);
  depth(t);
  cycle(t);
  cascade(t);
  resumeDoesNotRevive(t);
  expiry(t);
  intersection(t);
  held(t);
  reviewed(t);
  policyHook(t);
  await unreadable(t);
  longLists(t);
  cap(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_delegations',
  describe: 'Delegation relationships (#3028): one direction, no ' +
    'widening, depth, cycles, cascade revoke, intersection, and the ' +
    'issuance hook',
  run: require('./tools/operation_classes').during('read=read',
    require('./tools/delegators_hold_all').during(
      require('./tools/agents_all_registered').during(run)))
};
