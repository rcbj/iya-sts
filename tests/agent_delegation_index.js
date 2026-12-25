// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_delegation_index.js
//
// ===========================================================================
// DELEGATOR AND SPONSOR INDEXES (#3028).
//
// suspendDelegations, revokeDelegations and sponsorWent used to read
// every relationship. They now read the delegate index, the delegator
// index, and the sponsor index. list() stays the full read and is not
// asked. A second instance does not see the first instance's maps.
// The calls grant nothing.
//
// 1. A live row where the agent is only the delegate is suspended.
//    A third agent's row is not. list is not called.
// 2. A live row where the agent is only the delegator is suspended.
// 3. revokeDelegations revokes both directions and does not list.
//    An already revoked row is not revoked again.
// 4. sponsorWent suspends a live row with that sponsor and does not
//    suspend a row that only names that principal as delegator. It
//    does not list.
// 5. Writing a row again with another delegator or sponsor moves
//    that index. The old key no longer returns it. The new key does.
// 6. A second AgentDelegations instance does not see the first
//    instance's rows.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const delegations = require('../common/agent_delegations');
// The transmitter, which the first event would load, and the embedded
// directory with it: a row granted before the directory exists is not in it.
require('../ssf/ssf');
const signals = require('../ssf/agent_signals');
const Agents = require('../common/agents').Agents;

const log = require('bunyan').createLogger({
  name: 'agent_delegation_index',
  level: process.env.LOG_LEVEL || 'info'
});

const FUTURE = '2099-01-01T00:00:00Z';
const PAST = '2000-01-01T00:00:00Z';

function person(tag) {
  log.debug('Entering person().');
  const dn = 'uid=' + tag + '-' + nodeCrypto.randomUUID() +
    ',ou=users,dc=idx,dc=example';
  log.debug('Leaving person().');
  return dn;
}

function agent() {
  log.debug('Entering agent().');
  const id = nodeCrypto.randomUUID();
  log.debug('Leaving agent().');
  return id;
}

function urn(id) {
  log.debug('Entering urn().');
  const text = 'urn:uuid:' + id;
  log.debug('Leaving urn().');
  return text;
}

function grant(body) {
  log.debug('Entering grant().');
  const result = delegations.grant(Object.assign({
    scopes: ['payroll.read'],
    heldScopes: ['payroll.read'],
    expiresAt: FUTURE
  }, body || {}));
  log.debug('Leaving grant().');
  return result;
}

function keep(created, result) {
  log.debug('Entering keep().');
  const id = result && result.relationship && result.relationship.id;
  if (id) {
    created.push(id);
  }
  log.debug('Leaving keep().');
  return id || '';
}

function statusOf(id) {
  log.debug('Entering statusOf().');
  const read = id ? delegations.read(id) : null;
  const status = read && read.relationship ?
    read.relationship.status : '';
  log.debug('Leaving statusOf().');
  return status;
}

function registerOf() {
  log.debug('Entering registerOf().');
  const register = new Agents({ log: log });
  log.debug('Leaving registerOf().');
  return register;
}

// The delegation register signals its own changes, whichever door made them.
// Returns what puts the real one back.
function watch(seen) {
  log.debug('Entering watch().');
  const real = signals.emit;
  signals.emit = function (event) {
    seen.push(String(event.type) + ' ' + String(event.subject));
    return real.apply(this, arguments);
  };
  log.debug('Leaving watch().');
  return function () {
    signals.emit = real;
  };
}

function memory() {
  log.debug('Entering memory().');
  const rows = new Map();
  const api = {
    list: function () {
      const out = [];
      rows.forEach(function (row) {
        out.push(JSON.parse(JSON.stringify(row)));
      });
      return out;
    },
    write: function (row) {
      rows.set(row.id, JSON.parse(JSON.stringify(row)));
    },
    read: function (id) {
      if (!rows.has(id)) {
        return null;
      }
      return JSON.parse(JSON.stringify(rows.get(id)));
    },
    delete: function (id) {
      rows.delete(id);
    }
  };
  log.debug('Leaving memory().');
  return api;
}

function opened() {
  log.debug('Entering opened().');
  const store = memory();
  const eng = new delegations.AgentDelegations({
    log: log,
    // This file's agents are names only.
    registered: () => true,
    store: store
  });
  log.debug('Leaving opened().');
  return { eng: eng, store: store };
}

function plant(eng, body) {
  log.debug('Entering plant().');
  const result = eng.grant(Object.assign({
    scopes: ['payroll.read'],
    heldScopes: ['payroll.read'],
    expiresAt: FUTURE
  }, body || {}));
  log.debug('Leaving plant().');
  return result;
}

function rewrite(eng, store, id, patch) {
  log.debug('Entering rewrite().');
  const row = store.read(id);
  const next = JSON.parse(JSON.stringify(row));
  const keys = Object.keys(patch);
  for (let i = 0; i < keys.length; i++) {
    next[keys[i]] = patch[keys[i]];
  }
  eng.writeRow(next);
  log.debug('Leaving rewrite().');
}

function hasId(answer, id) {
  log.debug('Entering hasId().');
  const rows = answer && Array.isArray(answer.relationships) ?
    answer.relationships : [];
  let yes = false;
  for (let i = 0; i < rows.length; i++) {
    if (rows[i] && rows[i].id === id) {
      yes = true;
    }
  }
  log.debug('Leaving hasId().');
  return yes;
}

function delegateOnly(t, created, state) {
  log.debug('Entering delegateOnly().');
  t.log.info('=== 1. the delegate is suspended ===');
  const before = state.lists;
  const agentA = agent();
  const agentC = agent();
  const mine = grant({
    delegator: person('del'),
    delegate: urn(agentA),
    sponsor: person('sp'), operations: ['read']
  });
  const theirs = grant({
    delegator: person('other'),
    delegate: urn(agentC),
    sponsor: person('spb'), operations: ['read']
  });
  const mineId = keep(created, mine);
  const theirId = keep(created, theirs);
  const seen = [];
  const register = registerOf();
  const unwatch = watch(seen);
  let threw = '';
  try {
    register.suspendDelegations(agentA);
  } catch (e) {
    // suspendDelegations has to catch its own read. A throw is not
    // a suspended row, so the error is recorded and the check fails
    // an escaping throw.
    log.debug('Caught in delegateOnly(): ' + ((e && e.message) || e));
    threw = (e && e.message) || String(e);
  } finally {
    unwatch();
  }
  const mineStatus = statusOf(mineId);
  const theirStatus = statusOf(theirId);
  const signal = 'delegation-suspended ' + mineId;
  const otherSignal = 'delegation-suspended ' + theirId;
  t.check(!threw && mine.ok === true && theirs.ok === true &&
    mine.authority === false && theirs.authority === false &&
    mineId && theirId && mineId !== theirId &&
    state.lists === before &&
    mineStatus === 'suspended' && theirStatus === 'active' &&
    seen.indexOf(signal) >= 0 && seen.indexOf(otherSignal) < 0,
    '1. a live row where the agent is only the delegate is ' +
      'suspended, a third agent is not, and the register is not listed',
    JSON.stringify({
      threw: threw,
      mine: mineStatus,
      theirs: theirStatus,
      lists: state.lists,
      seen: seen
    }));
  log.debug('Leaving delegateOnly().');
}

function delegatorOnly(t, created, state) {
  log.debug('Entering delegatorOnly().');
  t.log.info('=== 2. the delegator is suspended ===');
  const before = state.lists;
  const agentA = agent();
  const agentB = agent();
  const parent = grant({
    delegator: person('from'),
    delegate: urn(agentA),
    sponsor: person('sp2'),
    depth: 2,
    delegates: [urn(agentB)], operations: ['read']
  });
  const parentId = keep(created, parent);
  let child = { ok: false };
  if (parent.ok === true) {
    child = grant({
      delegator: urn(agentA),
      delegate: urn(agentB),
      sponsor: person('sp2b'),
      parent: parentId,
      delegates: [], operations: ['read']
    });
  }
  const childId = keep(created, child);
  const seen = [];
  const register = registerOf();
  const unwatch = watch(seen);
  let threw = '';
  try {
    register.suspendDelegations(agentA);
  } catch (e) {
    log.debug('Caught in delegatorOnly(): ' +
      ((e && e.message) || e));
    threw = (e && e.message) || String(e);
  } finally {
    unwatch();
  }
  const childDelegator = child.relationship &&
    child.relationship.delegator;
  const childDelegate = child.relationship &&
    child.relationship.delegate;
  t.check(!threw && parent.ok === true && child.ok === true &&
    child.authority === false &&
    parentId && childId && parentId !== childId &&
    childDelegator === urn(agentA) &&
    childDelegate === urn(agentB) &&
    state.lists === before &&
    statusOf(childId) === 'suspended' &&
    seen.indexOf('delegation-suspended ' + childId) >= 0,
    '2. a live row where the agent is only the delegator is suspended',
    JSON.stringify({
      threw: threw,
      child: statusOf(childId),
      parent: statusOf(parentId),
      childOk: child.ok,
      errors: child.errors,
      lists: state.lists,
      seen: seen
    }));
  log.debug('Leaving delegatorOnly().');
}

function bothWays(t, created, state) {
  log.debug('Entering bothWays().');
  t.log.info('=== 3. revoke both directions ===');
  const before = state.lists;
  const agentA = agent();
  const agentB = agent();
  const already = grant({
    delegator: person('rev'),
    delegate: urn(agentA),
    sponsor: person('sp3'), operations: ['read']
  });
  const alreadyId = keep(created, already);
  if (alreadyId) {
    delegations.revoke(alreadyId);
  }
  const live = grant({
    delegator: person('rev2'),
    delegate: urn(agentA),
    sponsor: person('sp3b'),
    depth: 2,
    delegates: [urn(agentB)], operations: ['read']
  });
  const liveId = keep(created, live);
  let child = { ok: false };
  if (live.ok === true) {
    child = grant({
      delegator: urn(agentA),
      delegate: urn(agentB),
      sponsor: person('sp3c'),
      parent: liveId,
      delegates: [], operations: ['read']
    });
  }
  const childId = keep(created, child);
  const called = [];
  const real = delegations.revoke;
  delegations.revoke = function (id) {
    called.push(id);
    return real.call(delegations, id);
  };
  const seen = [];
  const register = registerOf();
  const unwatch = watch(seen);
  let threw = '';
  try {
    register.revokeDelegations(agentA);
  } catch (e) {
    log.debug('Caught in bothWays(): ' + ((e && e.message) || e));
    threw = (e && e.message) || String(e);
  } finally {
    delegations.revoke = real;
    unwatch();
  }
  t.check(!threw && already.ok === true && live.ok === true &&
    child.ok === true && child.authority === false &&
    alreadyId && liveId && childId &&
    state.lists === before &&
    called.indexOf(alreadyId) < 0 &&
    called.indexOf(liveId) >= 0 &&
    called.indexOf(childId) >= 0 &&
    statusOf(alreadyId) === 'revoked' &&
    statusOf(liveId) === 'revoked' &&
    statusOf(childId) === 'revoked' &&
    seen.indexOf('delegation-revoked ' + alreadyId) < 0 &&
    seen.indexOf('delegation-revoked ' + liveId) >= 0 &&
    seen.indexOf('delegation-revoked ' + childId) >= 0,
    '3. revokeDelegations revokes both directions, does not revoke ' +
      'an already revoked row again, and does not list the register',
    JSON.stringify({
      threw: threw,
      called: called,
      already: statusOf(alreadyId),
      live: statusOf(liveId),
      child: statusOf(childId),
      childOk: child.ok,
      errors: child.errors,
      lists: state.lists,
      seen: seen
    }));
  log.debug('Leaving bothWays().');
}

function sponsorOnly(t, created, state) {
  log.debug('Entering sponsorOnly().');
  t.log.info('=== 4. the sponsor, not the delegator ===');
  const before = state.lists;
  // Somebody of the directory: a relationship names who has the DN.
  const sponsorName = 'sponsor-' + nodeCrypto.randomUUID();
  const sponsorAsked = require('../ldap/ldap_server').createUser(sponsorName, {
    invent: false, attributes: { cn: sponsorName, givenName: 'Spo',
      sn: 'Nsor', mail: sponsorName + '@example.test' } }).dn.toLowerCase();
  const sponsorMixed = sponsorAsked.replace('uid=sponsor', 'uid=Sponsor');
  const named = grant({
    delegator: person('s4'),
    delegate: urn(agent()),
    sponsor: sponsorMixed, operations: ['read']
  });
  const onlyDelegator = grant({
    delegator: sponsorAsked,
    delegate: urn(agent()),
    sponsor: person('s4b'), operations: ['read']
  });
  const namedId = keep(created, named);
  const delegatorId = keep(created, onlyDelegator);
  const seen = [];
  const register = registerOf();
  const unwatch = watch(seen);
  let threw = '';
  try {
    register.sponsorWent(sponsorAsked);
  } catch (e) {
    log.debug('Caught in sponsorOnly(): ' + ((e && e.message) || e));
    threw = (e && e.message) || String(e);
  } finally {
    unwatch();
  }
  t.check(!threw && named.ok === true && onlyDelegator.ok === true &&
    named.authority === false && onlyDelegator.authority === false &&
    namedId && delegatorId &&
    state.lists === before &&
    statusOf(namedId) === 'suspended' &&
    statusOf(delegatorId) === 'active' &&
    seen.indexOf('delegation-suspended ' + namedId) >= 0 &&
    seen.indexOf('delegation-suspended ' + delegatorId) < 0,
    '4. sponsorWent suspends the live row with that sponsor, leaves ' +
      'a row that only names them as delegator, and does not list',
    JSON.stringify({
      threw: threw,
      named: statusOf(namedId),
      delegator: statusOf(delegatorId),
      lists: state.lists,
      seen: seen,
      namedOk: named.ok,
      delegatorOk: onlyDelegator.ok,
      errors: named.errors || onlyDelegator.errors
    }));
  log.debug('Leaving sponsorOnly().');
}

function moved(t) {
  log.debug('Entering moved().');
  t.log.info('=== 5. an update moves the index ===');
  const made = opened();
  const eng = made.eng;
  const store = made.store;
  const first = person('m1');
  const second = person('m2');
  const sponsorA = person('sa');
  const sponsorB = person('sb');
  const delegate = urn(agent());
  const granted = plant(eng, {
    delegator: first,
    delegate: delegate,
    sponsor: sponsorA, operations: ['read']
  });
  const id = granted.relationship && granted.relationship.id;
  let failed = '';
  let oldDelegator = null;
  let newDelegator = null;
  let sponsorStill = null;
  let oldSponsor = null;
  let newSponsor = null;
  let delegatorKept = null;
  let expired = null;
  let revoked = null;
  let cleared = null;
  let emptyAsk = null;
  let dropped = null;
  let client = null;
  let stillDelegate = null;
  try {
    const before = eng.delegatesOf(first);
    const sponsorBefore = eng.sponsoredBy(sponsorA);
    rewrite(eng, store, id, { delegator: second });
    oldDelegator = eng.delegatesOf(first);
    newDelegator = eng.delegatesOf(second);
    sponsorStill = eng.sponsoredBy(sponsorA);
    rewrite(eng, store, id, { sponsor: sponsorB });
    oldSponsor = eng.sponsoredBy(sponsorA);
    newSponsor = eng.sponsoredBy(sponsorB);
    delegatorKept = eng.delegatesOf(second);
    rewrite(eng, store, id, { expiresAt: PAST });
    expired = eng.delegatesOf(second);
    const revokedRow = eng.revoke(id);
    revoked = eng.delegatesOf(second);
    t.check(typeof eng.writeRow === 'function' &&
      granted.ok === true && granted.authority === false && id &&
      before.ok === true && before.authority === false &&
      hasId(before, id) && hasId(sponsorBefore, id) &&
      oldDelegator.authority === false && !hasId(oldDelegator, id) &&
      newDelegator.ok === true && newDelegator.authority === false &&
      hasId(newDelegator, id) && hasId(sponsorStill, id) &&
      !hasId(oldSponsor, id) && hasId(newSponsor, id) &&
      newSponsor.authority === false && hasId(delegatorKept, id) &&
      hasId(expired, id) && expired.authority === false &&
      revokedRow.ok === true && hasId(revoked, id) &&
      revoked.authority === false,
      '5. updating the delegator or the sponsor moves that index, ' +
        'and a revoked or expired row stays',
      JSON.stringify({
        id: id,
        granted: granted.ok,
        oldDelegator: hasId(oldDelegator, id),
        newDelegator: hasId(newDelegator, id),
        oldSponsor: hasId(oldSponsor, id),
        newSponsor: hasId(newSponsor, id),
        expired: hasId(expired, id),
        revoked: hasId(revoked, id)
      }));
    rewrite(eng, store, id, { sponsor: '' });
    cleared = eng.sponsoredBy(sponsorB);
    emptyAsk = eng.sponsoredBy('');
    rewrite(eng, store, id, { delegator: 'payroll-client' });
    dropped = eng.delegatesOf(second);
    client = eng.delegatesOf('payroll-client');
    stillDelegate = eng.delegatorsOf(delegate);
    t.check(!hasId(cleared, id) && emptyAsk.ok === true &&
      emptyAsk.authority === false &&
      Array.isArray(emptyAsk.relationships) &&
      emptyAsk.relationships.length === 0 &&
      !hasId(dropped, id) && client.ok === true &&
      client.authority === false && !hasId(client, id) &&
      hasId(stillDelegate, id) && stillDelegate.authority === false,
      '5. a row with no sponsor, or a delegator that is not a party, ' +
        'is not filed',
      JSON.stringify({
        cleared: hasId(cleared, id),
        empty: emptyAsk.relationships && emptyAsk.relationships.length,
        dropped: hasId(dropped, id),
        client: hasId(client, id),
        delegate: hasId(stillDelegate, id)
      }));
  } catch (e) {
    // A write that throws did not move the index. The check records
    // it instead of failing the file.
    log.debug('Caught in moved(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
    t.check(false,
      '5. updating the delegator or the sponsor moves that index, ' +
        'and a revoked or expired row stays',
      failed);
  }
  log.debug('Leaving moved().');
}

function separate(t) {
  log.debug('Entering separate().');
  t.log.info('=== 6. a second instance ===');
  const one = opened();
  const two = opened();
  const who = person('iso');
  const sponsor = person('iso-s');
  const delegate = urn(agent());
  const granted = plant(one.eng, {
    delegator: who,
    delegate: delegate,
    sponsor: sponsor, operations: ['read']
  });
  const id = granted.relationship && granted.relationship.id;
  const first = one.eng.delegatesOf(who);
  const second = two.eng.delegatesOf(who);
  const secondSponsor = two.eng.sponsoredBy(sponsor);
  const secondDelegate = two.eng.delegatorsOf(delegate);
  const again = one.eng.delegatesOf(who);
  const listed = two.eng.list();
  const length = listed.relationships ? listed.relationships.length : -1;
  t.check(granted.ok === true && granted.authority === false && id &&
    hasId(first, id) && first.authority === false &&
    second.ok === true && second.authority === false &&
    !hasId(second, id) &&
    secondSponsor.ok === true && !hasId(secondSponsor, id) &&
    secondDelegate.ok === true && !hasId(secondDelegate, id) &&
    hasId(again, id) &&
    listed.ok === true && listed.authority === false && length === 0,
    '6. a second AgentDelegations instance does not see the first ' +
      'instance\'s rows',
    JSON.stringify({
      id: id,
      first: hasId(first, id),
      second: hasId(second, id),
      again: hasId(again, id),
      listed: length
    }));
  log.debug('Leaving separate().');
}

function run(t) {
  log.debug('Entering run().');
  const created = [];
  const state = { lists: 0 };
  const realList = delegations.list;
  const realRevoke = delegations.revoke;
  delegations.list = function () {
    state.lists += 1;
    return realList.call(delegations);
  };
  try {
    delegateOnly(t, created, state);
    delegatorOnly(t, created, state);
    bothWays(t, created, state);
    sponsorOnly(t, created, state);
    moved(t);
    separate(t);
    t.check(state.lists === 0,
      'the delegation register was not listed',
      String(state.lists));
  } finally {
    delegations.list = realList;
    delegations.revoke = realRevoke;
    created.forEach(function (id) {
      try {
        delegations.revoke(id);
      } catch (e) {
        // One id that cannot be revoked must not skip the rest, or
        // the singleton keeps a live row after this file.
        log.debug('Caught in run(): ' + ((e && e.message) || e));
      }
    });
  }
  t.check(delegations.list === realList &&
    delegations.revoke === realRevoke,
    'list and revoke are restored',
    'restored');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_delegation_index',
  describe: 'Delegation suspend, revoke, and sponsor departure read ' +
    'one side\'s index, not every relationship (#3028)',
  run: require('./tools/delegators_hold_all').during(
    require('./tools/agents_all_registered').during(run))
};
