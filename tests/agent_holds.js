// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_holds.js
//
// ===========================================================================
// RESTRICTION HOLDS (#3028, section 14), in process.
//
// The real store, not a stub and not a scan of its source. A hold
// names an agent-host id from the list the caller passes. A missing
// host is a refusal, not a pass. The actor is the caller argument.
// Restore reads the row; one already restored is refused and tells
// nobody, and of several at once one succeeds. A hold covers every agent
// of its person on its host. The standing approvals under it are read
// from their register and never from the body. A change emits a signal
// and tells people; a throw from either does not undo the hold. Who is
// told, and by mail, is `tests/agent_notices.js`'s.
// ===========================================================================

delete process.env.CONFIG_FILE;

const holds = require('../common/agent_holds');
const ownClaims = require('./tools/own_claims');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_holds',
  level: process.env.LOG_LEVEL || 'info' });

const NAME_HOST = 'Name the agent host.';
const NAME_HOSTS = 'Name the agent hosts.';
const NOT_HOST = 'That host is not an agent host.';
const NAME_TEXT = 'A hold names an agent-host id, not free text.';
const NAME_CALLER = 'Name the caller.';
const NAME_USER = 'Name the user.';
const NAME_AGENT = 'Name the agent.';
const NAME_HOLD = 'Name the hold.';
const NO_HOLD = 'No such hold.';
const FULL = 'This realm has no room for another hold. Lift one ' +
  'first.';
const HELD = 'That agent is held on this host.';
const CODE_HOST = 'STS-AGENT-0215';
const CODE_HOSTS = 'STS-AGENT-0216';
const CODE_NOT_HOST = 'STS-AGENT-0217';
const CODE_TEXT = 'STS-AGENT-0224';
const CODE_CALLER = 'STS-AGENT-0218';
const CODE_USER = 'STS-AGENT-0219';
const CODE_AGENT = 'STS-AGENT-0220';
const CODE_HOLD = 'STS-AGENT-0221';
const CODE_NO_HOLD = 'STS-AGENT-0222';
const CODE_FULL = 'STS-AGENT-0311';
const CODE_HELD = 'STS-AGENT-0223';
const CODE_CLEARED = 'STS-AGENT-0466';
const CODE_AGAIN = 'STS-AGENT-0467';
const CODE_UNCONFIRMED = 'STS-AGENT-0468';
const CLEARED = 'That hold is already lifted.';
const AGAIN = 'The hold was placed again or lifted while this was ' +
  'asked. Read it again.';
const UNCONFIRMED = 'The lifting could not be confirmed, so the hold ' +
  'stays.';
const NOW = 1700000000000;
const HOLD_CAP = 10000;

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
  t.check(codeOf(result) === code && result && result.ok === false &&
    errors && errors.length === 1 && errors[0] === sentence &&
    clean(result), what, JSON.stringify(result));
  log.debug('Leaving expect().');
}

function hostList() {
  log.debug('Entering hostList().');
  const list = [{ id: 'Host-1' }, { id: 'Host-2' }];
  log.debug('Leaving hostList().');
  return list;
}

// The register of standing approvals: alice has two on Host-1.
function standing(userId, hostId) {
  log.debug('Entering standing().');
  log.debug('Leaving standing().');
  return userId === 'alice' && hostId === 'Host-1'
    ? ['keep-me', 'also'] : [];
}

function fresh(realm) {
  log.debug('Entering fresh().');
  const Store = holds.constructor;
  const store = new Store({
    holds: Store.localStore(),
    // Any name is somebody's: these cases are the store's own.
    person: String,
    dnOf: String,
    log: log,
    errorCodes: errorCodes,
    realms: {
      currentId: function () {
        return realm || 'realm-a';
      }
    },
    now: function () {
      return NOW;
    },
    standing: standing,
    // The default hook mails. These cases place thousands of rows,
    // so the hook here records nothing. The notify case covers the
    // real hook.
    notify: function () {
      log.debug('This store records the act without the info hook.');
    },
    // The default emitter announces every place, and these invented
    // people name nobody, so each place logged a refusal to send. The
    // signal cases below give a store an emitter of their own.
    signals: {
      emit: function () {
        log.debug('This store records the act without a signal.');
      }
    }
  });
  log.debug('Leaving fresh().');
  return store;
}

async function placeFor(store, user, agent, approvals, caller) {
  log.debug('Entering await placeFor().');
  const body = {
    userId: user,
    hostId: '  HOST-1 ',
    hosts: hostList(),
    actor: 'forged',
    status: 'cleared',
    at: 1,
    realm: 'somewhere-else',
    standingApprovalIds: approvals
  };
  if (agent) {
    body.agentId = agent;
  }
  const placed = await store.place(body, caller || 'ada');
  log.debug('Leaving await placeFor().');
  return placed;
}

async function run(t) {
  log.debug('Entering run().');
  t.log.info('=== 1. the host is an agent-host id ===');
  await hostId(t);
  t.log.info('=== 2. the actor is the caller ===');
  await actor(t);
  t.log.info('=== 3. restore reads the row ===');
  await restored(t);
  await raced(t);
  t.log.info('=== 4. check refuses a held agent ===');
  await checked(t);
  t.log.info('=== 5. a full store still accepts a place ===');
  await capped(t);
  t.log.info('=== 6. another store and another realm ===');
  await separated(t);
  t.log.info('=== 7. a signal and a notification follow the act ===');
  await signalled(t);
  log.debug('Leaving run().');
}

async function hostId(t) {
  log.debug('Entering hostId().');
  const store = fresh();
  expect(t, await store.place({ actor: 'ada' }), CODE_HOST, NAME_HOST,
    '1a. a missing host is refused, and the body actor is not enough');
  expect(t, await store.place({ hostId: '   ', hosts: hostList(),
    userId: 'alice' }, 'ada'), CODE_HOST, NAME_HOST,
    '1b. a blank host is missing');
  expect(t, await store.place({ hostId: 'Host-1', userId: 'alice' }, 'ada'),
    CODE_HOSTS, NAME_HOSTS,
    '1c. a missing host list is refused');
  expect(t, await store.place({ hostId: 'Host-1', hosts: ['Host-1'],
    userId: 'alice' }, 'ada'), CODE_TEXT, NAME_TEXT,
    '1d. a list of free text is not a host list');
  expect(t, await store.place({ hostId: { id: 'Host-1' }, hosts: hostList(),
    userId: 'alice' }, 'ada'), CODE_TEXT, NAME_TEXT,
    '1e. a host object is not a host id');
  expect(t, await store.place({ hostId: 'Host-9', hosts: hostList(),
    userId: 'alice' }, 'ada'), CODE_NOT_HOST, NOT_HOST,
    '1f. an id that is not in the list is refused');
  expect(t, store.check({ agentId: 'agent-1', hosts: hostList(),
    holdId: 'missing' }), CODE_HOST, NAME_HOST,
    '1g. check does not skip a missing host, even with a hold id');
  expect(t, store.check({ agentId: 'agent-1', hostId: 'Host-1',
    holdId: 'missing' }), CODE_HOSTS, NAME_HOSTS,
    '1h. check does not skip a missing host list');
  expect(t, store.check({ agentId: 'agent-1', hostId: 'Host-9',
    hosts: hostList(), holdId: 'missing', at: 0 }), CODE_NOT_HOST,
    NOT_HOST, '1i. check does not treat an unknown host as no hold');
  const open = store.check({
    agentId: 'agent-1',
    hostId: 'Host-1',
    hosts: hostList(),
    at: 0
  });
  t.check(open.ok === true && open.held === false &&
    open.status === 'none' && clean(open),
    '1j. a refusal did not leave a hold behind', JSON.stringify(open));
  log.debug('Leaving hostId().');
}

async function actor(t) {
  log.debug('Entering actor().');
  const store = fresh();
  expect(t, await store.place({ hostId: 'Host-1', hosts: hostList(),
    userId: 'alice', actor: 'forged' }), CODE_CALLER, NAME_CALLER,
    '2a. a missing caller is refused, even when the body names one');
  expect(t, await store.place({ hostId: 'Host-1', hosts: hostList(),
    actor: 'ada' }, 'ada'), CODE_USER, NAME_USER,
    '2b. a missing user is refused');
  const placed = await placeFor(store, 'alice', 'agent-1',
    ['keep-me', 'also'], { name: 'ada', sub: 'urn:uuid:other' });
  const hold = placed.ok ? placed.hold : null;
  const event = hold && hold.events && hold.events[0];
  t.check(placed.ok === true && hold && hold.actor === 'ada' &&
    hold.actor !== 'forged' && hold.status === 'held' &&
    hold.hostId === 'Host-1' && hold.realm === 'realm-a' &&
    hold.userId === 'alice' && event && event.actor === 'ada' &&
    event.at === NOW && event.status === 'held' &&
    event.action === 'place' &&
    JSON.stringify(hold.standingApprovalIds) ===
      JSON.stringify(['keep-me', 'also']),
    '2c. place records the caller, the list\'s host id, and the ' +
      'server clock', JSON.stringify(placed));
  const forgedIds = await placeFor(store, 'bob', 'agent-1', ['forged'], 'ada');
  t.check(forgedIds.ok === true &&
    JSON.stringify(forgedIds.hold.standingApprovalIds) === '[]' &&
    !('agentIds' in forgedIds.hold),
  '2c-i. approvals on the body are not the hold\'s, and it lists no agent',
  JSON.stringify(forgedIds));
  const bySub = await placeFor(store, 'bob', 'agent-2', ['one'],
    { sub: 'urn:uuid:op' });
  t.check(bySub.ok === true && bySub.hold.actor === 'urn:uuid:op',
    '2d. a caller with no name is recorded by sub',
    JSON.stringify(bySub));
  log.debug('Leaving actor().');
}

async function restored(t) {
  log.debug('Entering restored().');
  const store = fresh();
  const placed = await placeFor(store, 'alice', 'agent-1',
    ['keep-me', 'also']);
  const id = placed.ok ? placed.hold.id : '';
  expect(t, await store.restore({ hosts: hostList() }, 'bea'), CODE_HOLD,
    NAME_HOLD, '3a. restore without a hold id is refused');
  expect(t, await store.restore({ holdId: 'no-such', hosts: hostList() },
    'bea'), CODE_NO_HOLD, NO_HOLD,
    '3b. an unknown hold id is refused');
  expect(t, await store.restore({ holdId: id }, 'bea'), CODE_HOSTS,
    NAME_HOSTS, '3c. restore does not skip a missing host list');
  const still = store.get(id);
  t.check(still.ok === true && still.hold.status === 'held',
    '3d. a refused restore leaves the hold in place',
    JSON.stringify(still));
  expect(t, await store.restore({ holdId: id, hosts: [{ id: 'Host-2' }],
    status: 'cleared' }, 'bea'), CODE_NOT_HOST, NOT_HOST,
    '3e. restore refuses when the stored host is not in the list');
  const dropped = store.get(id);
  t.check(dropped.ok === true && dropped.hold.status === 'held' &&
    JSON.stringify(dropped.hold.standingApprovalIds) ===
      JSON.stringify(['keep-me', 'also']),
    '3f. a host miss does not clear the hold or its approvals',
    JSON.stringify(dropped));
  const cleared = await store.restore({
    holdId: id,
    hosts: hostList(),
    hostId: 'Host-2',
    status: 'held',
    actor: 'forged',
    standingApprovalIds: []
  }, 'bea');
  const again = await store.restore({
    holdId: id,
    hosts: hostList(),
    status: 'held'
  }, 'cara');
  expect(t, again, CODE_CLEARED, CLEARED,
    '3g. a hold already restored is refused, whatever the body says');
  const read = store.get(id);
  const ids = '["keep-me","also"]';
  t.check(cleared.ok === true && cleared.hold.status === 'cleared' &&
    cleared.hold.actor === 'bea' &&
    JSON.stringify(cleared.hold.standingApprovalIds) === ids &&
    read.ok === true && read.hold.status === 'cleared' &&
    read.hold.actor === 'bea' && read.hold.events.length === 2 &&
    JSON.stringify(read.hold.standingApprovalIds) === ids,
    '3g. and it changed nothing: cleared by the first, approvals kept',
    JSON.stringify([cleared, again, read]));
  if (cleared.ok) {
    cleared.hold.events.push('extra');
    cleared.hold.status = 'held';
  }
  const reread = store.get(id);
  t.check(reread.ok === true && reread.hold.status === 'cleared' &&
    reread.hold.events.indexOf('extra') < 0,
    '3h. a returned hold is not the stored one',
    JSON.stringify(reread));
  const replaced = await store.place({
    userId: 'alice',
    hostId: 'host-1',
    hosts: hostList(),
    actor: 'forged',
    standingApprovalIds: ['also', 'added']
  }, 'ada');
  const kept = replaced.ok ? replaced.hold.standingApprovalIds : [];
  t.check(replaced.ok === true && replaced.hold.id === id &&
    replaced.hold.status === 'held' &&
    replaced.hold.actor === 'ada' &&
    JSON.stringify(kept) === ids,
    '3i. place holds again, over the same approvals',
    JSON.stringify(replaced));
  log.debug('Leaving restored().');
}

// Two restores of one hold, and what a claim that is not won does.
async function raced(t) {
  log.debug('Entering raced().');
  const Store = holds.constructor;
  const told = [];
  const own = ownClaims();
  const make = function (claims, rows) {
    const deps = baseDeps({ standing: standing,
      holds: rows || Store.localStore(),
      signals: { emit: function (event) {
        told.push(event.type);
      } },
      notify: function (notice) {
        told.push(notice.actor);
      } });
    deps.claims = claims || own;
    return new Store(deps);
  };
  const store = make();
  const placed = await placeFor(store, 'alice', '', []);
  await placeFor(store, 'alice', '', [], 'bea');
  t.check(told.join() === 'hold-placed,ada',
    '3j. a place on a person already held tells nobody again', told.join());
  const asked = { holdId: placed.hold.id, hosts: hostList() };
  told.length = 0;
  const all = await Promise.all(['a', 'b', 'c', 'd'].map(function (name) {
    return store.restore(asked, name);
  }));
  const won = all.filter(function (one) {
    return one.ok;
  });
  t.check(won.length === 1 && told.length === 2 &&
    told[0] === 'hold-restored' && told[1] === won[0].hold.actor &&
    all.every(function (one) {
      return one.ok || codeOf(one) === CODE_AGAIN;
    }),
  '3k. of four restores at once one is made, and one is told of',
  JSON.stringify([all.map(codeOf), told]));

  // Placed again while the restore waits for its claim.
  let place = null;
  const slow = make({ claim: async function (asked) {
    if (asked.scope === 'agent-hold-restore') {
      await place();
    }
    return { ok: true };
  } });
  const one = await placeFor(slow, 'alice', '', []);
  place = function () {
    return placeFor(slow, 'alice', '', [], 'bea');
  };
  told.length = 0;
  expect(t, await slow.restore({ holdId: one.hold.id, hosts: hostList() },
    'ada'), CODE_AGAIN, AGAIN,
  '3l. a hold placed again meanwhile is not lifted');
  t.check(slow.get(one.hold.id).hold.status === 'held' && !told.length,
    '3l. it stays, and nobody is told', told.join());

  for (const claim of [function () {
    return Promise.resolve({ ok: false, reason: 'store' });
  }, function () {
    return Promise.reject(new Error('store down'));
  }]) {
    const deaf = make({ claim: claim });
    const held = await placeFor(deaf, 'alice', '', []);
    expect(t, await deaf.restore({ holdId: held.hold.id,
      hosts: hostList() }, 'ada'), CODE_UNCONFIRMED, UNCONFIRMED,
    '3m. a restore no store can confirm is refused');
    t.check(deaf.get(held.hold.id).hold.status === 'held',
      '3m. and the hold stays');
  }

  // A write that fails gives the claim back.
  const rows = Store.localStore();
  const broken = make(null, rows);
  const stuck = await placeFor(broken, 'alice', '', []);
  const change = rows.change;
  rows.change = function () {
    throw new Error('no room');
  };
  told.length = 0;
  const again = { holdId: stuck.hold.id, hosts: hostList() };
  expect(t, await broken.restore(again, 'ada'), CODE_UNCONFIRMED,
    UNCONFIRMED, '3o. a restore that could not be written is refused');
  rows.change = change;
  t.check(!told.length && broken.get(stuck.hold.id).hold.status === 'held',
    '3o. the hold stays, and nobody is told', told.join());
  const retried = await broken.restore(again, 'ada');
  t.check(retried.ok === true && told.length === 2,
    '3o. and the same restore succeeds at once', JSON.stringify(retried));

  // Two nodes that have not heard of each other, sharing the claims.
  told.length = 0;
  const pair = await Promise.all([placeFor(make(), 'bob', '', []),
    placeFor(make(), 'bob', '', [], 'bea')]);
  t.check(pair[0].ok && pair[1].ok && pair[0].hold.id === pair[1].hold.id &&
    told.length === 2,
  '3p. two nodes that hold one person at once tell people once',
  told.join());
  for (const claim of [function () {
    return Promise.resolve({ ok: false, reason: 'store' });
  }, function () {
    return Promise.reject(new Error('store down'));
  }]) {
    told.length = 0;
    await placeFor(make({ claim: claim }), 'carl', '', []);
    t.check(told.length === 2,
      '3p. where no store can say, people are told', told.join());
  }

  const blind = new Store(baseDeps({ notify: function () {},
    standing: function () {
      throw new Error('no register');
    } }));
  const unread = await placeFor(blind, 'alice', '', ['forged']);
  t.check(unread.ok === true && unread.hold.standingApprovalIds === null,
    '3n. approvals that cannot be read are null, and the hold is placed',
    JSON.stringify(unread));
  log.debug('Leaving raced().');
}

async function checked(t) {
  log.debug('Entering checked().');
  const store = fresh();
  const placed = await placeFor(store, 'alice', 'agent-1',
    ['keep-me', 'also']);
  const id = placed.ok ? placed.hold.id : '';
  expect(t, store.check({
    agentId: 'agent-1',
    hostId: 'host-1',
    hosts: hostList(),
    at: 0,
    actor: 'forged'
  }), CODE_HELD, HELD,
    '4a. a held agent is refused, and a past at does not open it');
  const otherAgent = store.check({
    agentId: 'agent-9',
    hostId: 'Host-1',
    hosts: hostList(),
    at: 0
  });
  expect(t, otherAgent, CODE_HELD, HELD,
    '4b. a check that names no user is refused by any hold there');
  expect(t, store.check({
    agentId: 'agent-9',
    hostId: 'Host-1',
    hosts: hostList(),
    userId: 'alice',
    at: 0
  }), CODE_HELD, HELD,
    '4c. every agent for that user on that host is held');
  const otherUser = store.check({
    agentId: 'agent-9',
    hostId: 'Host-1',
    hosts: hostList(),
    userId: 'bob',
    at: 0
  });
  t.check(otherUser.ok === true && otherUser.held === false,
    '4d. another user on the same host is not held',
    JSON.stringify(otherUser));
  const otherHost = store.check({
    agentId: 'agent-1',
    hostId: 'Host-2',
    hosts: hostList(),
    userId: 'alice'
  });
  t.check(otherHost.ok === true && otherHost.held === false,
    '4e. the same agent on another host is not held',
    JSON.stringify(otherHost));
  expect(t, store.check({
    agentId: 'agent-1',
    hostId: 'Host-1',
    hosts: hostList(),
    holdId: 'no-such-hold',
    at: 0
  }), CODE_NO_HOLD, NO_HOLD,
    '4f. an unknown hold id is a refusal, not a pass');
  expect(t, store.check({
    hostId: 'Host-1',
    hosts: hostList()
  }), CODE_AGENT, NAME_AGENT,
    '4g. a missing agent is refused');
  const row = store.get(id);
  t.check(row.ok === true && row.hold.status === 'held' &&
    row.hold.actor === 'ada',
    '4h. check does not rewrite the actor or the status',
    JSON.stringify(row));
  const cleared = await store.restore({ holdId: id, hosts: hostList() },
    'bea');
  const seen = store.check({
    agentId: 'agent-1',
    hostId: 'Host-1',
    hosts: hostList(),
    holdId: id,
    at: 1
  });
  t.check(cleared.ok === true && seen.ok === true &&
    seen.held === false && seen.status === 'cleared' &&
    seen.holdId === id && seen.at === NOW && clean(seen),
    '4i. a cleared hold is not a hold',
    JSON.stringify(seen));
  const wide = fresh();
  await wide.place({
    userId: 'alice',
    hostId: 'Host-1',
    hosts: hostList()
  }, 'ada');
  expect(t, wide.check({
    agentId: 'agent-9',
    hostId: 'Host-1',
    hosts: hostList(),
    at: 0
  }), CODE_HELD, HELD,
    '4j. a hold that names no agent holds every agent there');
  const outside = wide.check({
    agentId: 'agent-9',
    hostId: 'Host-1',
    hosts: hostList(),
    userId: 'bob'
  });
  t.check(outside.ok === true && outside.held === false,
    '4k. that hold still does not cover another user',
    JSON.stringify(outside));
  log.debug('Leaving checked().');
}

async function capped(t) {
  log.debug('Entering capped().');
  const store = fresh();
  const hosts = [{ id: 'Host-1' }];
  const first = await store.place({
    userId: 'user-0',
    hostId: 'Host-1',
    hosts: hosts,
    agentId: 'agent-0'
  }, 'admin');
  let failed = null;
  if (!first.ok) {
    failed = first;
  }
  for (let i = 1; i < HOLD_CAP && !failed; i += 1) {
    const placed = await store.place({
      userId: 'user-' + i,
      hostId: 'Host-1',
      hosts: hosts,
      agentId: 'agent-' + i
    }, 'admin');
    if (!placed.ok) {
      failed = placed;
    }
  }
  t.check(!failed, '5 precondition: the realm is filled with holds',
    JSON.stringify(failed));
  const placeExtra = function () {
    return store.place({
      userId: 'user-extra',
      hostId: 'Host-1',
      hosts: hosts,
      agentId: 'agent-extra'
    }, 'admin');
  };
  expect(t, await placeExtra(), CODE_FULL, FULL,
    '5a. a realm full of holds refuses one more, and lifts none');
  const oldest = first.ok ? store.get(first.hold.id) : null;
  t.check(oldest && oldest.ok === true && oldest.hold.status === 'held',
    '5a-i. the oldest hold is still held', JSON.stringify(oldest));
  const revived = await store.place({
    userId: 'user-0',
    hostId: 'host-1',
    hosts: hosts,
    actor: 'forged',
    standingApprovalIds: []
  }, 'boss');
  t.check(revived.ok === true && first.ok &&
    revived.hold.id === first.hold.id &&
    revived.hold.status === 'held' && revived.hold.actor === 'boss',
    '5b. placing that user again keeps the hold',
    JSON.stringify(revived));
  // A cleared row is what makes room, and no held one does.
  const spare = await store.place({
    userId: 'user-1',
    hostId: 'Host-1',
    hosts: hosts
  }, 'admin');
  const lifted = await store.restore({
    holdId: spare.ok ? spare.hold.id : '',
    hosts: hosts
  }, 'admin');
  const extra = await placeExtra();
  const gone = spare.ok ? store.get(spare.hold.id) : null;
  const kept = store.get(first.hold.id);
  t.check(lifted.ok === true && extra.ok === true &&
    gone && gone.ok === false && codeOf(gone) === CODE_NO_HOLD &&
    kept.ok === true && kept.hold.status === 'held',
    '5c. a cleared hold makes room for the next place',
    JSON.stringify([lifted, extra, gone]));
  expect(t, store.check({
    agentId: 'agent-0',
    hostId: 'Host-1',
    hosts: hosts,
    holdId: 'not-a-hold',
    at: 0
  }), CODE_NO_HOLD, NO_HOLD,
    '5d. an unknown hold id is still not a pass when the store is full');
  log.debug('Leaving capped().');
}

async function separated(t) {
  log.debug('Entering separated().');
  const one = fresh();
  const two = fresh();
  const placed = await placeFor(one, 'alice', 'agent-1', ['keep-me']);
  const other = two.check({
    agentId: 'agent-1',
    hostId: 'Host-1',
    hosts: hostList(),
    at: 0
  });
  t.check(placed.ok === true && other.ok === true &&
    other.held === false,
    '6a. a second store does not see the first store\'s hold',
    JSON.stringify(other));
  const state = { id: 'realm-a' };
  const Store = holds.constructor;
  const store = new Store({
    holds: Store.localStore(function () {
      return state.id;
    }),
    person: String,
    dnOf: String,
    log: log,
    errorCodes: errorCodes,
    realms: {
      currentId: function () {
        return state.id;
      }
    },
    now: function () {
      return NOW;
    }
  });
  const local = await placeFor(store, 'alice', 'agent-1', ['keep-me']);
  state.id = 'realm-b';
  const abroad = store.check({
    agentId: 'agent-1',
    hostId: 'Host-1',
    hosts: hostList(),
    at: 0
  });
  const gone = local.ok ? store.get(local.hold.id) : null;
  state.id = 'realm-a';
  const home = store.check({
    agentId: 'agent-1',
    hostId: 'Host-1',
    hosts: hostList(),
    at: 0
  });
  t.check(local.ok === true && abroad.ok === true &&
    abroad.held === false && gone && gone.ok === false &&
    codeOf(gone) === CODE_NO_HOLD && home.ok === false &&
    codeOf(home) === CODE_HELD,
    '6b. a hold in realm A is not a pass, or a hold, in realm B',
    JSON.stringify([abroad, gone, home]));
  require('../ldap/ldap_server').createUser('module-user', {
    invent: false, attributes: { cn: 'module-user', givenName: 'Module',
      sn: 'User', mail: 'module-user@example.test' } });
  const viaModule = await holds.place({
    userId: 'module-user',
    hostId: 'Host-1',
    hosts: hostList(),
    agentId: 'module-agent'
  }, 'ada');
  const moduleCheck = holds.check({
    agentId: 'module-agent',
    hostId: 'host-1',
    hosts: hostList(),
    at: 0
  });
  t.check(viaModule.ok === true && moduleCheck.ok === false &&
    codeOf(moduleCheck) === CODE_HELD &&
    moduleCheck.errors[0] === HELD,
    '6c. the module is the store token exchange will call',
    JSON.stringify([viaModule, moduleCheck]));
  log.debug('Leaving separated().');
}

function baseDeps(extra) {
  log.debug('Entering baseDeps().');
  const deps = {
    holds: holds.constructor.localStore(),
    claims: ownClaims(),
    person: String,
    dnOf: String,
    log: log,
    errorCodes: errorCodes,
    realms: {
      currentId: function () {
        return 'realm-a';
      }
    },
    now: function () {
      return NOW;
    },
    standing: function () {
      return ['keep-me'];
    }
  };
  const given = extra || {};
  const names = Object.keys(given);
  for (let i = 0; i < names.length; i += 1) {
    deps[names[i]] = given[names[i]];
  }
  log.debug('Leaving baseDeps().');
  return deps;
}

async function signalled(t) {
  log.debug('Entering signalled().');
  const Store = holds.constructor;
  const emitted = [];
  const noted = [];
  const store = new Store(baseDeps({
    signals: {
      emit: function (body) {
        emitted.push(body);
        return { ok: true };
      }
    },
    notify: function (notice) {
      const row = notice && notice.hold;
      const approvals = row && row.standingApprovalIds;
      noted.push({
        kind: notice && notice.kind,
        actor: notice && notice.actor,
        userId: row && row.userId,
        approvals: Array.isArray(approvals) ? approvals.slice() : null
      });
    }
  }));
  const placed = await placeFor(store, 'alice', 'agent-1', ['keep-me'],
    'ada');
  const hold = placed.ok ? placed.hold : null;
  const sent = emitted[0] || {};
  const told = noted[0] || {};
  t.check(placed.ok === true && emitted.length === 1 &&
    sent.type === 'hold-placed' &&
    sent.subject === 'alice' &&
    sent.subject !== 'forged' &&
    sent.realm === 'realm-a' &&
    noted.length === 1 && told.kind === 'hold-placed' &&
    told.actor === 'ada' && told.actor !== 'forged' &&
    told.userId === 'alice' &&
    JSON.stringify(told.approvals) === '["keep-me"]',
    '7a. place emits hold-placed and notifies the caller, not the body',
    JSON.stringify({ emitted: emitted, noted: noted,
      placed: placed }));
  const cleared = await store.restore({
    holdId: hold ? hold.id : '',
    hosts: hostList(),
    actor: 'forged'
  }, 'bea');
  const again = emitted[1] || {};
  const toldAgain = noted[1] || {};
  const clearedHold = cleared.ok ? cleared.hold : {};
  t.check(cleared.ok === true && clearedHold.status === 'cleared' &&
    clearedHold.actor === 'bea' &&
    JSON.stringify(clearedHold.standingApprovalIds) ===
      '["keep-me"]' &&
    emitted.length === 2 &&
    again.type === 'hold-restored' &&
    again.subject === 'alice' &&
    noted.length === 2 && toldAgain.kind === 'hold-restored' &&
    toldAgain.actor === 'bea' && toldAgain.actor !== 'forged' &&
    JSON.stringify(toldAgain.approvals) === '["keep-me"]',
    '7b. restore needs no approvals field, emits hold-restored, and ' +
      'keeps them',
    JSON.stringify({ cleared: cleared, noted: noted }));
  const boomNoted = [];
  const boom = new Store(baseDeps({
    signals: {
      emit: function () {
        throw new Error('transmitter down');
      }
    },
    notify: function (notice) {
      boomNoted.push(notice.actor);
    }
  }));
  const still = await placeFor(boom, 'alice', 'agent-1', ['keep-me'], 'ada');
  const read = still.ok ? boom.get(still.hold.id) : null;
  t.check(still.ok === true && read && read.ok === true &&
    read.hold.status === 'held' && read.hold.actor === 'ada' &&
    JSON.stringify(read.hold.standingApprovalIds) === '["keep-me"]' &&
    boomNoted.length === 1 && boomNoted[0] === 'ada',
    '7c. a throwing emit does not fail place, and the caller is still ' +
      'told',
    JSON.stringify(still));
  const loud = new Store(baseDeps({
    signals: {
      emit: function () {
        return { ok: true };
      }
    },
    notify: function () {
      throw new Error('notify down');
    }
  }));
  const anyway = await placeFor(loud, 'alice', 'agent-1', ['keep-me'],
    'ada');
  const kept = anyway.ok ? loud.get(anyway.hold.id) : null;
  t.check(anyway.ok === true && kept && kept.ok === true &&
    kept.hold.actor === 'ada' && kept.hold.status === 'held',
    '7d. a throwing notify does not fail place',
    JSON.stringify(anyway));
  const plain = new Store(baseDeps());
  const quiet = await placeFor(plain, 'alice', 'agent-1', ['keep-me'],
    'ada');
  t.check(quiet.ok === true && quiet.hold.actor === 'ada' &&
    quiet.hold.status === 'held',
    '7e. the default emitter and the default notify do not fail place',
    JSON.stringify(quiet));
  log.debug('Leaving signalled().');
}

module.exports = {
  name: 'agent_holds',
  describe: 'Restriction holds (#3028): a host id, the caller as ' +
    'actor, one restore of several, check refuses a held agent, and ' +
    'place emits and notifies without failing when a hook throws',
  run: run
};
