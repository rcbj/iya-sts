// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: sts_agent_governance.js
//
// ===========================================================================
// WHO ANSWERS FOR AN AGENT, AND WHAT STOPS IT (#3028, section 23), OVER HTTP.
//
// Each part changes one thing and looks at every door: the token exchange,
// client credentials, introspection and AuthZEN.
//
// 1. An agent before its start is refused at each, and its stored state does
//    not change. Changing its autonomy level changes no answer.
// 2. A quarantined agent is refused at each. Its owner and an operator, on
//    `owner:write`, neither lift the state nor change the entry. An
//    administrator releases it to suspended.
// 3. A deputy does nothing while the owner is active, and what the owner may
//    while the owner is disabled.
// 4. A sponsor that is not one enabled person is refused wherever one is
//    set.
// 5. A sponsor who is disabled: the agent stops, their manager is asked in
//    the portal, and one of eight acceptances at once counts. One who
//    declines changes nothing. A stranger answers nothing.
//
// 6. A delegation that lists no operations is not made, and a list that is
//    there is not changed.
//
// 7. A delegation is to a registered agent, passed on or not.
//
// 8. An operation the realm calls reversible runs alone. One it calls
//    consequential, or calls nothing, waits for a person, who approves that
//    one action, and one of eight exchanges at once spends it.
// 9. What no agent, or this agent, may ever do is refused at every door, and
//    nobody is asked to approve it.
//
// 10. A shutdown drill: while it runs every door refuses over HTTP, and after
//    it the agent, its delegation and its credential are as they were. Of
//    eight at once one runs. An operator runs none.
//    A restricted agent can be stopped, and only its own act lifts the
//    restriction.
// 11. A pause rule suspends the agent when its refusals reach the count, and
//    is named. The scheduler asks.
// 12. A review answers for each live delegation, and the owner gives none.
// 13. The inventory, as two reports: every live delegation, to who may read
//    the agent.
// 14. The accountability record: the person the realm names signs what they
//    were shown, with a passkey, and a later change shows.
// 15. The audit trail of an agent and of a session, off by default, checked
//    with a verifier of this suite's own.
//
// `local: true`. The realm and the trust anchor are removed.
// ===========================================================================

const assert = require('assert');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const doors = require('./agent_stop_door_kit.js');
const worlds = require('./agent_exchange_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const authnSignin = require('./authn_signin.js');
const consoleSignin = require('./console_signin.js');
const fixtures = require('./oauth_fixtures.js');
const portalSignin = require('./portal_signin.js');
const reportSignin = require('./report_signin.js');
const passkeys = require('./passkey_wire_kit.js');
const verifier = require('./agent_trail_verifier.js');
const registry = require('./sts_applications.js');

let appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}

const log = require('bunyan').createLogger({ name: 'sts_agent_governance',
  level: (appconfig && appconfig.LOG_LEVEL) || 'info' });
if (appconfigProblem) {
  log.debug('CONFIG_FILE could not be read, so the configuration is ' +
    'empty: ' + appconfigProblem.message);
}

const ROOT = chain.serviceBase();
const STAMP = kit.stamp();
const REALM = ('agv' + STAMP).replace(/[^a-z0-9]/g, '').slice(0, 30);
const BASE = ROOT + '/realm/' + REALM;
const AT_ONCE = 8;
const FUTURE = '2099-01-01T00:00:00Z';
const SPONSORSHIPS = '/account-api/agent-sponsorships';

const job = kit.counter(log);

function act(action, body) {
  log.debug('Entering act(). ' + action);
  log.debug('Leaving act().');
  return kit.admin(BASE, '/agents/' + action, body);
}

// The same operation on somebody's own token.
function actAs(token, action, body) {
  log.debug('Entering actAs(). ' + action);
  log.debug('Leaving actAs().');
  return kit.call('POST', BASE + '/admin-api/agents/' + action, body,
                  { authorization: 'Bearer ' + token });
}

async function read(agent) {
  log.debug('Entering read().');
  const r = await kit.call('GET', BASE + '/admin-api/agents?agent=' +
    encodeURIComponent(agent.id));
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving read().');
  return r.json.agent;
}

async function person(c, tag, manager) {
  log.debug('Entering person(). ' + tag);
  const name = 'agv-' + tag + '-' + STAMP;
  await registry.ensurePerson(BASE, name, c.w.password);
  if (manager) {
    await kit.admin(BASE, '/users/set-attribute', { user: name,
      attribute: 'manager', value: manager });
  }
  log.debug('Leaving person().');
  return { name: name, dn: await kit.personDn(BASE, name) };
}

async function every(list, open, what) {
  log.debug('Entering every(). ' + what);
  const wrong = await doors.wrong(list, open);
  job.check(what, function () {
    assert.deepStrictEqual(wrong, [], (open ? 'refused at: '
      : 'answered at: ') + wrong.join(', '));
  });
  log.debug('Leaving every().');
}

function refused(r, what) {
  log.debug('Entering refused(). ' + what);
  job.check(what, function () {
    assert.ok(r.status >= HttpStatus.BAD_REQUEST &&
      r.status < HttpStatus.INTERNAL_SERVER_ERROR,
    r.status + ' ' + r.text.slice(0, 300));
    assert.ok(r.text.indexOf('STS-') < 0, r.text.slice(0, 300));
  });
  log.debug('Leaving refused().');
}

// An agent that runs, with a token it holds and its doors.
async function running(c, name) {
  log.debug('Entering running(). ' + name);
  const agent = await c.w.agent(name);
  await holding(c, agent);
  log.debug('Leaving running().');
  return agent;
}

async function holding(c, agent) {
  log.debug('Entering holding().');
  const made = await c.w.exchange(agent.client, await c.w.signIn());
  assert.ok(worlds.issued(made), made.text.slice(0, 400));
  agent.doors = doors.doorsOf(c.w, c.pep, agent, made.json.access_token);
  log.debug('Leaving holding().');
}

async function starts(c) {
  log.debug('Entering starts().');
  const agent = await running(c, 'start');
  await every(agent.doors, true, '1. every door is open to begin with');
  await act('update', { id: agent.id, validFrom: FUTURE });
  await every(agent.doors, false, '1. before its start every door refuses');
  const early = await read(agent);
  job.check('1. and what is stored is still active', function () {
    assert.deepStrictEqual([early.lifecycle, early.effectiveLifecycle],
                           ['active', 'pending']);
  });
  await act('update', { id: agent.id, validFrom: '' });
  await every(agent.doors, true, '1. with no start, each answers again');
  for (const level of ['autonomous', 'semiAutonomous', 'supervised']) {
    await act('update', { id: agent.id, autonomyLevel: level });
    await every(agent.doors, true, '1. ' + level + ' changes no answer');
  }
  log.debug('Leaving starts().');
}

async function quarantine(c) {
  log.debug('Entering quarantine().');
  const agent = await running(c, 'quarantine');
  await act('update', { id: agent.id, operators: [c.operator.name] });
  const owner = await c.tokenOf(c.w.username, c.w.password);
  const operator = await c.tokenOf(c.operator.name, c.w.password);
  const may = await actAs(operator, 'update', { id: agent.id,
    description: 'by the operator' });
  job.check('2. fixture: an operator changes it', function () {
    assert.strictEqual(may.status, HttpStatus.OK, may.text.slice(0, 300));
  });
  await act('quarantine', { id: agent.id });
  await every(agent.doors, false, '2. in quarantine every door refuses');
  const held = JSON.stringify(await read(agent));
  for (const one of [['the owner', owner], ['an operator', operator]]) {
    for (const [action, body] of [['releaseQuarantine', {}],
      ['resume', {}], ['update', { description: 'changed' }],
      ['terminate', {}]]) {
      await kit.refusedAs(BASE, 'STS-AGENT-0700', function () {
        return actAs(one[1], action, Object.assign({ id: agent.id }, body));
      }, function (r) {
        return r.status === HttpStatus.FORBIDDEN;
      });
      job.check('2. ' + one[0] + ' is refused ' + action, function () {});
    }
  }
  const after = JSON.stringify(await read(agent));
  job.check('2. and it is as it was', function () {
    assert.strictEqual(after, held);
  });
  await act('releaseQuarantine', { id: agent.id });
  const out = await read(agent);
  job.check('2. an administrator releases it to suspended', function () {
    assert.strictEqual(out.lifecycle, 'suspended');
  });
  await every(agent.doors, false, '2. where every door still refuses');
  log.debug('Leaving quarantine().');
}

async function deputy(c) {
  log.debug('Entering deputy().');
  const boss = await person(c, 'boss');
  const agent = await running(c, 'deputy');
  await act('update', { id: agent.id, owner: boss.name,
                        deputy: c.deputy.name });
  const token = await c.tokenOf(c.deputy.name, c.w.password);
  assert.ok(token, 'the deputy has no owner:write token');
  refused(await actAs(token, 'update', { id: agent.id,
    description: 'too early' }), '3. with the owner active the deputy is ' +
    'refused a change');
  refused(await actAs(token, 'suspend', { id: agent.id }),
    '3. and a suspension');
  await kit.admin(BASE, '/users/disable', { user: boss.name });
  const changed = await actAs(token, 'update', { id: agent.id,
    description: 'by the deputy' });
  job.check('3. with the owner disabled the deputy changes it', function () {
    assert.strictEqual(changed.status, HttpStatus.OK,
                       changed.text.slice(0, 400));
    assert.strictEqual(changed.json.agent.description, 'by the deputy');
  });
  await every(agent.doors, true, '3. and the agent goes on: somebody ' +
    'answers for it');
  await kit.admin(BASE, '/users/enable', { user: boss.name });
  refused(await actAs(token, 'update', { id: agent.id,
    description: 'too late' }), '3. and is refused again when the owner is ' +
    'back');
  const stored = await read(agent);
  job.check('3. nothing else was stored', function () {
    assert.strictEqual(stored.description, 'by the deputy');
  });
  for (const who of [boss.name, c.group, 'agv-none-' + STAMP]) {
    await kit.refusedAs(BASE, 'STS-AGENT-0701', function () {
      return kit.call('POST', BASE + '/admin-api/agents/update',
                      { id: agent.id, deputy: who });
    }, function (r) {
      return r.status === HttpStatus.BAD_REQUEST;
    });
  }
  job.check('3. the owner, a group and nobody are no deputy',
    function () {});
  log.debug('Leaving deputy().');
}

async function onePerson(c) {
  log.debug('Entering onePerson().');
  const agent = await c.w.agent('sponsor', true);
  const gone = await person(c, 'gone');
  await kit.admin(BASE, '/users/disable', { user: gone.name });
  for (const [what, who] of [['a group', c.group],
    ['an application', agent.client], ['a disabled person', gone.name]]) {
    for (const [path, body] of [
      ['/agents/create', { owner: c.w.username, sponsor: who,
                           purpose: 'x' }],
      ['/agents/update', { id: agent.id, sponsor: who }],
      ['/agents/askSponsor', { id: agent.id, sponsor: who }],
      ['/agent-delegations/grant', { delegator: c.w.dn,
        delegate: agent.urn, sponsor: who, expiresAt: FUTURE,
        audiences: [c.w.audience], operations: ['read'] }]]) {
      refused(await kit.call('POST', BASE + '/admin-api' + path, body),
        '4. ' + what + ' is refused at ' + path);
    }
  }
  log.debug('Leaving onePerson().');
}

// The one request of a person's for this agent, as the portal lists it.
async function asked(portal, agent) {
  log.debug('Entering asked().');
  const r = await portal.api('GET', SPONSORSHIPS);
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  log.debug('Leaving asked().');
  return r.json.rows.filter(function (row) {
    return row.agent === agent.id;
  });
}

function answer(portal, id, action) {
  log.debug('Entering answer(). ' + action);
  log.debug('Leaving answer().');
  return portal.api('POST', SPONSORSHIPS, { id: id, action: action });
}

async function leaves(c) {
  log.debug('Entering leaves().');
  const manager = await person(c, 'manager');
  const leaver = await person(c, 'leaver', manager.dn);
  const kept = await running(c, 'kept');
  const other = await running(c, 'other');
  for (const agent of [kept, other]) {
    await act('update', { id: agent.id, sponsor: leaver.name });
  }
  await every(kept.doors, true, '5. fixture: it runs with its new sponsor');
  const theirs = await portalSignin.signInToThePortal(BASE, manager.name,
    null, { password: c.w.password });
  const stranger = await portalSignin.signInToThePortal(BASE,
    c.operator.name, null, { password: c.w.password });
  await kit.admin(BASE, '/users/disable', { user: leaver.name });
  await every(kept.doors, false, '5. the sponsor left: every door refuses');
  const first = await asked(theirs, kept);
  const second = await asked(theirs, other);
  const none = await asked(stranger, kept);
  job.check('5. their manager is asked once for each, and nobody else',
    function () {
      assert.deepStrictEqual([first.length, second.length, none.length],
                             [1, 1, 0]);
      assert.strictEqual(first[0].from, leaver.name);
    });
  refused(await answer(stranger, first[0].id, 'accept'),
    '5. somebody else does not accept it');
  const many = await Promise.all(Array.from({ length: AT_ONCE },
    function () {
      return answer(theirs, first[0].id, 'accept');
    }));
  const now = await read(kept);
  job.check('5. of eight acceptances at once one counts', function () {
    assert.strictEqual(many.filter(function (r) {
      return r.status === HttpStatus.OK;
    }).length, 1, many.map(function (r) {
      return r.status;
    }).join());
    assert.strictEqual(now.sponsor, manager.dn);
    assert.strictEqual(now.lifecycle, 'suspended');
  });
  await act('resume', { id: kept.id });
  const before = await read(other);
  const no = await answer(theirs, second[0].id, 'decline');
  const after = await read(other);
  job.check('5. one who declines changes neither the sponsor nor the state',
    function () {
      assert.strictEqual(no.status, HttpStatus.OK, no.text.slice(0, 300));
      assert.deepStrictEqual([after.sponsor, after.lifecycle],
                             [before.sponsor, before.lifecycle]);
      assert.strictEqual(after.sponsorOffer.state, 'declined');
    });
  refused(await kit.call('POST', BASE + '/admin-api/agents/resume',
    { id: other.id }), '5. and nobody resumes it without a sponsor');
  await act('askSponsor', { id: other.id, sponsor: c.operator.name });
  const next = await asked(stranger, other);
  job.check('5. an administrator asks another, who sees it', function () {
    assert.strictEqual(next.length, 1);
  });
  log.debug('Leaving leaves().');
}

async function operations(c) {
  log.debug('Entering operations().');
  const agent = await c.w.agent('operations', true);
  const body = { delegator: c.w.dn, delegate: agent.urn, sponsor: c.w.dn,
    expiresAt: FUTURE, audiences: [c.w.audience] };
  for (const more of [{}, { operations: [] }]) {
    await kit.refusedAs(BASE, 'STS-AGENT-0708', function () {
      return kit.call('POST', BASE + '/admin-api/agent-delegations/grant',
                      Object.assign({}, body, more));
    }, function (r) {
      return r.status === HttpStatus.BAD_REQUEST;
    });
  }
  const made = await c.w.delegation(agent);
  await kit.refusedAs(BASE, 'STS-AGENT-0709', function () {
    return kit.call('POST', BASE + '/admin-api/agent-delegations/complete',
                    { id: made.id, operations: ['delete'] });
  }, function (r) {
    return r.status === HttpStatus.BAD_REQUEST;
  });
  const now = await kit.call('GET', BASE +
    '/admin-api/agent-delegations?relationship=' + made.id);
  job.check('6. no operations, no delegation; and a stored list stays',
    function () {
      assert.deepStrictEqual(now.json.relationship.operations,
                             ['read', 'list']);
    });
  log.debug('Leaving operations().');
}

async function delegates(c) {
  log.debug('Entering delegates().');
  const agent = await c.w.agent('delegates', true);
  const body = { sponsor: c.w.dn, expiresAt: FUTURE,
    audiences: [c.w.audience], operations: ['read'] };
  const root = await kit.admin(BASE, '/agent-delegations/grant',
    Object.assign({ delegator: c.w.dn, delegate: agent.urn, depth: 2,
                    delegates: [c.w.dn] }, body));
  for (const from of [{ delegator: c.w.dn },
    { delegator: agent.urn, parent: root.relationship.id }]) {
    await kit.refusedAs(BASE, 'STS-AGENT-0717', function () {
      return kit.call('POST', BASE + '/admin-api/agent-delegations/grant',
        Object.assign({ delegate: c.w.dn }, body, from));
    }, function (r) {
      return r.status === HttpStatus.BAD_REQUEST;
    });
  }
  const all = await kit.call('GET', BASE + '/admin-api/agents?agent=' +
    agent.id);
  job.check('7. no delegation is to a person, passed on or not',
    function () {
      assert.deepStrictEqual(all.json.liveDelegations.map((one) => one.id),
                             [root.relationship.id]);
    });
  log.debug('Leaving delegates().');
}

// A transaction for one operation, as RFC 9396 carries it.
function transaction(c, operation) {
  log.debug('Entering transaction(). ' + operation);
  log.debug('Leaving transaction().');
  return { type: 'agent_transaction', actions: [operation],
    identifier: c.w.audience,
    transaction_id: 'agv-' + operation + '-' + kit.stamp() };
}

// An agent whose delegation asks for no approval, with these operations.
async function may(c, name, operations) {
  log.debug('Entering may(). ' + name);
  const agent = await c.w.agent(name, true);
  agent.grant = await kit.delegate(BASE, c.w.dn, agent.urn, c.w.dn, {
    scopes: [worlds.SCOPE], heldScopes: [worlds.SCOPE],
    audiences: [c.w.audience], operations: operations });
  log.debug('Leaving may().');
  return agent;
}

async function decides(c, agent, operation, detail) {
  log.debug('Entering decides(). ' + operation);
  const r = await c.pep.ask(agent.urn, operation, c.w.audience, detail ? {
    sts_agent: { delegation: agent.grant.id, scopes: [worlds.SCOPE],
      audiences: [c.w.audience], transaction: detail } } : {});
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  assert.ok(r.text.indexOf('STS-') < 0, r.text.slice(0, 300));
  log.debug('Leaving decides(). ' + r.json.decision);
  return r.json.decision;
}

function denied(r) {
  log.debug('Entering denied().');
  log.debug('Leaving denied().');
  return r.status === HttpStatus.BAD_REQUEST && !r.json.access_token &&
    r.text.indexOf('STS-') < 0;
}

async function setting(key, value) {
  log.debug('Entering setting(). ' + key);
  await kit.admin(BASE, '/config/set', { key: key, value: value });
  log.debug('Leaving setting().');
}

// Filing and signing a record. Neither is a payment.
async function classes(c) {
  log.debug('Entering classes().');
  await setting('agents.operationClasses',
    'read=read,list=read,file=reversible,sign=consequential');
  const agent = await may(c, 'classes', ['read', 'file', 'sign', 'burn']);
  const portal = await portalSignin.signInToThePortal(BASE, c.w.username,
    null, { password: c.w.password });
  const subject = await c.w.signIn();
  const ask = function (detail) {
    return c.w.exchange(agent.client, subject, detail
      ? { authorization_details: JSON.stringify([detail]) } : {});
  };
  const alone = await ask();
  job.check('8. a token carries only what runs alone', function () {
    assert.ok(worlds.issued(alone), alone.text.slice(0, 300));
    assert.deepStrictEqual(JSON.parse(Buffer.from(
      alone.json.access_token.split('.')[1], 'base64url')).operations,
    ['read', 'file']);
  });
  const said = [];
  for (const one of ['read', 'file', 'sign', 'burn']) {
    said.push(await decides(c, agent, one));
  }
  job.check('8. AuthZEN permits those, and neither what is consequential ' +
    'nor what has no class', function () {
    assert.deepStrictEqual(said, [true, true, false, false]);
  });
  const wanted = transaction(c, 'sign');
  const waits = await ask(wanted);
  job.check('8. one of those waits for a person', function () {
    assert.strictEqual(waits.json.error, 'authorization_pending',
                       waits.text.slice(0, 300));
  });
  const page = await portal.api('GET', '/account-api/agent-approvals');
  const row = (page.json.rows || []).filter(function (one) {
    return one.transactionId === wanted.transaction_id;
  })[0];
  assert.ok(row, 'nothing waits: ' + page.text.slice(0, 300));
  const yes = await portal.api('POST', '/account-api/agent-approvals',
    { action: 'approve', id: row.id });
  assert.strictEqual(yes.status, HttpStatus.OK, yes.text.slice(0, 300));
  const exact = await decides(c, agent, 'sign', wanted);
  const other = await decides(c, agent, 'burn', wanted);
  job.check('8. approved, that action is permitted and no other', function () {
    assert.deepStrictEqual([exact, other], [true, false]);
  });
  const many = await Promise.all(Array.from({ length: AT_ONCE }, function () {
    return ask(wanted);
  }));
  const got = many.filter(worlds.issued);
  job.check('8. of eight exchanges at once one spends the approval',
    function () {
      assert.strictEqual(got.length, 1, many.map(function (r) {
        return r.status + ' ' + (r.json.error || '');
      }).join());
      assert.ok(!got[0].json.refresh_token);
    });
  const none = await may(c, 'none', ['sign']);
  await kit.refusedAs(BASE, 'STS-AGENT-0490', async function () {
    return c.w.exchange(none.client, await c.w.signIn());
  }, denied);
  job.check('8. an agent that runs nothing alone names a transaction',
    function () {});
  await setting('agents.operationClasses',
    'read=read,list=read,sign=reversible');
  // AuthZEN asks for a live session, which the exchange opens.
  const signs = await c.w.exchange(none.client, await c.w.signIn());
  assert.ok(worlds.issued(signs), signs.text.slice(0, 300));
  const now = await decides(c, none, 'sign');
  job.check('8. only the class changes, and so does the answer', function () {
    assert.strictEqual(now, true);
  });
  log.debug('Leaving classes().');
}

async function never(c) {
  log.debug('Entering never().');
  const agent = await running(c, 'never');
  await every(agent.doors, true, '9. fixture: every door is open');
  await setting('agents.neverResources', c.w.audience);
  await every(agent.doors.filter(function (one) {
    return one[0] !== 'client credentials';
  }), false, '9. a resource no agent uses is refused at every door');
  await setting('agents.neverResources', '');
  await act('update', { id: agent.id, forbiddenOperations: ['LIST'] });
  await every(agent.doors, true, '9. what is not forbidden goes on');
  const list = await c.pep.ask(agent.urn, 'list', c.w.audience);
  job.check('9. and what is forbidden does not', function () {
    assert.strictEqual(list.json.decision, false, list.text.slice(0, 300));
  });
  await kit.refusedAs(BASE, 'STS-AGENT-0710', async function () {
    return c.w.exchange(agent.client, await c.w.signIn(), {
      authorization_details: JSON.stringify([transaction(c, 'list')]) });
  }, denied);
  job.check('9. nobody is asked to approve it', function () {});
  await act('update', { id: agent.id, operators: [c.operator.name] });
  const token = await c.tokenOf(c.operator.name, c.w.password);
  refused(await actAs(token, 'update', { id: agent.id,
    forbiddenOperations: [] }), '9. an operator does not lift it');
  const bad = await kit.call('POST', BASE + '/admin-api/config/set',
    { key: 'agents.operationClasses', value: 'read=harmless' });
  refused(bad, '9. a class nobody knows is refused');
  log.debug('Leaving never().');
}

// The agent with its credential and its delegation, without what a drill
// writes about itself.
async function shape(agent) {
  log.debug('Entering shape().');
  const now = await read(agent);
  const row = await kit.call('GET', BASE +
    '/admin-api/agent-delegations?relationship=' + agent.delegation);
  log.debug('Leaving shape().');
  return [now.lifecycle, now.effectiveLifecycle,
    now.credentials.map(function (one) {
      return [one.id, one.status];
    }), row.json.relationship.status];
}

/**
 * A restricted agent can be stopped, and starting it again leaves the
 * restriction in place: lifting that is an act of its own.
 */
async function restricted(c) {
  log.debug('Entering restricted().');
  const agent = await running(c, 'restricted');
  const at = async (action) => {
    await act(action, { id: agent.id });
    return (await read(agent)).lifecycle;
  };
  const seen = [];
  for (const action of ['restrict', 'suspend']) {
    seen.push(await at(action));
  }
  await every(agent.doors, false, '10. a suspended restricted agent has ' +
    'nothing');
  for (const action of ['resume', 'quarantine', 'releaseQuarantine',
    'resume']) {
    seen.push(await at(action));
  }
  await act('runDrill', { id: agent.id, seconds: 0 });
  const drilled = await read(agent);
  seen.push(drilled.lifecycle);
  // A double click, or a retry after a lost answer.
  const resume = () => kit.call('POST', BASE + '/admin-api/agents/resume',
                                { id: agent.id });
  const again = await resume();
  await act('suspend', { id: agent.id });
  const together = await Promise.all(Array.from({ length: AT_ONCE }, resume));
  const kept = await read(agent);
  const other = await c.w.agent('below', true);
  const passed = await kit.call('POST',
    BASE + '/admin-api/agent-delegations/grant', { delegator: agent.urn,
      delegate: other.urn, sponsor: c.w.dn, parent: agent.delegation,
      scopes: [worlds.SCOPE], audiences: [c.w.audience],
      resources: [c.w.audience], operations: ['read'], expiresAt: FUTURE });
  job.check('10. suspended and resumed, it still passes nothing on',
    function () {
      assert.strictEqual(passed.status, HttpStatus.BAD_REQUEST);
      assert.ok(/restricted/.test(passed.text), passed.text.slice(0, 300));
    });
  job.check('10. a resume sent again, or eight at once, lifts no ' +
    'restriction', function () {
    assert.strictEqual(again.status, HttpStatus.BAD_REQUEST);
    assert.ok(/use unrestrict/.test(again.text), again.text.slice(0, 300));
    assert.ok(together.some((r) => r.status === HttpStatus.OK),
              together.map((r) => r.status).join());
    assert.strictEqual(kept.lifecycle, 'restricted');
  });
  seen.push(await at('unrestrict'));
  job.check('10. a restriction outlives a suspension, a quarantine and a ' +
    'drill, and only its own act lifts it', function () {
    assert.strictEqual(drilled.lastDrill.state, 'restored');
    assert.deepStrictEqual(seen, ['restricted', 'suspended', 'restricted',
      'quarantined', 'suspended', 'restricted', 'restricted', 'active']);
  });
  log.debug('Leaving restricted().');
}

async function drill(c) {
  log.debug('Entering drill().');
  const agent = await running(c, 'drill');
  await act('update', { id: agent.id, operators: [c.operator.name] });
  const before = await shape(agent);
  await every(agent.doors, true, '10. every door is open to begin with');
  const operator = await c.tokenOf(c.operator.name, c.w.password);
  refused(await actAs(operator, 'runDrill', { id: agent.id }),
          '10. an operator runs no drill');
  const started = Date.now();
  const runs = Promise.all(Array.from({ length: AT_ONCE }, function () {
    return kit.call('POST', BASE + '/admin-api/agents/runDrill',
                    { id: agent.id, seconds: 20 });
  }));
  const slow = [];
  for (const [name, open] of agent.doors) {
    let answered = true;
    while (answered && Date.now() - started < 15000) {
      answered = await open();
    }
    if (answered) {
      slow.push(name);
    }
    log.info('10. ' + name + ' refused after ' + (Date.now() - started) +
      ' ms');
  }
  job.check('10. while it runs each door refuses over HTTP', function () {
    assert.deepStrictEqual(slow, []);
  });
  const answers = await runs;
  job.check('10. of eight at once one runs', function () {
    assert.strictEqual(answers.filter(function (r) {
      return r.status === HttpStatus.OK;
    }).length, 1, answers.map((r) => r.status).join());
  });
  const after = await shape(agent);
  const last = (await read(agent)).lastDrill;
  job.check('10. the agent is as it was, and the drill recorded',
    function () {
      assert.deepStrictEqual(after, before);
      assert.strictEqual(last.state, 'restored');
      assert.ok(Number.isInteger(last.longestMs), JSON.stringify(last));
      assert.ok(last.doors.length >= 4, JSON.stringify(last));
    });
  await holding(c, agent);
  await every(agent.doors, true, '10. and every door answers again');
  log.debug('Leaving drill().');
}

async function pauses(c) {
  log.debug('Entering pauses().');
  const agent = await running(c, 'pause');
  const rule = 'suspend:refusals=3/3600';
  await act('update', { id: agent.id, pauseRules: [rule],
    pauseConditions: ['Its supplier asks for it.'] });
  for (let i = 0; i < 3; i += 1) {
    const r = await c.pep.ask(agent.urn, 'delete', c.w.audience);
    assert.strictEqual(r.json.decision, false, r.text.slice(0, 300));
  }
  const started = await kit.call('POST', ROOT + '/admin-api/scheduler/run',
                                 { job: 'agents.pause', realm: REALM });
  log.debug('the job was asked for: ' + started.status);
  let now = await read(agent);
  const until = Date.now() + 150000;
  while (now.lifecycle === 'active' && Date.now() < until) {
    await new Promise((resolve) => setTimeout(resolve, 2000));
    now = await read(agent);
  }
  job.check('11. three refusals suspend it, and the record says why',
    function () {
      assert.strictEqual(now.lifecycle, 'suspended');
      assert.ok(now.lifecycleChange.reason.indexOf(rule) >= 0,
                JSON.stringify(now.lifecycleChange));
    });
  await every(agent.doors, false, '11. and every door refuses');
  log.debug('Leaving pauses().');
}

// Runs the pause rules, and answers once they have been run on all of the
// realm's agents. Another agent meeting its rule is what says so: `sure`
// says when it has.
async function rulesRun(sure) {
  log.debug('Entering rulesRun().');
  const started = await kit.call('POST', ROOT + '/admin-api/scheduler/run',
                                 { job: 'agents.pause', realm: REALM });
  log.debug('the job was asked for: ' + started.status);
  const until = Date.now() + 150000;
  let done = await sure();
  while (!done && Date.now() < until) {
    await new Promise((resolve) => setTimeout(resolve, 2000));
    done = await sure();
  }
  log.debug('Leaving rulesRun(). ' + done);
  return done;
}

// The rule on an agent's risk, with assessments made as an administrator
// makes them.
async function pausedByRisk(c) {
  log.debug('Entering pausedByRisk().');
  const rule = 'suspend:risk';
  const assess = async function (agent, score) {
    const made = await kit.admin(BASE, '/agent-risk/assess',
      { agent: agent.id, score: score, reason: 'a test' });
    return made.risk;
  };
  const ruled = async function (name) {
    const agent = await running(c, name);
    await act('update', { id: agent.id, pauseRules: [rule] });
    return agent;
  };
  const stopped = async (agent) =>
    (await read(agent)).lifecycle === 'suspended';
  const agent = await ruled('risk');
  const calm = await ruled('calm');
  await assess(calm, 0);
  // Above any line a realm of the suite reads a score by.
  const high = await assess(agent, 100000);
  assert.strictEqual(high.level, 'HIGH', JSON.stringify(high));
  await rulesRun(() => stopped(agent));
  const first = await read(agent);
  const other = await read(calm);
  job.check('11. a HIGH assessment suspends the agent, and the record names ' +
    'it; one that is LOW runs on', function () {
    assert.strictEqual(first.lifecycle, 'suspended');
    assert.ok(first.lifecycleChange.reason.indexOf(high.assessmentId) >= 0,
              JSON.stringify(first.lifecycleChange));
    assert.strictEqual(other.lifecycle, 'active');
  });
  await act('resume', { id: agent.id });
  // Two more meet the rule one after the other. What stopped the second
  // began after the agent was resumed, whenever a run was under way.
  for (const name of ['witness', 'witness-again']) {
    const witness = await ruled(name);
    await assess(witness, 100000);
    const ran = await rulesRun(() => stopped(witness));
    assert.ok(ran, 'the pause rules did not run');
  }
  const kept = await read(agent);
  job.check('11. resumed over that assessment, it stays resumed', function () {
    assert.strictEqual(kept.lifecycle, 'active',
                       JSON.stringify(kept.lifecycleChange));
  });
  const next = await assess(agent, 100000);
  await rulesRun(() => stopped(agent));
  const again = await read(agent);
  job.check('11. and a new HIGH assessment suspends it again', function () {
    assert.notStrictEqual(next.assessmentId, high.assessmentId);
    assert.strictEqual(again.lifecycle, 'suspended');
    assert.ok(again.lifecycleChange.reason.indexOf(next.assessmentId) >= 0,
              JSON.stringify(again.lifecycleChange));
  });
  log.debug('Leaving pausedByRisk().');
}

async function reviews(c) {
  log.debug('Entering reviews().');
  const agent = await running(c, 'review');
  await act('update', { id: agent.id, reviewEveryDays: 30 });
  const rows = [{ id: agent.delegation, answer: 'narrow',
                  operations: ['read'] }];
  const owner = await c.tokenOf(c.w.username, c.w.password);
  refused(await actAs(owner, 'review', { id: agent.id, answer: 'confirm',
    delegations: rows }), '12. the owner does not review it');
  await kit.refusedAs(BASE, 'STS-AGENT-0722', function () {
    return kit.call('POST', BASE + '/admin-api/agents/review',
                    { id: agent.id, answer: 'confirm' });
  }, function (r) {
    return r.status === HttpStatus.BAD_REQUEST;
  });
  await act('review', { id: agent.id, answer: 'confirm', note: 'looked at',
                        delegations: rows });
  const now = await read(agent);
  const row = await kit.call('GET', BASE +
    '/admin-api/agent-delegations?relationship=' + agent.delegation);
  job.check('12. each delegation is answered for, and the next is dated',
    function () {
      assert.strictEqual(now.review.last.note, 'looked at');
      assert.ok(Date.parse(now.review.due) > Date.now());
      assert.strictEqual(now.lifecycle, 'active');
      assert.deepStrictEqual(row.json.relationship.operations, ['read']);
    });
  log.debug('Leaving reviews().');
}

// Asks the reporting API as somebody, for one page of rows.
async function report(session, document) {
  log.debug('Entering report().');
  const url = BASE + '/report-api/queries';
  let r = null;
  for (let i = 0; i < 2 && (!r || r.status === HttpStatus.UNAUTHORIZED);
    i += 1) {
    const got = await fetch(url, { method: 'POST', headers: {
      Accept: 'application/json', 'Content-Type': 'application/json',
      Authorization: 'DPoP ' + session.token,
      DPoP: session.key.proof('POST', url, session.token) },
    body: JSON.stringify(document) });
    session.key.keepNonce(got);
    r = { status: got.status, text: await got.text() };
  }
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 400));
  log.debug('Leaving report().');
  return JSON.parse(r.text).rows;
}

// Until a development realm's bootstrap administrator signs in to its console,
// everybody signed in holds Admin Read there and would read every agent.
async function claimConsole() {
  log.debug('Entering claimConsole().');
  // The realm learns the application's callback at the name this run uses
  // when the application is opened, as a browser does first.
  const opened = await fetch(BASE + '/report');
  assert.strictEqual(opened.status, HttpStatus.OK, 'GET /report answered ' +
                     opened.status);
  const pkce = fixtures.pkce();
  const query = new URLSearchParams({ response_type: 'code',
    client_id: 'sts-report', redirect_uri: BASE + '/report/callback',
    scope: 'openid', code_challenge: pkce.challenge,
    code_challenge_method: 'S256', state: 'claim-' + STAMP });
  const at = await fetch(BASE + '/oauth2/authorize?' + query.toString(),
                         { redirect: 'manual' });
  const where = new URL(String(at.headers.get('location') || ''),
                        BASE + '/').toString();
  const password = 'Claim-' + STAMP + '-Aa1!-console';
  const said = await authnSignin.signIn(BASE, where,
    { action: 'login', username: 'admin', password: 'anything' }, {});
  if (said.next === 'password-change') {
    await authnSignin.changePassword(BASE, said.location,
      { new_password: password, confirm_password: password },
      { cookie: said.cookie });
  }
  await consoleSignin.signInToTheConsole(BASE, 'admin', null,
                                         { password: password });
  const roster = await kit.call('GET', BASE + '/admin-api/rbac');
  assert.strictEqual(roster.json.openToAnyone, false,
                     roster.text.slice(0, 300));
  log.debug('Leaving claimConsole().');
}

async function inventory(c) {
  log.debug('Entering inventory().');
  await claimConsole();
  const agent = await running(c, 'inventory');
  await kit.admin(BASE, '/agents/update', { id: agent.id,
    purpose: 'files the records of the archive' });
  const people = {};
  for (const tag of ['reader', 'nobody']) {
    people[tag] = await person(c, tag);
    await kit.admin(BASE, '/groups/add-member',
                    { group: 'report-users', member: people[tag].name });
  }
  await kit.admin(BASE, '/groups/add-member',
                  { group: 'admin-read', member: people.reader.name });
  await kit.admin(BASE, '/groups/add-member',
                  { group: 'report-users', member: c.w.username });
  const as = (name) => reportSignin.signInToReport(BASE, name, null,
                                                   { password: c.w.password });
  const reader = await as(people.reader.name);
  const ask = (session, source, select, where) => report(session,
    Object.assign({ source: source, select: select, limit: 100,
                    format: 'json', mode: 'sync' }, where ? { where: where }
      : {}));
  const one = { op: 'eq', field: 'id', value: agent.id };
  const rows = await ask(reader, 'agents', ['id', 'purpose', 'owner',
    'delegations', 'operations', 'state', 'signed'], one);
  job.check('13. an administrator who reads sees the agent', function () {
    assert.strictEqual(rows.length, 1, JSON.stringify(rows));
    assert.strictEqual(rows[0].purpose, 'files the records of the archive');
    assert.strictEqual(rows[0].delegations, 1);
    assert.strictEqual(rows[0].signed, false);
  });
  const every = await ask(reader, 'agents', ['id']);
  const listed = await kit.call('GET', BASE + '/admin-api/agents');
  job.check('13. and every agent of the realm', function () {
    assert.strictEqual(every.length, listed.json.total, every.length +
      ' of ' + listed.json.total);
  });
  const live = () => ask(reader, 'agentDelegations', ['delegation'],
    { op: 'eq', field: 'agent', value: agent.id });
  assert.deepStrictEqual(await live(), [{ delegation: agent.delegation }]);
  await kit.admin(BASE, '/agent-delegations/suspend',
                  { id: agent.delegation });
  const stopped = await live();
  await kit.admin(BASE, '/agent-delegations/resume',
                  { id: agent.delegation });
  const again = await live();
  job.check('13. each live delegation is named, a suspended one is not',
    function () {
      assert.deepStrictEqual(stopped, []);
      assert.deepStrictEqual(again, [{ delegation: agent.delegation }]);
    });
  const none = await ask(await as(people.nobody.name), 'agents', ['id']);
  const own = await ask(await as(c.w.username), 'agents', ['id', 'owner']);
  job.check('13. somebody who may read no agent sees none, an owner theirs',
    function () {
      assert.deepStrictEqual(none, []);
      assert.ok(own.some((row) => row.id === agent.id), JSON.stringify(own));
      assert.ok(own.length < every.length || own.every((row) =>
        row.owner.toLowerCase() === c.w.dn.toLowerCase()),
      JSON.stringify(own));
    });
  log.debug('Leaving inventory().');
}

const RECORD = '/account-api/agent-sponsorships/record';

async function record(c) {
  log.debug('Entering record().');
  const agent = await running(c, 'record');
  const named = await person(c, 'accountable');
  const password = c.w.password;
  const weak = await portalSignin.signInToThePortal(BASE, named.name, null,
                                                    { password: password });
  refused(await weak.api('GET', RECORD),
          '14. somebody the realm does not name does not read the record');
  await setting('agents.accountablePerson', named.name);
  const shown = await weak.api('GET', RECORD);
  assert.strictEqual(shown.status, HttpStatus.OK, shown.text.slice(0, 400));
  const old = await kit.refusedAs(BASE, 'STS-AGENT-0728', function () {
    return weak.api('POST', RECORD, { digest: shown.json.check.digest });
  }, function (r) {
    return r.status === HttpStatus.FORBIDDEN;
  });
  job.check('14. a password signs nothing, and the page is told what does',
    function () {
      assert.strictEqual(old.json.stepUp.acrValues, 'phr');
      assert.strictEqual(shown.json.check.state, 'none');
    });
  const keys = passkeys.kit('sts_agent_governance', { log: log });
  const realm = { id: REALM, base: BASE, api: BASE + '/admin-api' };
  await keys.client(realm);
  const key = keys.authenticator({});
  const enrolled = await keys.enrol(weak, key);
  assert.ok(enrolled.done && enrolled.done.status === HttpStatus.OK,
    'the passkey: ' + JSON.stringify(enrolled.done || enrolled.begun)
      .slice(0, 400));
  const typed = await keys.typed(realm, named.name, { password: password });
  assert.ok(typed.step, 'no passkey step: ' + keys.said(typed.answer));
  const proved = await keys.ceremony(typed.step, function (armed) {
    return key.assert(armed.challenge);
  });
  const strong = await portalSignin.signInToThePortal(BASE, named.name, null,
    { cookie: proved.cookie });
  const digest = (await strong.api('GET', RECORD)).json.check.digest;
  const stale = await strong.api('POST', RECORD, { digest: 'another' });
  const done = await strong.api('POST', RECORD, { digest: digest });
  job.check('14. with a passkey they sign what they were shown, only',
    function () {
      assert.strictEqual(stale.status, HttpStatus.CONFLICT, stale.text);
      assert.strictEqual(done.status, HttpStatus.OK,
                         done.text.slice(0, 400));
      assert.strictEqual(done.json.view.check.state, 'signed');
    });
  const whole = () => kit.call('GET', BASE +
    '/admin-api/agent-accountability?check=true');
  const signed = await whole();
  await act('update', { id: agent.id, purpose: 'something else now' });
  const changed = await whole();
  job.check('14. a change of one row shows as unsigned', function () {
    assert.strictEqual(signed.json.check.state, 'signed');
    assert.ok(signed.json.rows.every((row) => row.signed));
    assert.strictEqual(signed.json.record.signer.toLowerCase(),
                       named.dn.toLowerCase());
    assert.strictEqual(changed.json.check.state, 'changed');
    assert.strictEqual(changed.json.check.changed, 1);
  });
  const used = await kit.call('GET', BASE + '/account-api/me', undefined,
    { authorization: 'Bearer ' + signed.json.record.statement });
  job.check('14. and the statement is no credential', function () {
    assert.strictEqual(used.status, HttpStatus.UNAUTHORIZED);
  });
  log.debug('Leaving record().');
}

async function trail(c) {
  log.debug('Entering trail().');
  const agent = await running(c, 'trail');
  const path = BASE + '/admin-api/agent-audit-trail?agent=' + agent.id;
  await kit.refusedAs(BASE, 'STS-AGENT-0735', function () {
    return kit.call('GET', path);
  }, function (r) {
    return r.status === HttpStatus.FORBIDDEN;
  });
  await setting('agents.auditTrailExport', 'true');
  await c.pep.ask(agent.urn, 'delete', c.w.audience);
  await act('suspend', { id: agent.id, reason: 'to be looked at' });
  await act('resume', { id: agent.id });
  const got = await kit.call('GET', path);
  assert.strictEqual(got.status, HttpStatus.OK, got.text.slice(0, 400));
  const jwks = (await kit.call('GET', BASE + '/oauth2/jwks')).json.keys;
  const said = await verifier.verify(got.text, jwks);
  const types = said.records.map((one) => one.action_type);
  job.check('15. the trail verifies with the realm\'s published keys',
    function () {
      assert.ok(said.ok && said.complete, said.why);
      assert.ok(types.indexOf('delegation') >= 0 &&
        said.records.some((one) => one.action_type === 'decision' &&
          one.outcome === 'denied') &&
        said.records.some((one) => one.action_detail.event === 'pause') &&
        said.records.some((one) => one.action_detail.event === 'resume'),
      types.join());
      assert.ok(got.text.indexOf(c.w.username) < 0 &&
                got.text.indexOf(c.w.audience) < 0);
    });
  const lines = got.text.trimEnd().split('\n');
  const altered = lines.slice();
  altered[1] = altered[1].replace('"success"', '"timeout"');
  for (const [what, all] of [['changed', altered],
    ['removed', lines.filter((_one, i) => i !== 1)],
    ['moved', [lines[0], lines[2], lines[1]].concat(lines.slice(3))]]) {
    const wrong = await verifier.verify(all.join('\n'), jwks);
    job.check('15. with a record ' + what + ' it does not', function () {
      assert.strictEqual(wrong.ok, false);
    });
  }
  const session = said.records.map((one) =>
    one.action_detail.execution_session).filter(Boolean)[0];
  const one = await kit.call('GET', BASE +
    '/admin-api/agent-audit-trail?session=' + session);
  const its = await verifier.verify(one.text, jwks);
  job.check('15. nor less for one session', function () {
    assert.ok(its.ok && its.complete, one.status + ' ' + its.why);
    assert.ok(its.records.every((row) => row.session_id === session));
  });
  log.debug('Leaving trail().');
}

async function main() {
  log.debug('Entering main().');
  await kit.admin(ROOT, '/realms/create', { id: REALM,
    domain: REALM + '.example.net', name: 'agent governance (#3028)',
    overrides: { 'global.mode': 'development', 'mail.transport': 'off' } });
  const c = { w: await worlds.world(BASE),
              pep: await doors.enforcementPoint(ROOT, REALM) };
  let failed = null;
  try {
    c.tokenOf = await doors.owners(BASE);
    c.operator = await person(c, 'operator');
    c.deputy = await person(c, 'deputy');
    c.group = 'agv-group-' + STAMP;
    await kit.admin(BASE, '/groups/create', { group: c.group });
    const problems = [];
    for (const part of [starts, quarantine, deputy, onePerson, leaves,
                        operations, delegates, classes, never, drill,
                        restricted, pauses, pausedByRisk, reviews, inventory,
                        record,
                        trail]) {
      try {
        await part(c);
      } catch (e) {
        log.debug('Caught in main(): ' + ((e && e.message) || e));
        problems.push(part.name + ': ' + String(e.message).slice(0, 500));
      }
    }
    assert.deepStrictEqual(problems, [], problems.join('\n'));
    assert.ok(job.checks >= 94, 'only ' + job.checks + ' checks ran');
  } catch (e) {
    failed = e;
  }
  // Rethrows `failed` once the anchors are gone.
  await c.pep.close(failed);
  await kit.admin(ROOT, '/realms/remove', { id: REALM });
  log.info(job.checks + ' checks passed. Test completed successfully.');
  log.debug('Leaving main().');
}

main().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
