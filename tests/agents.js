// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agents.js
//
// ===========================================================================
// THE AGENT REGISTER (#3028), in process, against the real directory.
//
// An agent is an entry under ou=agents. It is not a person. The owner and
// the sponsor are a person, a group, or an application. An agent cannot
// be either, and the lifecycle moves only by an explicit act. Nothing
// here changes a token. A presented token without admin:write is refused
// unless its subject is that agent's owner or an operator. A request
// with no token is development's open management API.
//
//   1. the refusals: a missing owner before a missing sponsor, a name
//      that is not a person, an agent DN before that check, a container
//      DN, a bare agent id that is only "no such person", and a text or
//      an expiry the register rejects;
//   2. a create starts pending, ignores an id and a lifecycle, and records
//      the actor rather than a body field;
//   3. the stored transitions, and the split between a terminal resume
//      and any other illegal act;
//   4. effective expiry: pending may still be activated, suspended may
//      still be resumed, restricted may not;
//   5. an update keeps an omitted field, clears an empty text, and will
//      not clear an owner;
//   6. the list filters on what a reader sees, and a page past the end
//      clamps;
//   7. the management API door: an unknown action names the acts, a
//      missing owner is 400, no answer carries a code, and a presented
//      token without admin:write is 403 unless the subject is that
//      agent's owner or an operator;
//   8. the page escapes an id, and a missing credentials array is an
//      empty table;
//   9. a credential is a reference. It confers no authority. A live
//      reference is unique. Suspending, expiring, revoking or
//      terminating the agent changes the credentials it holds. An
//      attestation is a digest, and a replay is refused.
//  10. a capability is a description. It is stored and returned.
//      Updating the list issues nothing, and a search for one does
//      not return the agent.
//  11. an agent does not administer the register. An unbound client
//      does, until that client id is stored on an agent. A disabled
//      owner can be replaced, and the agent can still be revoked.
//  12. a group can own an agent, and neither a group nor an application
//      can sponsor one.
//      Realm B does not return realm A's agent.
//  13. history and audit, reassignment, operators, a disabled or
//      deleted owner, delegations and sessions, a sponsor's
//      departure (a locked person, a deleted group, a deleted
//      application), a role, the entry's uuid, an OAuth client the
//      token endpoint would refuse, and a digest spent before it
//      is stored.
//  14. a stored credential or delegation act queues a signal, and the
//      module's sender is handed that event. A throw does not undo
//      the act. A result that asks to suspend the agent does not
//      ask again.
// ===========================================================================

delete process.env.CONFIG_FILE;

const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const applications = require('../common/applications');
const agents = require('../common/agents');
const errorCodes = require('../common/error_codes');
const agentsApi = require('../mgmt-api/agents_api');
const WebKit = require('../admin-ui/web_kit');
const AgentsPage = require('../admin-ui/web_agents');

const log = require('bunyan').createLogger({ name: 'agents',
  level: process.env.LOG_LEVEL || 'info' });

const NAME_OWNER = 'Name an owner. The owner is a person.';
const NAME_SPONSOR = 'Name a sponsor. The sponsor is a person.';
const NOT_OWNER = 'The owner is not a person, a group, or an ' +
  'application in this realm.';
const NOT_SPONSOR = 'The sponsor is one enabled person in this realm.';
const NOT_SPONSORED = 'The sponsor is not an enabled person in this realm.';
const NEEDS_WRITE = 'This operation needs admin:write.';
const SELF = 'An agent cannot own or sponsor an agent, including itself.';
const NOT_ADMIN = 'An agent does not administer the register.';
const NOT_ACTIVE_OWNER = 'The agent\'s owner is not an active person.';
const NOT_ALLOWED = 'That lifecycle act is not allowed from the agent\'s ' +
  'current state.';
const TERMINAL = 'The agent is in a terminal state, so it cannot be ' +
  'changed that way.';
const NO_AGENT = 'No such agent.';
const BAD_NAME = 'The display name was rejected.';
const BAD_PURPOSE = 'The purpose was rejected.';
const BAD_EXPIRY = 'The expiry must be an ISO-8601 instant in UTC, ' +
  'such as 2026-12-19T00:00:00Z.';
const PAST = '2000-01-01T00:00:00Z';
const FUTURE = '2099-01-01T00:00:00Z';
const KIND = 'The credential kind was rejected.';
const NAME_CRED = 'Name the credential.';
const NO_APP = 'That client is not an application in this realm.';
const BAD_CERT = 'The certificate reference was rejected.';
const BOUND = 'That credential is already bound to an agent.';
const OTHER = 'That credential is bound to a different agent.';
const NO_CRED = 'No such credential.';
const NOT_SPIFFE = 'That is not a SPIFFE ID.';
const NO_WORKLOAD = 'That SPIFFE ID does not name a workload.';
const RESERVED_ID = 'That SPIFFE ID is reserved.';
const NOT_BINDING = 'That credential is not a SPIFFE binding.';
const BAD_ATT = 'The attestation was rejected.';
const REPLAY = 'That attestation was already presented.';
const FULL = 'The agent already holds as many of those records as it ' +
  'can.';
const BAD_ATT_EXP = 'The attestation expiry must be an ISO-8601 ' +
  'instant in UTC, in the future.';
const CRED_ACT = 'That credential act is not allowed from the ' +
  'credential\'s current state.';
const NOT_ACTIVE_CRED = 'That credential cannot be activated while ' +
  'the agent is not active.';
const OPERATOR = 'An operator cannot change the owner, the deputy, the ' +
  'sponsor, or the operators.';
const CANNOT_DELEGATE = 'A restricted agent cannot delegate further.';
const CLIENT_BLOCKED = 'That OAuth client credential is suspended or ' +
  'revoked.';
const USABLE = 'The credential is usable as evidence. It confers no ' +
  'authority.';
const NOT_USABLE = 'The credential is not usable. It confers no ' +
  'authority.';
const NO_DIGEST = 'The credential has no current attestation.';
const OPTION_UNREAD = 'The require-attestation option could not be read.';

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

function make(owner, sponsor, extra, actor) {
  log.debug('Entering make().');
  const body = Object.assign({ owner: owner, sponsor: sponsor },
    extra || {});
  const result = agents.act('create', body, actor || 'the-admin');
  log.debug('Leaving make().');
  return result;
}

function move(id, action, extra, actor) {
  log.debug('Entering move().');
  const body = Object.assign({ id: id }, extra || {});
  const result = agents.act(action, body, actor || 'the-admin');
  log.debug('Leaving move().');
  return result;
}

function response() {
  log.debug('Entering response().');
  const res = {
    locals: { apiCaller: { name: 'admin' } },
    statusCode: 0,
    body: '',
    status: function (n) {
      res.statusCode = n;
      return res;
    },
    type: function () {
      return res;
    },
    set: function () {
      return res;
    },
    send: function (text) {
      res.body = text;
      return res;
    }
  };
  log.debug('Leaving response().');
  return res;
}

function run(t) {
  log.debug('Entering run().');
  const done = body(t).then(function () {
    return bodyThen(t);
  }).then(function () {
    drawn(t);
    log.debug('Leaving run().');
  });
  return done;
}

function body(t) {
  log.debug('Entering body().');
  const stamp = String(process.pid) + 'x' +
    nodeCrypto.randomBytes(3).toString('hex');
  const alice = 'agt-alice-' + stamp;
  const bob = 'agt-bob-' + stamp;
  const madeAlice = ldap.createUser(alice, { invent: false,
    attributes: { givenName: 'Alice', sn: 'Agent',
      mail: alice + '@example.test', cn: 'Alice Agent' } });
  const madeBob = ldap.createUser(bob, { invent: false,
    attributes: { givenName: 'Bob', sn: 'Agent',
      mail: bob + '@example.test', cn: 'Bob Agent' } });
  t.check(madeAlice && madeAlice.ok !== false &&
    madeBob && madeBob.ok !== false,
    'precondition: the two people were created',
    JSON.stringify([madeAlice, madeBob]));
  const agentsDn = 'ou=agents,' + ldap.baseDn();
  const agentDn = 'cn=00000000-0000-4000-8000-000000000099,' + agentsDn;

  t.log.info('=== 1. refusals ===');
  expect(t, agents.act('create', {}, 'the-admin'), 'STS-AGENT-0001',
    NAME_OWNER, '1a. a create with no owner names the owner');
  expect(t, make(alice, undefined), 'STS-AGENT-0002', NAME_SPONSOR,
    '1b. a create with no sponsor names the sponsor, after the owner');
  expect(t, make('nobody-' + stamp, alice), 'STS-AGENT-0001', NOT_OWNER,
    '1c. an unknown owner is not a principal');
  expect(t, make(alice, 'nobody-' + stamp), 'STS-AGENT-0002',
    NOT_SPONSOR, '1d. an unknown sponsor is not a principal');
  expect(t, make('   ', alice), 'STS-AGENT-0001', NAME_OWNER,
    '1e. a whitespace owner is missing, not a clear');
  expect(t, make('a'.repeat(1025), alice), 'STS-AGENT-0001', NOT_OWNER,
    '1f. an over-long owner is not a person, not a text rejection');
  expect(t, make(agentDn, 'nobody-' + stamp), 'STS-AGENT-0004', SELF,
    '1g. an agent DN is refused before the person check');
  expect(t, make(agentsDn, alice), 'STS-AGENT-0004', SELF,
    '1h. the agents container itself is an agent DN');
  expect(t, make('nobody-' + stamp, agentDn), 'STS-AGENT-0001',
    NOT_OWNER, '1i. a bad owner is reported before a bad sponsor');
  const pending = make(alice, bob, { purpose: 'seed ' + stamp });
  t.check(pending.ok === true, '1j. precondition: an agent exists',
    JSON.stringify(pending));
  expect(t, make(pending.agent.id, alice), 'STS-AGENT-0001', NOT_OWNER,
    '1k. a bare agent id is not a principal, not self-administration');
  expect(t, make(alice, alice, { displayName: 'n'.repeat(257) }),
    'STS-AGENT-0007', BAD_NAME, '1l. a display name over 256 is rejected');
  expect(t, make(alice, alice, { purpose: 'two\nlines' }),
    'STS-AGENT-0007', BAD_PURPOSE,
    '1m. a newline in the purpose is rejected');
  expect(t, make(alice, alice, { expiresAt: 'tomorrow' }),
    'STS-AGENT-0007', BAD_EXPIRY, '1n. an expiry must be an ISO instant');
  expect(t, make(alice, alice, { expiresAt: 'x'.repeat(65) }),
    'STS-AGENT-0007', BAD_EXPIRY,
    '1o. an expiry over 64 characters is rejected');
  expect(t, agents.act('nope', {}, 'the-admin'), 'STS-AGENT-0003',
    NOT_ALLOWED, '1p. an unknown act on the register is not a transition');

  t.log.info('=== 2. create ===');
  const created = make(alice, alice, {
    id: 'client-chosen', lifecycle: 'active', actor: 'forged',
    displayName: '   ', purpose: 'desk ' + stamp, description: 'note'
  });
  const agent = created.agent || {};
  const change = agent.lifecycleChange || {};
  t.check(created.ok === true && agent.lifecycle === 'pending' &&
    agent.effectiveLifecycle === 'pending' &&
    agent.createdBy === 'the-admin' && agent.id !== 'client-chosen' &&
    /^[0-9a-f-]{36}$/.test(agent.id) && agent.displayName === null &&
    agent.purpose === 'desk ' + stamp &&
    Array.isArray(agent.capabilities) &&
    agent.capabilities.length === 0 &&
    String(agent.dn).indexOf(',ou=agents,') >= 0 &&
    change.from === '' && change.to === 'pending' &&
    change.actor === 'the-admin' && change.reason === null &&
    created.message === 'The agent ' + agent.id +
      ' was registered and is pending.' && clean(created),
    '2. a create starts pending and ignores the body\'s id, lifecycle ' +
    'and actor', JSON.stringify(created));
  t.check(agent.owner === agent.sponsor &&
    String(agent.owner).indexOf(alice) >= 0,
    '2b. the same person may own and sponsor the agent',
    JSON.stringify(agent));

  t.log.info('=== 3. lifecycle ===');
  const id = agent.id;
  const active = move(id, 'activate');
  t.check(active.ok === true && active.agent.lifecycle === 'active' &&
    active.message === 'The agent ' + id + ' is active.',
    '3a. activate stores active', JSON.stringify(active));
  const suspended = move(id, 'suspend');
  t.check(suspended.ok === true &&
    suspended.agent.lifecycle === 'suspended',
    '3b. suspend stores suspended', JSON.stringify(suspended));
  const resumed = move(id, 'resume');
  t.check(resumed.ok === true && resumed.agent.lifecycle === 'active',
    '3c. resume from suspended stores active', JSON.stringify(resumed));
  const restricted = move(id, 'restrict');
  t.check(restricted.ok === true &&
    restricted.agent.lifecycle === 'restricted',
    '3d. restrict stores restricted', JSON.stringify(restricted));
  const resumedAgain = move(id, 'resume');
  t.check(resumedAgain.ok === true &&
    resumedAgain.agent.lifecycle === 'active',
    '3e. resume from restricted stores active',
    JSON.stringify(resumedAgain));
  const expired = move(id, 'expire');
  t.check(expired.ok === true && expired.agent.lifecycle === 'expired' &&
    expired.agent.effectiveLifecycle === 'expired',
    '3f. expire stores expired', JSON.stringify(expired));
  expect(t, move(id, 'resume'), 'STS-AGENT-0008', TERMINAL,
    '3g. a stored-expired agent cannot be resumed');
  expect(t, move(id, 'suspend'), 'STS-AGENT-0003', NOT_ALLOWED,
    '3h. another act on a stored-expired agent is not a transition');

  const second = make(bob, alice, { purpose: 'revoke ' + stamp });
  const secondId = second.agent.id;
  t.check(move(secondId, 'activate').ok === true, '3i. precondition',
    JSON.stringify(second));
  const revoked = move(secondId, 'revoke', { reason: 'left' });
  t.check(revoked.ok === true && revoked.agent.lifecycle === 'revoked' &&
    revoked.agent.lifecycleChange.reason === 'left',
    '3j. revoke stores revoked and the reason', JSON.stringify(revoked));
  expect(t, move(secondId, 'resume'), 'STS-AGENT-0008', TERMINAL,
    '3k. a revoked agent cannot be resumed');
  expect(t, move(secondId, 'activate'), 'STS-AGENT-0003', NOT_ALLOWED,
    '3l. another act on a revoked agent is not a transition');
  expect(t, move(secondId, 'update', { displayName: 'no' }),
    'STS-AGENT-0008', TERMINAL, '3m. a revoked agent cannot be updated');
  const terminated = move(secondId, 'terminate');
  t.check(terminated.ok === true &&
    terminated.agent.lifecycle === 'terminated',
    '3n. terminate of a revoked agent stores terminated',
    JSON.stringify(terminated));
  expect(t, move(secondId, 'resume'), 'STS-AGENT-0008', TERMINAL,
    '3o. a terminated agent cannot be resumed');
  const expiredTerminated = move(secondId, 'expire');
  t.check(expiredTerminated.ok === true &&
    expiredTerminated.agent.lifecycle === 'expired',
    '3p. expire of a terminated agent stores expired',
    JSON.stringify(expiredTerminated));
  expect(t, move(secondId, 'resume'), 'STS-AGENT-0008', TERMINAL,
    '3p. that agent cannot be resumed');
  expect(t, move(secondId, 'activate'), 'STS-AGENT-0003', NOT_ALLOWED,
    '3p. that agent cannot be activated');

  t.log.info('=== 4. effective expiry ===');
  const pastPending = make(alice, bob, { expiresAt: PAST,
    purpose: 'past ' + stamp });
  const pastId = pastPending.agent.id;
  t.check(pastPending.ok === true &&
    pastPending.agent.lifecycle === 'pending' &&
    pastPending.agent.effectiveLifecycle === 'expired',
    '4a. a pending agent past its expiry is still pending, and a ' +
    'reader sees expired', JSON.stringify(pastPending));
  const pendingLife = make(alice, bob, {
    purpose: 'pending-expire ' + stamp });
  const pendingExpired = move(pendingLife.agent.id, 'expire');
  t.check(pendingLife.ok === true && pendingExpired.ok === true &&
    pendingExpired.agent.lifecycle === 'expired' &&
    pendingExpired.agent.effectiveLifecycle === 'expired',
    '4b. expire of a pending agent stores expired',
    JSON.stringify(pendingExpired));
  expect(t, move(pendingLife.agent.id, 'resume'), 'STS-AGENT-0008',
    TERMINAL, '4b. that expired agent cannot be resumed');
  expect(t, move(pendingLife.agent.id, 'activate'), 'STS-AGENT-0003',
    NOT_ALLOWED, '4b. that expired agent cannot be activated');
  const pastActive = move(pastId, 'activate');
  t.check(pastActive.ok === true &&
    pastActive.agent.lifecycle === 'active' &&
    pastActive.agent.effectiveLifecycle === 'expired',
    '4c. activating that agent stores active and a reader still sees ' +
    'expired', JSON.stringify(pastActive));
  const still = move(pastId, 'update', { displayName: 'still' });
  t.check(still.ok === true && still.agent.displayName === 'still' &&
    still.agent.lifecycle === 'active',
    '4d. an active agent a reader sees as expired can be updated',
    JSON.stringify(still));
  const later = move(pastId, 'update', { expiresAt: FUTURE });
  t.check(later.ok === true &&
    later.agent.effectiveLifecycle === 'active',
    '4e. a future expiry makes the same agent active to a reader',
    JSON.stringify(later));
  const held = move(pastId, 'suspend');
  t.check(held.ok === true, '4f. precondition: suspended',
    JSON.stringify(held));
  const heldPast = move(pastId, 'update', { expiresAt: PAST });
  t.check(heldPast.ok === true &&
    heldPast.agent.lifecycle === 'suspended' &&
    heldPast.agent.effectiveLifecycle === 'suspended',
    '4g. a suspended agent past its expiry stays suspended',
    JSON.stringify(heldPast));
  const heldResume = move(pastId, 'resume');
  t.check(heldResume.ok === true &&
    heldResume.agent.lifecycle === 'active',
    '4h. that suspended agent may be resumed',
    JSON.stringify(heldResume));

  const boxed = make(bob, bob, { purpose: 'box ' + stamp });
  const boxedId = boxed.agent.id;
  t.check(move(boxedId, 'activate').ok === true &&
    move(boxedId, 'restrict').ok === true, '4i. precondition',
    JSON.stringify(boxed));
  const boxedPast = move(boxedId, 'update', { expiresAt: PAST });
  t.check(boxedPast.ok === true &&
    boxedPast.agent.lifecycle === 'restricted' &&
    boxedPast.agent.effectiveLifecycle === 'expired',
    '4j. a restricted agent past its expiry is expired to a reader',
    JSON.stringify(boxedPast));
  expect(t, move(boxedId, 'resume'), 'STS-AGENT-0008', TERMINAL,
    '4k. that agent cannot be resumed');

  t.log.info('=== 5. update ===');
  const edited = make(alice, bob, { displayName: 'Keep',
    purpose: 'P ' + stamp, description: 'D' });
  const editedId = edited.agent.id;
  const kept = move(editedId, 'update', { purpose: 'P2 ' + stamp });
  t.check(kept.ok === true && kept.agent.displayName === 'Keep' &&
    kept.agent.purpose === 'P2 ' + stamp &&
    kept.agent.description === 'D',
    '5a. an omitted field stays', JSON.stringify(kept));
  const cleared = move(editedId, 'update', { displayName: '' });
  t.check(cleared.ok === true && cleared.agent.displayName === null &&
    cleared.agent.purpose === 'P2 ' + stamp,
    '5b. an empty display name clears, and the purpose stays',
    JSON.stringify(cleared));
  expect(t, move(editedId, 'update', { owner: '' }), 'STS-AGENT-0001',
    NAME_OWNER, '5c. an empty owner is not a clear');
  const moved = move(editedId, 'update', { owner: bob });
  t.check(moved.ok === true &&
    String(moved.agent.owner).indexOf(bob) >= 0 &&
    String(moved.agent.sponsor).indexOf(alice) < 0 &&
    String(moved.agent.sponsor).indexOf(bob) >= 0,
    '5d. the owner changes and the sponsor stays',
    JSON.stringify(moved));
  const noExpiry = move(editedId, 'update', { expiresAt: '' });
  t.check(noExpiry.ok === true && noExpiry.agent.expiresAt === null,
    '5e. an empty expiry clears it', JSON.stringify(noExpiry));

  t.log.info('=== 6. list ===');
  const listed = agents.list({ q: stamp, per: 1, page: 9999 });
  t.check(listed.kind === 'list' && listed.matched >= 1 &&
    listed.page === listed.pages && listed.agents.length === 1 &&
    listed.agentsPaging.total === listed.matched &&
    listed.total >= listed.matched && listed.kind !== undefined,
    '6a. a page past the end is the last page of the match',
    JSON.stringify(listed));
  const none = agents.list({ q: stamp, lifecycle: 'not-a-state' });
  t.check(none.kind === 'list' && none.matched === 0 &&
    none.agents.length === 0 && none.total >= listed.total,
    '6b. an unknown lifecycle matches nothing and is not a missing agent',
    JSON.stringify(none));
  const one = agents.list({ agent: id });
  t.check(one.kind === 'one' && one.found === true &&
    one.agent.id === id, '6c. one id is that agent', JSON.stringify(one));
  const missing = agents.list({ agent: 'missing-' + stamp });
  t.check(missing.kind === 'missing' && codeOf(missing) ===
    'STS-AGENT-0005' && clean(missing),
    '6d. an unknown id is no such agent', JSON.stringify(missing));
  const blank = agents.list({ agent: '   ' });
  t.check(blank.kind === 'list',
    '6e. an empty agent query is the list', JSON.stringify(blank));
  const longId = agents.list({ agent: 'x'.repeat(129) });
  t.check(longId.kind === 'missing' && codeOf(longId) === 'STS-AGENT-0005',
    '6f. an id over 128 characters is no such agent',
    JSON.stringify(longId));
  const owned = agents.list({ owner: alice, q: stamp });
  t.check(owned.kind === 'list' && owned.matched >= 1 &&
    owned.agents.every(function (row) {
      return String(row.owner).indexOf(alice) >= 0;
    }), '6g. an owner filter names that person', JSON.stringify(owned));
  const seen = agents.list({ q: stamp, lifecycle: 'expired' });
  t.check(seen.matched >= 1 && seen.agents.every(function (row) {
    return row.effectiveLifecycle === 'expired';
  }), '6h. a lifecycle filter uses the lifecycle a reader sees',
    JSON.stringify(seen));

  declared(t, alice, bob, stamp);

  return bindings(t, alice, stamp).then(function () {
    return sections(t, alice, bob, stamp);
  }).then(function () {
    signalsOf(t, alice, stamp);
    principals(t, alice, bob, stamp);
    realmsOf(t, stamp);
    log.debug('Leaving body().');
    return { stamp: stamp, alice: alice, bob: bob };
  });
}

function fingerprint(label) {
  log.debug('Entering fingerprint().');
  const hex = nodeCrypto.createHash('sha256').update(String(label))
    .digest('hex');
  log.debug('Leaving fingerprint().');
  return 'certificate-sha256:' + hex;
}

function byId(agent, id) {
  log.debug('Entering byId().');
  const rows = (agent && agent.credentials) || [];
  let found = null;
  rows.forEach(function (row) {
    if (row.id === id) {
      found = row;
    }
  });
  log.debug('Leaving byId().');
  return found;
}

function attestationOf(agent, digest) {
  log.debug('Entering attestationOf().');
  const rows = (agent && agent.attestations) || [];
  let found = null;
  rows.forEach(function (row) {
    if (row.digest === digest) {
      found = row;
    }
  });
  log.debug('Leaving attestationOf().');
  return found;
}

function sameList(left, right) {
  log.debug('Entering sameList().');
  const out = JSON.stringify(left) === JSON.stringify(right);
  log.debug('Leaving sameList().');
  return out;
}

function declared(t, alice, bob, stamp) {
  log.debug('Entering declared().');
  t.log.info('=== 10. capabilities are descriptions ===');
  const bad = 'The capabilities were rejected.';
  expect(t, make(alice, alice, { capabilities: 'payroll.pay' }),
    'STS-AGENT-0007', bad,
    '10a. a capability that is not a list is rejected');
  expect(t, make(alice, alice, { capabilities: ['pay\nroll'] }),
    'STS-AGENT-0007', bad,
    '10b. a newline in a capability is rejected');
  expect(t, make(alice, alice, { capabilities: [''] }),
    'STS-AGENT-0007', bad,
    '10c. an empty capability is rejected');
  expect(t, make(alice, alice, { capabilities: ['x'.repeat(257)] }),
    'STS-AGENT-0007', bad,
    '10d. a capability over 256 characters is rejected');
  const many = [];
  for (let i = 0; i < 33; i++) {
    many.push('cap-' + i);
  }
  expect(t, make(alice, alice, { capabilities: many }),
    'STS-AGENT-0007', bad,
    '10e. more than 32 capabilities are rejected');

  const clientText = 'sts-client-' + stamp;
  const created = make(alice, alice, {
    capabilities: ['payroll.pay', ' payroll.pay ', clientText]
  });
  const agent = created.agent || {};
  t.check(created.ok === true && created.access_token === undefined &&
    sameList(agent.capabilities, ['payroll.pay', clientText]) &&
    clean(created),
    '10f. a create stores the list and issues nothing',
    JSON.stringify(created));

  const id = agent.id;
  const active = move(id, 'activate');
  t.check(active.ok === true && active.agent &&
    sameList(active.agent.capabilities, ['payroll.pay', clientText]),
    '10g. a lifecycle act keeps the list',
    JSON.stringify(active && active.agent));

  const changed = agents.act('update', {
    id: id, capabilities: ['payroll.pay', 'desk.read']
  }, 'the-admin');
  const found = agents.list({ q: 'payroll.pay' });
  const rows = found && found.agents ? found.agents : [];
  const hit = rows.some(function (row) {
    return row.id === id;
  });
  t.check(changed && changed.ok === true &&
    changed.access_token === undefined && changed.agent &&
    sameList(changed.agent.capabilities,
      ['payroll.pay', 'desk.read']) &&
    hit === false && clean(changed),
    '10h. updating the list stores it and issues nothing',
    JSON.stringify({ changed: changed, hit: hit }));

  expect(t, agents.act('update', {
    id: id, capabilities: ['payroll.pay\n']
  }, 'the-admin'), 'STS-AGENT-0007', bad,
    '10j. a bad list on update is rejected');
  const kept = agents.list({ agent: id });
  t.check(kept.kind === 'one' && kept.agent &&
    sameList(kept.agent.capabilities, ['payroll.pay', 'desk.read']),
    '10k. a rejected list leaves the stored list',
    JSON.stringify(kept.agent));

  const cleared = agents.act('update', {
    id: id, capabilities: []
  }, 'the-admin');
  t.check(cleared.ok === true && cleared.agent &&
    sameList(cleared.agent.capabilities, []) &&
    cleared.access_token === undefined,
    '10l. an empty list clears the capabilities',
    JSON.stringify(cleared.agent));
  const omitted = agents.act('update', {
    id: id, purpose: 'kept ' + stamp
  }, 'the-admin');
  t.check(omitted.ok === true && omitted.agent &&
    omitted.agent.purpose === 'kept ' + stamp &&
    sameList(omitted.agent.capabilities, []),
    '10m. an omitted list keeps the stored list',
    JSON.stringify(omitted.agent));

  t.log.info('=== 11. an agent does not administer ===');
  const seed = make(alice, bob, { purpose: 'actor ' + stamp });
  const seedId = seed.agent && seed.agent.id;
  const before = agents.list({}).total;
  const byId = make(alice, bob, { purpose: 'child ' + stamp },
    seedId);
  const afterId = agents.list({}).total;
  expect(t, byId, 'STS-AGENT-0004', NOT_ADMIN,
    '11a. an actor that is an agent id does not register');
  t.check(seed.ok === true && afterId === before,
    '11a. that refusal does not add an agent',
    JSON.stringify({ before: before, after: afterId }));

  const client = 'agt-free-' + stamp;
  const madeApp = applications.createApplication({ identifier: client });
  const beforeFree = agents.list({}).total;
  const caller = {
    kind: 'application',
    name: client,
    sub: '',
    clientId: client
  };
  const free = make(alice, bob, { purpose: 'free ' + stamp }, caller);
  const afterFree = agents.list({}).total;
  t.check(madeApp.ok === true && free.ok === true &&
    afterFree === beforeFree + 1 && clean(free),
    '11b. an unbound client is not refused as an agent',
    JSON.stringify(free));
  const stored = move(free.agent.id, 'issueCredential', {
    kind: 'oauth-client', ref: client
  });
  const beforeBound = agents.list({}).total;
  const bound = make(alice, bob, { purpose: 'bound ' + stamp }, caller);
  const afterBound = agents.list({}).total;
  expect(t, bound, 'STS-AGENT-0004', NOT_ADMIN,
    '11b. that client, once stored, does not register');
  t.check(stored.ok === true && afterBound === beforeBound,
    '11b. that refusal does not add an agent',
    JSON.stringify({ stored: stored.ok, before: beforeBound,
      after: afterBound }));
  const byOwner = move(seedId, 'update', { owner: bob }, caller);
  const bySponsor = move(seedId, 'update', { sponsor: alice }, caller);
  expect(t, byOwner, 'STS-AGENT-0004', NOT_ADMIN,
    '11b. the stored client does not change an owner');
  expect(t, bySponsor, 'STS-AGENT-0004', NOT_ADMIN,
    '11b. the stored client does not change a sponsor');

  const sponsor = seed.agent ? String(seed.agent.sponsor) : '';
  const byDn = move(seedId, 'update', { sponsor: alice },
    seed.agent && seed.agent.dn);
  const reread = agents.list({ agent: seedId });
  const stayed = reread.agent ? String(reread.agent.sponsor) : '';
  expect(t, byDn, 'STS-AGENT-0004', NOT_ADMIN,
    '11c. the agent itself does not change its sponsor');
  t.check(stayed === sponsor,
    '11c. the sponsor is unchanged',
    JSON.stringify({ stayed: stayed, sponsor: sponsor }));

  const revocable = make(alice, bob, {
    purpose: 'lock-revoke ' + stamp });
  const editable = make(alice, bob, {
    displayName: 'Locked', purpose: 'lock-edit ' + stamp });
  const accounts = require('../common/account_state');
  const off = accounts.setDisabled(alice, true, {
    actor: 'the-admin' });
  const revoked = move(revocable.agent.id, 'revoke');
  t.check(off && off.ok === true && revocable.ok === true &&
    editable.ok === true && revoked.agent &&
    revoked.agent.lifecycle === 'revoked' && clean(revoked),
    '11d. a disabled owner can still be revoked',
    JSON.stringify({ off: !!(off && off.ok),
      lifecycle: revoked.agent && revoked.agent.lifecycle }));
  expect(t, move(editable.agent.id, 'update', {
    displayName: 'No' }), 'STS-AGENT-0063', NOT_ACTIVE_OWNER,
    '11e. a display-name update stays refused');
  const reassigned = move(editable.agent.id, 'update', {
    owner: bob });
  const on = accounts.setDisabled(alice, false, {
    actor: 'the-admin' });
  t.check(reassigned.ok === true && reassigned.agent &&
    String(reassigned.agent.owner).indexOf(bob) >= 0 &&
    clean(reassigned) && on && on.ok === true &&
    accounts.isDisabled(alice) === false,
    '11f. an active person can replace a disabled owner',
    JSON.stringify(reassigned.agent));

  const urnName = {
    name: 'urn:uuid:' + seedId,
    kind: 'person',
    sub: '',
    clientId: ''
  };
  const urnSub = {
    name: 'agt-person-' + stamp,
    kind: 'person',
    sub: 'urn:uuid:' + seedId,
    clientId: ''
  };
  expect(t, make(alice, bob, { purpose: 'urn-name ' + stamp }, urnName),
    'STS-AGENT-0004', NOT_ADMIN,
    '11g. urn:uuid of an agent id does not register');
  expect(t, make(alice, bob, { purpose: 'urn-sub ' + stamp }, urnSub),
    'STS-AGENT-0004', NOT_ADMIN,
    '11g. the same subject on sub does not register');
  const urnOwner = move(seedId, 'update', { owner: bob }, urnName);
  expect(t, urnOwner, 'STS-AGENT-0004', NOT_ADMIN,
    '11g. urn:uuid of an agent id does not change an owner');

  const spiffe = 'spiffe://example.test/workload/actor-' + stamp;
  const spiffeCred = move(seedId, 'issueCredential', {
    kind: 'spiffe', ref: spiffe
  });
  t.check(spiffeCred.ok === true,
    '11h. precondition: the SPIFFE credential was stored',
    JSON.stringify(spiffeCred));
  const spiffeName = {
    name: spiffe, kind: 'person', sub: '', clientId: ''
  };
  const spiffeSub = {
    name: 'agt-person-' + stamp, kind: 'person', sub: spiffe, clientId: ''
  };
  expect(t, make(alice, bob, { purpose: 'spiffe-name ' + stamp },
    spiffeName), 'STS-AGENT-0004', NOT_ADMIN,
    '11h. a stored SPIFFE ID does not register');
  expect(t, make(alice, bob, { purpose: 'spiffe-sub ' + stamp },
    spiffeSub), 'STS-AGENT-0004', NOT_ADMIN,
    '11h. the same SPIFFE ID on sub does not register');
  const spiffeOwner = move(seedId, 'update', { owner: alice }, spiffeName);
  expect(t, spiffeOwner, 'STS-AGENT-0004', NOT_ADMIN,
    '11h. a stored SPIFFE ID does not change an owner');

  const stray = '11111111-1111-4111-8111-' +
    nodeCrypto.randomBytes(6).toString('hex');
  const beforeStray = agents.list({}).total;
  const byStray = make(alice, bob, { purpose: 'stray ' + stamp }, {
    name: stray, kind: 'person', sub: '',
    clientId: 'not-stored-' + stamp
  });
  t.check(byStray.ok === true && byStray.agent &&
    byStray.agent.createdBy === stray &&
    agents.list({}).total === beforeStray + 1 && clean(byStray),
    '11i. a bare uuid that is not an agent id is not an agent',
    JSON.stringify(byStray));
  log.debug('Leaving declared().');
}

async function bindings(t, alice, stamp) {
  log.debug('Entering bindings().');
  t.log.info('=== 9. credentials ===');
  const client = 'agt-client-' + stamp;
  const otherClient = 'agt-other-' + stamp;
  const rotatedClient = 'agt-rotated-' + stamp;
  const madeClient = applications.createApplication({ identifier: client });
  const madeOther = applications.createApplication({
    identifier: otherClient });
  const madeRotated = applications.createApplication({
    identifier: rotatedClient });
  t.check(madeClient.ok === true && madeOther.ok === true &&
    madeRotated.ok === true,
    '9 precondition: the three applications exist',
    JSON.stringify([madeClient, madeOther, madeRotated]));

  const pending = make(alice, alice, { purpose: 'cred ' + stamp });
  const pendingId = pending.agent.id;
  t.check(Array.isArray(pending.agent.credentials) &&
    pending.agent.credentials.length === 0 &&
    Array.isArray(pending.agent.attestations) &&
    pending.agent.attestations.length === 0,
    '9a. a new agent holds no credential and no attestation',
    JSON.stringify(pending.agent));

  expect(t, move(pendingId, 'issueCredential', {
    kind: 'oauth-client', ref: 'missing-' + stamp
  }), 'STS-AGENT-0009', NO_APP, '9b. an unknown client is not recorded');
  expect(t, move(pendingId, 'issueCredential', {
    kind: 'nope', ref: client
  }), 'STS-AGENT-0009', KIND, '9c. an unknown kind is rejected');
  expect(t, move(pendingId, 'issueCredential', {
    kind: 'oauth-client', ref: '   '
  }), 'STS-AGENT-0009', NAME_CRED, '9d. an empty reference is rejected');
  expect(t, move(pendingId, 'issueCredential', {
    kind: 'certificate', ref: 'certificate-sha256:ABCD'
  }), 'STS-AGENT-0009', BAD_CERT,
    '9e. a certificate reference must be 64 lowercase hex digits');

  const inactive = move(pendingId, 'issueCredential', {
    kind: 'certificate', ref: fingerprint('pending-' + stamp)
  });
  const inactiveCred = byId(inactive.agent,
    inactive.message && inactive.message.split(' ')[2]);
  t.check(inactive.ok === true && inactiveCred &&
    inactiveCred.status === 'inactive' &&
    inactiveCred.usable === false && inactiveCred.authority === false &&
    inactiveCred.history[0].act === 'issue' &&
    inactiveCred.history[0].from === '' &&
    inactiveCred.history[0].to === 'inactive' &&
    inactiveCred.history[0].actor === 'the-admin' &&
    inactive.message === 'The credential ' + inactiveCred.id +
      ' was recorded.',
    '9f. a credential on a pending agent starts inactive',
    JSON.stringify(inactive));
  const staysIssued = move(pendingId, 'issueCredential', {
    kind: 'certificate', ref: fingerprint('stays-' + stamp)
  });
  const stays = byId(staysIssued.agent,
    staysIssued.message && staysIssued.message.split(' ')[2]);
  t.check(staysIssued.ok === true && stays &&
    stays.status === 'inactive',
    '9f2. a second pending credential is also inactive',
    JSON.stringify(staysIssued));
  expect(t, move(pendingId, 'activateCredential', {
    credential: inactiveCred.id
  }), 'STS-AGENT-0015', NOT_ACTIVE_CRED,
    '9g. a pending agent cannot activate a credential');

  const active = move(pendingId, 'activate');
  t.check(active.ok === true &&
    byId(active.agent, inactiveCred.id).status === 'inactive',
    '9h. activating the agent does not activate the credential',
    JSON.stringify(active.agent.credentials));

  const issued = move(pendingId, 'issueCredential', {
    kind: 'oauth-client', ref: client
  });
  const live = byId(issued.agent,
    issued.message && issued.message.split(' ')[2]);
  t.check(issued.ok === true && live && live.status === 'active' &&
    live.usable === true && live.authority === false &&
    live.ref === client && live.kind === 'oauth-client',
    '9i. a credential on an active agent starts active and usable',
    JSON.stringify(issued));
  expect(t, move(pendingId, 'issueCredential', {
    kind: 'oauth-client', ref: client
  }), 'STS-AGENT-0010', BOUND,
    '9j. a live reference cannot be recorded twice');

  const turnedOn = move(pendingId, 'activateCredential', {
    credential: inactiveCred.id
  });
  t.check(turnedOn.ok === true &&
    byId(turnedOn.agent, inactiveCred.id).status === 'active' &&
    turnedOn.message === 'The credential ' + inactiveCred.id +
      ' is active.',
    '9k. an inactive credential becomes active by its own act',
    JSON.stringify(turnedOn));
  expect(t, move(pendingId, 'suspendCredential', {
    credential: 'missing-' + stamp
  }), 'STS-AGENT-0013', NO_CRED, '9l. an unknown credential is not moved');
  expect(t, move(pendingId, 'activateCredential', {
    credential: inactiveCred.id
  }), 'STS-AGENT-0015', CRED_ACT,
    '9m. an active credential is not activated again');

  const held = move(pendingId, 'suspendCredential', {
    credential: live.id
  });
  t.check(held.ok === true &&
    byId(held.agent, live.id).status === 'suspended' &&
    byId(held.agent, inactiveCred.id).status === 'active',
    '9n. suspending one credential leaves the other',
    JSON.stringify(held.agent.credentials));

  const agentSuspended = move(pendingId, 'suspend');
  t.check(agentSuspended.ok === true &&
    byId(agentSuspended.agent, inactiveCred.id).status === 'suspended' &&
    byId(agentSuspended.agent, live.id).status === 'suspended',
    '9o. suspending the agent suspends an active credential',
    JSON.stringify(agentSuspended.agent.credentials));
  t.check(stays &&
    byId(agentSuspended.agent, stays.id).status === 'inactive',
    '9o2. suspending the agent leaves an inactive credential',
    JSON.stringify(agentSuspended.agent.credentials));
  const agentResumed = move(pendingId, 'resume');
  t.check(agentResumed.ok === true &&
    agentResumed.agent.lifecycle === 'active' &&
    byId(agentResumed.agent, live.id).status === 'suspended' &&
    byId(agentResumed.agent, live.id).usable === false,
    '9p. resuming the agent does not reactivate a credential',
    JSON.stringify(agentResumed.agent.credentials));

  const back = move(pendingId, 'activateCredential', {
    credential: live.id
  });
  t.check(back.ok === true && byId(back.agent, live.id).usable === true,
    '9q. activating the credential makes it usable again',
    JSON.stringify(back));

  const rotated = move(pendingId, 'rotateCredential', {
    credential: live.id, ref: rotatedClient
  });
  const replaced = (rotated.agent.credentials || []).filter(
    function (row) {
      return row.rotatedFrom === live.id;
    })[0];
  t.check(rotated.ok === true && rotated.agent.id === pendingId &&
    byId(rotated.agent, live.id).status === 'revoked' &&
    replaced && replaced.status === 'active' &&
    replaced.ref === rotatedClient && replaced.authority === false &&
    rotated.message === 'The credential ' + replaced.id +
      ' replaced ' + live.id + '.',
    '9r. rotating keeps the agent and revokes the old reference',
    JSON.stringify(rotated));
  const reused = move(pendingId, 'issueCredential', {
    kind: 'oauth-client', ref: client
  });
  t.check(reused.ok === true,
    '9s. a revoked reference can be recorded again',
    JSON.stringify(reused));

  const second = make(alice, alice, { purpose: 'other ' + stamp });
  expect(t, move(second.agent.id, 'issueCredential', {
    kind: 'oauth-client', ref: rotatedClient
  }), 'STS-AGENT-0010', BOUND,
    '9t. another agent cannot take a live reference');
  const resolved = move('', 'resolveCredential', {
    kind: 'oauth-client', ref: rotatedClient
  });
  t.check(resolved.ok === true && resolved.agent.id === pendingId &&
    resolved.message === USABLE && clean(resolved),
    '9u. resolving a live reference names its agent and no authority',
    JSON.stringify(resolved));
  expect(t, move('', 'resolveCredential', {
    id: second.agent.id, kind: 'oauth-client', ref: rotatedClient
  }), 'STS-AGENT-0010', OTHER,
    '9v. a reference bound to another agent is refused');
  expect(t, move('', 'resolveCredential', {
    kind: 'oauth-client', ref: 'missing-' + stamp
  }), 'STS-AGENT-0013', NO_CRED,
    '9w. an unbound reference is no such credential');
  expect(t, move('', 'resolveCredential', {
    id: 'x'.repeat(129), kind: 'oauth-client', ref: rotatedClient
  }), 'STS-AGENT-0005', NO_AGENT,
    '9x. a resolve id over 128 characters is no such agent');

  const spiffe = 'spiffe://example.test/workload/' + stamp;
  const recorded = move(pendingId, 'issueCredential', {
    kind: 'spiffe', ref: spiffe
  });
  const workload = byId(recorded.agent,
    recorded.message && recorded.message.split(' ')[2]);
  t.check(recorded.ok === true && workload &&
    workload.ref === spiffe && workload.status === 'active',
    '9y. a SPIFFE ID is stored as the parsed identifier',
    JSON.stringify(recorded));
  expect(t, move(pendingId, 'issueCredential', {
    kind: 'spiffe', ref: 'not-a-spiffe'
  }), 'STS-AGENT-0009', NOT_SPIFFE, '9z. a SPIFFE kind needs a SPIFFE ID');
  expect(t, move(pendingId, 'issueCredential', {
    kind: 'spiffe', ref: 'spiffe://example.test'
  }), 'STS-AGENT-0009', NO_WORKLOAD,
    '9aa. a trust domain alone does not name a workload');
  expect(t, move(pendingId, 'issueCredential', {
    kind: 'spiffe', ref: 'spiffe://example.test/spire/server'
  }), 'STS-AGENT-0009', RESERVED_ID,
    '9ab. a reserved SPIFFE path is refused');
  expect(t, move(pendingId, 'attestWorkload', {
    credential: live.id, attestation: 'bytes-' + stamp,
    expiresAt: FUTURE
  }), 'STS-AGENT-0009', NOT_BINDING,
    '9ac. an attestation names a SPIFFE credential');

  const material = 'workload-attestation-' + stamp;
  const digest = nodeCrypto.createHash('sha256').update(material)
    .digest('hex');
  const attested = await move(pendingId, 'attestWorkload', {
    credential: workload.id, attestation: material, expiresAt: FUTURE
  });
  const att = attestationOf(attested.agent, digest);
  t.check(attested.ok === true && att && att.credentialId === workload.id &&
    att.fresh === true && att.expiresAt === FUTURE &&
    JSON.stringify(attested).indexOf(material) < 0 &&
    attested.message === 'The attestation ' + att.id + ' was recorded.',
    '9ad. an attestation is stored as a digest and the bytes are not',
    JSON.stringify(attested.agent.attestations));
  expect(t, move(second.agent.id, 'attestWorkload', {
    credential: workload.id, attestation: material, expiresAt: FUTURE
  }), 'STS-AGENT-0013', NO_CRED,
    '9ae. an attestation names a credential of that agent');
  const secondSpiffe = move(second.agent.id, 'activate');
  const secondId = second.agent.id;
  const secondWorkload = move(secondId, 'issueCredential', {
    kind: 'spiffe', ref: 'spiffe://example.test/other/' + stamp
  });
  const secondCred = byId(secondWorkload.agent,
    secondWorkload.message && secondWorkload.message.split(' ')[2]);
  t.check(secondSpiffe.ok === true && secondWorkload.ok === true,
    '9af. precondition: the second agent has a SPIFFE credential',
    JSON.stringify(secondWorkload));
  const replayed = await move(secondId, 'attestWorkload', {
    credential: secondCred.id, attestation: material, expiresAt: FUTURE
  });
  expect(t, replayed, 'STS-AGENT-0012', REPLAY,
    '9ag. the same digest is refused on another agent');
  expect(t, move(pendingId, 'attestWorkload', {
    credential: workload.id, attestation: '   ', expiresAt: FUTURE
  }), 'STS-AGENT-0009', BAD_ATT, '9ah. an empty attestation is rejected');
  expect(t, move(pendingId, 'attestWorkload', {
    credential: workload.id, attestation: 'later-' + stamp,
    expiresAt: PAST
  }), 'STS-AGENT-0014', BAD_ATT_EXP,
    '9ai. an attestation expiry in the past is rejected');

  const restricted = move(pendingId, 'restrict');
  t.check(restricted.ok === true &&
    byId(restricted.agent, workload.id).status === 'active' &&
    byId(restricted.agent, workload.id).usable === true,
    '9aj. restricting the agent leaves an active credential usable',
    JSON.stringify(restricted.agent.credentials));
  const expired = move(pendingId, 'expire');
  const afterExpire = byId(expired.agent, workload.id);
  t.check(expired.ok === true && afterExpire.status === 'suspended',
    '9ak. expiring the agent suspends a credential that was not revoked',
    JSON.stringify(expired.agent.credentials));
  const still = move('', 'resolveCredential', {
    kind: 'spiffe', ref: spiffe
  });
  t.check(still.ok === true && still.message === NOT_USABLE &&
    still.agent.id === pendingId,
    '9al. a suspended credential on an expired agent is not usable',
    JSON.stringify(still));
  expect(t, move(pendingId, 'issueCredential', {
    kind: 'certificate', ref: fingerprint('late-' + stamp)
  }), 'STS-AGENT-0008', TERMINAL,
    '9am. an expired agent cannot take a credential');

  const revoked = move(secondId, 'revoke');
  t.check(revoked.ok === true &&
    byId(revoked.agent, secondCred.id).status === 'revoked',
    '9an. revoking the agent revokes its credential',
    JSON.stringify(revoked.agent.credentials));
  expect(t, move(secondId, 'issueCredential', {
    kind: 'oauth-client', ref: otherClient
  }), 'STS-AGENT-0008', TERMINAL,
    '9ao. a revoked agent cannot take a credential');
  expect(t, move('', 'resolveCredential', {
    kind: 'spiffe', ref: 'spiffe://example.test/other/' + stamp
  }), 'STS-AGENT-0013', NO_CRED,
    '9ap. a revoked reference does not resolve');

  const capped = make(alice, alice, { purpose: 'cap ' + stamp });
  const cappedId = capped.agent.id;
  move(cappedId, 'activate');
  let filled = null;
  for (let i = 0; i < 32; i += 1) {
    filled = move(cappedId, 'issueCredential', {
      kind: 'certificate', ref: fingerprint('cap-' + stamp + '-' + i)
    });
  }
  t.check(filled.ok === true && filled.agent.credentials.length === 32,
    '9aq. an agent can hold 32 credentials',
    String(filled.agent.credentials.length));
  expect(t, move(cappedId, 'issueCredential', {
    kind: 'certificate', ref: fingerprint('cap-' + stamp + '-more')
  }), 'STS-AGENT-0011', FULL,
    '9ar. the 33rd credential is refused and the 32 stay');

  const attestedAgent = make(alice, alice, { purpose: 'atts ' + stamp });
  const attestedId = attestedAgent.agent.id;
  move(attestedId, 'activate');
  const capWorkload = move(attestedId, 'issueCredential', {
    kind: 'spiffe', ref: 'spiffe://example.test/cap/' + stamp
  });
  const capCred = byId(capWorkload.agent,
    capWorkload.message && capWorkload.message.split(' ')[2]);
  let lastDigest = null;
  for (let k = 0; k < 32; k += 1) {
    lastDigest = await move(attestedId, 'attestWorkload', {
      credential: capCred.id,
      attestation: 'digest-cap-' + stamp + '-' + k,
      expiresAt: FUTURE
    });
  }
  t.check(lastDigest.ok === true &&
    lastDigest.agent.attestations.length === 32,
    '9at. an agent can hold 32 attestation digests',
    String(lastDigest.agent.attestations.length));
  const overfull = await move(attestedId, 'attestWorkload', {
    credential: capCred.id,
    attestation: 'digest-cap-' + stamp + '-more',
    expiresAt: FUTURE
  });
  expect(t, overfull, 'STS-AGENT-0011', FULL,
    '9au. a full attestation list is refused rather than dropped');

  const room = make(alice, alice, { purpose: 'room ' + stamp });
  const roomId = room.agent.id;
  move(roomId, 'activate');
  const roomWorkload = move(roomId, 'issueCredential', {
    kind: 'spiffe', ref: 'spiffe://example.test/room/' + stamp
  });
  const roomCred = byId(roomWorkload.agent,
    roomWorkload.message && roomWorkload.message.split(' ')[2]);
  const spilled = await move(roomId, 'attestWorkload', {
    credential: roomCred.id,
    attestation: 'digest-cap-' + stamp + '-more',
    expiresAt: FUTURE
  });
  const spilledDigest = nodeCrypto.createHash('sha256')
    .update('digest-cap-' + stamp + '-more').digest('hex');
  const spilledRow = attestationOf(spilled.agent, spilledDigest);
  t.check(room.ok === true && roomWorkload.ok === true &&
    spilled.ok === true && spilledRow &&
    spilled.agent.attestations.length === 1,
    '9av. a digest refused for a full list is not spent',
    JSON.stringify(spilled));

  log.debug('Leaving bindings().');
}

function userOf(name) {
  log.debug('Entering userOf().');
  const made = ldap.createUser(name, { invent: false, attributes: {
    givenName: 'Agent', sn: name, mail: name + '@example.test',
    cn: name } });
  log.debug('Leaving userOf().');
  return made;
}

function personDn(name) {
  log.debug('Entering personDn().');
  const found = agents.person(name);
  const dn = found && found.dn ? found.dn : '';
  log.debug('Leaving personDn().');
  return dn;
}

function urnOf(id) {
  log.debug('Entering urnOf().');
  log.debug('Leaving urnOf().');
  return 'urn:uuid:' + id;
}

function grantBody(delegator, delegate, sponsor, extra) {
  log.debug('Entering grantBody().');
  const body = Object.assign({
    delegator: delegator,
    delegate: delegate,
    sponsor: sponsor,
    expiresAt: FUTURE,
    scopes: ['payroll.read'],
    audiences: ['https://payroll.example'],
    resources: ['acct:1'],
    heldScopes: ['payroll.read']
  }, extra || {});
  log.debug('Leaving grantBody().');
  return body;
}

function storedChange(id) {
  log.debug('Entering storedChange().');
  const credentials = require('../common/credentials');
  const row = credentials.agentStore('readAgentEntry', [id]);
  const attrs = (row && row.attributes) || {};
  let raw = '';
  Object.keys(attrs).forEach(function (name) {
    if (name.toLowerCase() === 'stsagentlifecyclechange') {
      raw = String((attrs[name] || [])[0] || '');
    }
  });
  let parsed = null;
  if (raw) {
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      log.debug('Caught in storedChange(): ' +
        ((e && e.message) || e));
      parsed = null;
    }
  }
  log.debug('Leaving storedChange().');
  return parsed;
}

function historyOf(id) {
  log.debug('Entering historyOf().');
  const change = storedChange(id) || {};
  const history = Array.isArray(change.history) ? change.history : [];
  log.debug('Leaving historyOf().');
  return history;
}

function entryUuid(id) {
  log.debug('Entering entryUuid().');
  const credentials = require('../common/credentials');
  const row = credentials.agentStore('readAgentEntry', [id]);
  const attrs = (row && row.attributes) || {};
  let value = '';
  Object.keys(attrs).forEach(function (name) {
    if (name.toLowerCase() === 'entryuuid') {
      value = String((attrs[name] || [])[0] || '');
    }
  });
  log.debug('Leaving entryUuid().');
  return value;
}

function relationships() {
  log.debug('Entering relationships().');
  const delegations = require('../common/agent_delegations');
  const listed = delegations.list() || {};
  const rows = listed.relationships || [];
  log.debug('Leaving relationships().');
  return rows;
}

function relationshipOf(id) {
  log.debug('Entering relationshipOf().');
  let found = null;
  relationships().forEach(function (row) {
    if (row && row.id === id) {
      found = row;
    }
  });
  log.debug('Leaving relationshipOf().');
  return found;
}

function sessionOf(id) {
  log.debug('Entering sessionOf().');
  const sessions = require('../common/agent_sessions');
  const listed = sessions.list() || {};
  let found = null;
  (listed.sessions || []).forEach(function (row) {
    if (row && row.id === id) {
      found = row;
    }
  });
  log.debug('Leaving sessionOf().');
  return found;
}

function credByRef(agent, ref) {
  log.debug('Entering credByRef().');
  const rows = (agent && agent.credentials) || [];
  let found = null;
  rows.forEach(function (row) {
    if (row.ref === ref && row.status !== 'revoked') {
      found = row;
    }
  });
  log.debug('Leaving credByRef().');
  return found;
}

function lifecycleRows(id) {
  log.debug('Entering lifecycleRows().');
  const audit = require('../common/audit');
  const rows = audit.list().filter(function (row) {
    return row && row.action === 'agent.lifecycle' && row.target === id;
  });
  log.debug('Leaving lifecycleRows().');
  return rows;
}

function reassignEvent(id) {
  log.debug('Entering reassignEvent().');
  let found = null;
  historyOf(id).forEach(function (event) {
    if (event && event.kind === 'reassign') {
      found = event;
    }
  });
  log.debug('Leaving reassignEvent().');
  return found;
}

async function sections(t, alice, bob, stamp) {
  log.debug('Entering sections().');
  try {
    t.log.info('=== 13. history, owners, delegations ===');
    const capped = make(alice, alice, { purpose: 'hist ' + stamp });
    const cappedId = capped.agent && capped.agent.id;
    let lastExpire = capped;
    for (let i = 0; i < 20; i += 1) {
      lastExpire = move(cappedId, 'expire');
    }
    const history = historyOf(cappedId);
    let blankFrom = false;
    history.forEach(function (event) {
      if (event && event.from === '') {
        blankFrom = true;
      }
    });
    const rows = lifecycleRows(cappedId);
    let none = false;
    let firstExpired = false;
    let again = false;
    let badRow = false;
    rows.forEach(function (row) {
      if (row.outcome !== 'success' || row.errorCode) {
        badRow = true;
      }
      if (row.summary === 'none to pending') {
        none = true;
      }
      if (row.summary === 'pending to expired') {
        firstExpired = true;
      }
      if (row.summary === 'expired to expired') {
        again = true;
      }
    });
    const shown = agents.list({ agent: cappedId });
    t.check(capped.ok === true && lastExpire.ok === true &&
      lastExpire.agent.lifecycle === 'expired' &&
      history.length === 16 && blankFrom === false &&
      shown.agent.lifecycleChange.history === undefined &&
      none === true && firstExpired === true && again === true &&
      badRow === false,
      '13a. history appends, caps, and each expire is audited',
      JSON.stringify({ length: history.length, blankFrom: blankFrom,
        none: none, firstExpired: firstExpired, again: again,
        badRow: badRow, rows: rows.length }));

    const revoked = make(alice, alice, { purpose: 'rev ' + stamp });
    const revokedId = revoked.agent.id;
    const once = move(revokedId, 'revoke');
    const twice = move(revokedId, 'revoke');
    expect(t, move(revokedId, 'resume'), 'STS-AGENT-0008', TERMINAL,
      '13b. a revoked agent cannot be resumed');
    expect(t, move(revokedId, 'activate'), 'STS-AGENT-0003', NOT_ALLOWED,
      '13b. a revoked agent cannot be activated');
    t.check(once.ok === true && twice.ok === true &&
      twice.agent.lifecycle === 'revoked',
      '13b. revoke of a revoked agent stores revoked',
      JSON.stringify(twice));

    const ended = make(alice, alice, { purpose: 'end ' + stamp });
    const endedId = ended.agent.id;
    const stopped = move(endedId, 'terminate');
    const stoppedAgain = move(endedId, 'terminate');
    const endedExpired = move(endedId, 'expire');
    expect(t, move(endedId, 'resume'), 'STS-AGENT-0008', TERMINAL,
      '13c. expire of a terminated agent does not make it resumable');
    expect(t, move(endedId, 'activate'), 'STS-AGENT-0003', NOT_ALLOWED,
      '13c. that agent cannot be activated');
    t.check(stopped.ok === true && stoppedAgain.ok === true &&
      stoppedAgain.agent.lifecycle === 'terminated' &&
      endedExpired.ok === true &&
      endedExpired.agent.lifecycle === 'expired',
      '13c. terminate again, then expire, stores expired',
      JSON.stringify(endedExpired));

    const moved = make(alice, alice, { purpose: 'own ' + stamp });
    const movedId = moved.agent.id;
    move(movedId, 'activate');
    const suspended = move(movedId, 'suspend');
    const aliceDn = personDn(alice);
    const bobDn = personDn(bob);
    const reassigned = move(movedId, 'update', { owner: bob });
    const event = reassignEvent(movedId);
    const view = agents.list({ agent: movedId });
    t.check(suspended.ok === true &&
      suspended.agent.lifecycleChange.from === 'active' &&
      suspended.agent.lifecycleChange.to === 'suspended' &&
      reassigned.ok === true &&
      String(reassigned.agent.owner) === bobDn &&
      view.agent.lifecycleChange.from === 'active' &&
      view.agent.lifecycleChange.to === 'suspended' &&
      view.agent.lifecycleChange.history === undefined &&
      event && event.from === aliceDn && event.to === bobDn,
      '13d. reassignment records both distinguished names',
      JSON.stringify({ event: event, view: view.agent &&
        view.agent.lifecycleChange }));

    const ownerName = 'agt-own-' + stamp;
    const opName = 'agt-op-' + stamp;
    const op2Name = 'agt-op2-' + stamp;
    const madeOwner = userOf(ownerName);
    const madeOp = userOf(opName);
    const madeOp2 = userOf(op2Name);
    const held = make(ownerName, alice, {
      purpose: 'ops ' + stamp,
      operators: [ownerName, opName]
    });
    const heldId = held.agent && held.agent.id;
    const ownerActor = { name: ownerName, kind: 'person' };
    const byOwner = move(heldId, 'update', {
      sponsor: bob, operators: [ownerName, opName, op2Name]
    }, ownerActor);
    const opActor = { name: opName, kind: 'person' };
    const opSponsor = move(heldId, 'update', { sponsor: alice }, opActor);
    const opOwner = move(heldId, 'update', { owner: bob }, opActor);
    const opOps = move(heldId, 'update', {
      operators: [opName]
    }, opActor);
    const adminOp = move(heldId, 'update', { sponsor: alice }, {
      name: opName, kind: 'person', administrator: true
    });
    expect(t, opSponsor, 'STS-AGENT-0064', OPERATOR,
      '13e. an operator cannot change the sponsor');
    expect(t, opOwner, 'STS-AGENT-0064', OPERATOR,
      '13e. an operator cannot change the owner');
    expect(t, opOps, 'STS-AGENT-0064', OPERATOR,
      '13e. an operator cannot change the operators');
    t.check(madeOwner && madeOwner.ok !== false &&
      madeOp && madeOp.ok !== false &&
      madeOp2 && madeOp2.ok !== false &&
      held.ok === true && byOwner.ok === true &&
      String(byOwner.agent.sponsor).indexOf(bob) >= 0 &&
      byOwner.agent.operators.indexOf(personDn(op2Name)) >= 0 &&
      adminOp.ok === true &&
      String(adminOp.agent.sponsor).indexOf(alice) >= 0,
      '13e. the owner, and an administrator who is an operator, ' +
        'change the sponsor',
      JSON.stringify({ byOwner: byOwner, adminOp: adminOp }));

    const lockName = 'agt-lock-' + stamp;
    const madeLock = userOf(lockName);
    const locked = make(lockName, lockName, {
      purpose: 'lock ' + stamp });
    const lockedId = locked.agent.id;
    move(lockedId, 'activate');
    const otherLocked = make(lockName, lockName, {
      purpose: 'lock-revoke ' + stamp });
    const accounts = require('../common/account_state');
    const off = accounts.setDisabled(lockName, true, {
      actor: 'the-admin' });
    const expireLocked = move(lockedId, 'expire');
    const restrictLocked = move(lockedId, 'restrict');
    const suspendLocked = move(lockedId, 'suspend');
    const replaceLocked = move(lockedId, 'update', { owner: alice });
    const replaced = reassignEvent(lockedId);
    const revokeLocked = move(otherLocked.agent.id, 'revoke');
    expect(t, expireLocked, 'STS-AGENT-0063', NOT_ACTIVE_OWNER,
      '13f. a disabled owner still blocks expire');
    expect(t, restrictLocked, 'STS-AGENT-0063', NOT_ACTIVE_OWNER,
      '13f. a disabled owner still blocks restrict');
    t.check(madeLock && madeLock.ok !== false && off && off.ok === true &&
      suspendLocked.ok === true &&
      suspendLocked.agent.lifecycle === 'suspended' &&
      replaceLocked.ok === true &&
      String(replaceLocked.agent.owner) === aliceDn &&
      replaced && replaced.from === personDn(lockName) &&
      replaced.to === aliceDn &&
      revokeLocked.ok === true &&
      revokeLocked.agent.lifecycle === 'revoked',
      '13f. a disabled owner does not block suspend, revoke, or ' +
        'reassignment',
      JSON.stringify({ suspend: suspendLocked.agent &&
        suspendLocked.agent.lifecycle,
        replace: replaceLocked.agent && replaceLocked.agent.owner,
        revoke: revokeLocked.agent && revokeLocked.agent.lifecycle }));

    const goneName = 'agt-gone-' + stamp;
    const madeGone = userOf(goneName);
    const goneDn = personDn(goneName);
    const goneOne = make(goneName, goneName, {
      purpose: 'gone-end ' + stamp });
    const goneTwo = make(goneName, goneName, {
      purpose: 'gone-own ' + stamp });
    const removed = ldap.deletePerson(goneDn, { door: 'the test' });
    const goneEnded = move(goneOne.agent.id, 'terminate');
    const goneMoved = move(goneTwo.agent.id, 'update', { owner: alice });
    const goneEvent = reassignEvent(goneTwo.agent.id);
    t.check(madeGone && madeGone.ok !== false &&
      removed && removed.ok === true &&
      goneEnded.ok === true &&
      goneEnded.agent.lifecycle === 'terminated' &&
      goneMoved.ok === true &&
      String(goneMoved.agent.owner) === aliceDn &&
      goneEvent && goneEvent.from === goneDn && goneEvent.to === aliceDn,
      '13g. a deleted owner does not block terminate or reassignment',
      JSON.stringify({ removed: removed, ended: goneEnded.agent &&
        goneEnded.agent.lifecycle, moved: goneMoved.agent &&
        goneMoved.agent.owner }));

    const parent = make(alice, alice, { purpose: 'del-a ' + stamp });
    const child = make(alice, alice, { purpose: 'del-b ' + stamp });
    const parentId = parent.agent.id;
    const childId = child.agent.id;
    move(parentId, 'activate');
    move(childId, 'activate');
    const root = agents.delegate(grantBody(aliceDn, urnOf(parentId),
      aliceDn, { depth: 2, delegates: [urnOf(childId)] }));
    const rootId = root.relationship && root.relationship.id;
    const hop = agents.delegate(grantBody(urnOf(parentId), urnOf(childId),
      aliceDn, { parent: rootId, delegates: [] }));
    const hopId = hop.relationship && hop.relationship.id;
    const suspendedAgent = move(parentId, 'suspend');
    const rootSuspended = relationshipOf(rootId);
    const hopSuspended = relationshipOf(hopId);
    const resumedAgent = move(parentId, 'resume');
    const rootStayed = relationshipOf(rootId);
    const hopStayed = relationshipOf(hopId);
    const delegations = require('../common/agent_delegations');
    const explicit = delegations.resume(rootId);
    const rootBack = relationshipOf(rootId);
    t.check(parent.ok === true && child.ok === true &&
      root.ok === true && hop.ok === true &&
      suspendedAgent.ok === true && resumedAgent.ok === true &&
      rootSuspended && rootSuspended.status === 'suspended' &&
      hopSuspended && hopSuspended.status === 'suspended' &&
      rootStayed && rootStayed.status === 'suspended' &&
      hopStayed && hopStayed.status === 'suspended' &&
      explicit.ok === true && rootBack && rootBack.status === 'active' &&
      relationshipOf(hopId).status === 'suspended',
      '13h. suspending the agent stores the delegations suspended, ' +
        'and resuming the agent does not resume them',
      JSON.stringify({ root: root, hop: hop,
        after: rootStayed && rootStayed.status,
        child: hopStayed && hopStayed.status,
        explicit: explicit.ok }));

    const doomed = make(alice, alice, { purpose: 'del-c ' + stamp });
    const doomedId = doomed.agent.id;
    move(doomedId, 'activate');
    const doomedGrant = agents.delegate(grantBody(aliceDn, urnOf(doomedId),
      aliceDn, { depth: 1 }));
    const doomedRel = doomedGrant.relationship && doomedGrant.relationship.id;
    move(doomedId, 'suspend');
    const beforeRevoke = relationshipOf(doomedRel);
    const revokedAgent = move(doomedId, 'revoke');
    const afterRevoke = relationshipOf(doomedRel);
    t.check(doomedGrant.ok === true &&
      beforeRevoke && beforeRevoke.status === 'suspended' &&
      revokedAgent.ok === true &&
      afterRevoke && afterRevoke.status === 'revoked',
      '13i. revoke stores a suspended delegation as revoked',
      JSON.stringify({ before: beforeRevoke && beforeRevoke.status,
        after: afterRevoke && afterRevoke.status }));

    const limited = make(alice, alice, { purpose: 'limit ' + stamp });
    const other = make(alice, alice, { purpose: 'other-s ' + stamp });
    const limitedId = limited.agent.id;
    const otherId = other.agent.id;
    move(limitedId, 'activate');
    move(otherId, 'activate');
    const sessions = require('../common/agent_sessions');
    const liveGrant = agents.delegate(grantBody(aliceDn, urnOf(limitedId),
      aliceDn, { depth: 1 }));
    const liveRel = liveGrant.relationship && liveGrant.relationship.id;
    const otherGrant = agents.delegate(grantBody(aliceDn, urnOf(otherId),
      aliceDn, { depth: 1 }));
    const mine = sessions.open({
      agentId: limitedId, delegationId: liveRel,
      audience: 'https://payroll.example'
    });
    const theirs = sessions.open({
      agentId: otherId, delegationId: otherGrant.relationship.id,
      audience: 'https://payroll.example'
    });
    const beforeCount = relationships().length;
    const restricted = move(limitedId, 'restrict');
    const refused = agents.delegate(grantBody(urnOf(limitedId),
      urnOf(otherId), aliceDn, {}));
    const afterCount = relationships().length;
    const mineAfter = sessionOf(mine.session && mine.session.id);
    const theirsAfter = sessionOf(theirs.session && theirs.session.id);
    const stillActive = relationshipOf(liveRel);
    const forwarded = otherGrant;
    expect(t, refused, 'STS-AGENT-0160', CANNOT_DELEGATE,
      '13j. a restricted agent cannot delegate further');
    t.check(limited.ok === true && liveGrant.ok === true &&
      mine.ok === true && theirs.ok === true &&
      restricted.ok === true &&
      restricted.agent.lifecycle === 'restricted' &&
      mineAfter && mineAfter.live === false &&
      theirsAfter && theirsAfter.live === true &&
      stillActive && stillActive.status === 'active' &&
      afterCount === beforeCount &&
      forwarded.ok === true && forwarded.relationship &&
      forwarded.relationship.status === 'active',
      '13j. restrict ends that agent\'s sessions and leaves the ' +
        'delegation active',
      JSON.stringify({ mine: mineAfter, theirs: theirsAfter,
        grant: stillActive && stillActive.status,
        forwarded: forwarded.ok, refused: refused }));

    const sleepy = make(alice, alice, { purpose: 'sleep ' + stamp });
    const sleepyId = sleepy.agent.id;
    move(sleepyId, 'activate');
    const napGrant = agents.delegate(grantBody(aliceDn, urnOf(sleepyId),
      aliceDn, { depth: 1 }));
    const nap = sessions.open({
      agentId: sleepyId, delegationId: napGrant.relationship.id,
      audience: 'https://payroll.example'
    });
    move(sleepyId, 'suspend');
    const napAfter = sessionOf(nap.session && nap.session.id);
    t.check(nap.ok === true && napAfter && napAfter.live === false,
      '13k. suspend ends that agent\'s live session',
      JSON.stringify(napAfter));

    const sponsorName = 'agt-spon-' + stamp;
    const madeSponsor = userOf(sponsorName);
    const sponsorDn = personDn(sponsorName);
    const sponsored = make(alice, alice, {
      purpose: 'spon-a ' + stamp });
    const byDelegator = make(alice, alice, {
      purpose: 'spon-b ' + stamp });
    move(sponsored.agent.id, 'activate');
    move(byDelegator.agent.id, 'activate');
    const named = agents.delegate(grantBody(aliceDn, urnOf(sponsored.agent.id),
      sponsorDn, { depth: 1 }));
    const onlyDelegator = agents.delegate(grantBody(sponsorDn,
      urnOf(byDelegator.agent.id), aliceDn, { depth: 1 }));
    const namedId = named.relationship && named.relationship.id;
    const delegatorId = onlyDelegator.relationship &&
      onlyDelegator.relationship.id;
    const disabled = accounts.setDisabled(sponsorName, true, {
      actor: 'the-admin' });
    const namedOff = relationshipOf(namedId);
    const delegatorStayed = relationshipOf(delegatorId);
    const enabled = accounts.setDisabled(sponsorName, false, {
      actor: 'the-admin' });
    const namedStill = relationshipOf(namedId);
    t.check(madeSponsor && madeSponsor.ok !== false &&
      named.ok === true && onlyDelegator.ok === true &&
      disabled && disabled.ok === true &&
      namedOff && namedOff.status === 'suspended' &&
      delegatorStayed && delegatorStayed.status === 'active' &&
      enabled && enabled.ok === true &&
      namedStill && namedStill.status === 'suspended',
      '13l. disabling the sponsor suspends delegations that name ' +
        'them, and enabling resumes nothing',
      JSON.stringify({ named: namedOff && namedOff.status,
        delegator: delegatorStayed && delegatorStayed.status,
        after: namedStill && namedStill.status }));

    // One person is the sponsor (section 23), so a group and an application
    // are refused where a person would have been taken.
    const sponsorGroup = 'agt-gspon-' + stamp;
    const madeSponsorGroup = ldap.createGroup(sponsorGroup,
      { members: [] });
    const sponsorApp = 'agt-aspon-' + stamp;
    const madeSponsorApp = applications.createApplication({
      identifier: sponsorApp });
    const unsponsored = make(alice, alice, { purpose: 'gspon ' + stamp });
    move(unsponsored.agent.id, 'activate');
    t.check(madeSponsorGroup.ok === true && madeSponsorApp.ok === true,
      'precondition: a group and an application', '');
    [['13l2. a group', madeSponsorGroup.dn],
      ['13l3. an application', madeSponsorApp.application.dn]]
      .forEach(function (one) {
        expect(t, agents.delegate(grantBody(aliceDn,
          urnOf(unsponsored.agent.id), one[1], { depth: 1 })),
        'STS-AGENT-0702', NOT_SPONSORED,
        one[0] + ' does not sponsor a delegation');
      });

    const deletedName = 'agt-sdone-' + stamp;
    const madeDeleted = userOf(deletedName);
    const deletedDn = personDn(deletedName);
    const dropped = make(alice, alice, { purpose: 'sdrop ' + stamp });
    move(dropped.agent.id, 'activate');
    const droppedGrant = agents.delegate(grantBody(aliceDn,
      urnOf(dropped.agent.id), deletedDn, { depth: 1 }));
    const droppedId = droppedGrant.relationship &&
      droppedGrant.relationship.id;
    const deleted = ldap.deletePerson(deletedDn, { door: 'the test' });
    const droppedAfter = relationshipOf(droppedId);
    t.check(madeDeleted && madeDeleted.ok !== false &&
      droppedGrant.ok === true && deleted && deleted.ok === true &&
      droppedAfter && droppedAfter.status === 'suspended',
      '13m. deleting the sponsor suspends the delegation',
      JSON.stringify({ deleted: deleted,
        status: droppedAfter && droppedAfter.status }));

    const quietName = 'agt-uid-' + stamp;
    const madeQuiet = userOf(quietName);
    const quietDn = personDn(quietName);
    const quiet = make(alice, alice, { purpose: 'uid ' + stamp });
    move(quiet.agent.id, 'activate');
    const quietGrant = agents.delegate(grantBody(aliceDn,
      urnOf(quiet.agent.id), quietDn, { depth: 1 }));
    const quietId = quietGrant.relationship && quietGrant.relationship.id;
    const observer = require('../common/entry_observer');
    observer.entryChanged({
      kind: 'updated', dn: quietDn, username: quietName,
      before: { uid: [quietName], pwdAccountLockedTime: [] },
      after: { uid: [quietName + 'x'], pwdAccountLockedTime: [] }
    });
    const quietAfter = relationshipOf(quietId);
    t.check(madeQuiet && madeQuiet.ok !== false &&
      quietGrant.ok === true &&
      quietAfter && quietAfter.status === 'active',
      '13n. a uid change that does not lock the sponsor suspends nothing',
      JSON.stringify(quietAfter && quietAfter.status));

    const roleAgent = make(alice, alice, { purpose: 'role ' + stamp });
    move(roleAgent.agent.id, 'activate');
    const roleGrant = agents.delegate(grantBody(aliceDn,
      urnOf(roleAgent.agent.id), aliceDn, { depth: 1 }));
    const roleId = roleGrant.relationship && roleGrant.relationship.id;
    const beforeRole = relationshipOf(roleId);
    const group = 'agt-role-' + stamp;
    const madeGroup = ldap.createGroup(group, { members: [] });
    const added = ldap.addGroupMember(group, alice);
    const afterRole = relationshipOf(roleId);
    t.check(roleGrant.ok === true && madeGroup && madeGroup.ok === true &&
      added && added.ok === true && beforeRole && afterRole &&
      afterRole.status === 'active' &&
      JSON.stringify(afterRole.scopes) ===
        JSON.stringify(beforeRole.scopes) &&
      JSON.stringify(afterRole.audiences) ===
        JSON.stringify(beforeRole.audiences) &&
      JSON.stringify(afterRole.resources) ===
        JSON.stringify(beforeRole.resources),
      '13o. adding the owner to a group leaves the delegation',
      JSON.stringify({ before: beforeRole, after: afterRole,
        added: added }));

    const uuidClient = 'agt-uuid-' + stamp;
    const uuidNext = 'agt-uuid2-' + stamp;
    const madeUuid = applications.createApplication({
      identifier: uuidClient });
    const madeUuidNext = applications.createApplication({
      identifier: uuidNext });
    const uuidAgent = make(alice, alice, { purpose: 'uuid ' + stamp });
    const uuidId = uuidAgent.agent.id;
    const uuidBefore = entryUuid(uuidId);
    move(uuidId, 'activate');
    const issued = move(uuidId, 'issueCredential', {
      kind: 'oauth-client', ref: uuidClient
    });
    const issuedCred = credByRef(issued.agent, uuidClient);
    const rotated = move(uuidId, 'rotateCredential', {
      credential: issuedCred && issuedCred.id, ref: uuidNext
    });
    const rotatedCred = credByRef(rotated.agent, uuidNext);
    const heldOff = move(uuidId, 'suspendCredential', {
      credential: rotatedCred && rotatedCred.id
    });
    const heldGone = move(uuidId, 'revokeCredential', {
      credential: rotatedCred && rotatedCred.id
    });
    const uuidAfter = entryUuid(uuidId);
    t.check(madeUuid.ok === true && madeUuidNext.ok === true &&
      uuidBefore && uuidAfter === uuidBefore &&
      issued.ok === true && rotated.ok === true &&
      heldOff.ok === true && heldGone.ok === true &&
      entryUuid(uuidId) === uuidBefore,
      '13p. issue, rotate, suspend and revoke keep the entryUUID',
      JSON.stringify({ before: uuidBefore, after: uuidAfter }));

    const idle = 'agt-idle-' + stamp;
    const live = 'agt-live-' + stamp;
    const madeIdle = applications.createApplication({ identifier: idle });
    const madeLive = applications.createApplication({ identifier: live });
    const clientAgent = make(alice, alice, {
      purpose: 'client ' + stamp });
    const clientId = clientAgent.agent.id;
    const idleIssued = move(clientId, 'issueCredential', {
      kind: 'oauth-client', ref: idle
    });
    const idleCred = credByRef(idleIssued.agent, idle);
    const idleDraft = agents.oauthClientBlock(idle);
    move(clientId, 'activate');
    const idleBlocked = agents.oauthClientBlock(idle);
    const idleOn = move(clientId, 'activateCredential', {
      credential: idleCred && idleCred.id
    });
    const idleOpen = agents.oauthClientBlock(idle);
    expect(t, idleBlocked, 'STS-AGENT-0351',
      'That OAuth client credential has not been activated.',
      '13q. a credential nobody activated is refused');
    t.check(codeOf(idleDraft) === 'STS-AGENT-0351' &&
      idleOn.ok === true,
      '13q. a client of an agent that is not active is refused',
      JSON.stringify({ draft: idleDraft, on: idleOn }));
    const liveIssued = move(clientId, 'issueCredential', {
      kind: 'oauth-client', ref: live
    });
    const liveCred = credByRef(liveIssued.agent, live);
    const liveOpen = agents.oauthClientBlock(live);
    const liveHeld = move(clientId, 'suspendCredential', {
      credential: liveCred && liveCred.id
    });
    const liveBlocked = agents.oauthClientBlock(live);
    const liveRevoked = move(clientId, 'revokeCredential', {
      credential: liveCred && liveCred.id
    });
    const revokedBlocked = agents.oauthClientBlock(live);
    const liveAgain = move(clientId, 'issueCredential', {
      kind: 'oauth-client', ref: live
    });
    const liveRows = (liveAgain.agent && liveAgain.agent.credentials || [])
      .filter(function (row) {
        return row.ref === live;
      });
    const reopened = agents.oauthClientBlock(live);
    const unknown = agents.oauthClientBlock('missing-' + stamp);
    expect(t, liveBlocked, 'STS-AGENT-0161', CLIENT_BLOCKED,
      '13q. a suspended OAuth client credential is refused');
    expect(t, revokedBlocked, 'STS-AGENT-0161', CLIENT_BLOCKED,
      '13q. a credential that is only revoked is refused');
    t.check(madeIdle.ok === true && madeLive.ok === true &&
      idleIssued.ok === true &&
      credByRef(idleIssued.agent, idle).status === 'inactive' &&
      idleOpen === null && liveIssued.ok === true && liveOpen === null &&
      liveHeld.ok === true && liveRevoked.ok === true &&
      liveAgain.ok === true && reopened === null && unknown === null &&
      liveRows.length === 2,
      '13q. an active row is not refused, and the ' +
        'revoked row stays',
      JSON.stringify({ idle: idleOpen, live: liveOpen,
        again: reopened, rows: liveRows }));

    const digestAgent = make(alice, alice, {
      purpose: 'digest ' + stamp });
    const digestId = digestAgent.agent.id;
    move(digestId, 'activate');
    const workload = move(digestId, 'issueCredential', {
      kind: 'spiffe', ref: 'spiffe://example.test/digest/' + stamp
    });
    const workloadCred = credByRef(workload.agent,
      'spiffe://example.test/digest/' + stamp);
    const planted = nodeCrypto.createHash('sha256')
      .update('planted-' + stamp).digest('hex');
    const claims = require('../cluster/cluster_claims');
    const realm = require('../common/realms').currentId();
    const spent = await claims.claim({
      scope: 'agent-attestation', value: planted, ttlMs: 60000,
      realm: realm
    });
    const replayed = await agents.recordDigest({
      agent: digestId, credential: workloadCred && workloadCred.id,
      digest: planted, expiresAt: FUTURE
    });
    const empty = agents.list({ agent: digestId });
    const missingExpiry = await agents.recordDigest({
      agent: digestId, credential: workloadCred && workloadCred.id,
      digest: nodeCrypto.createHash('sha256')
        .update('missing-' + stamp).digest('hex')
    });
    const garbageExpiry = await agents.recordDigest({
      agent: digestId, credential: workloadCred && workloadCred.id,
      digest: nodeCrypto.createHash('sha256')
        .update('garbage-' + stamp).digest('hex'),
      expiresAt: 'tomorrow'
    });
    const badDigest = await agents.recordDigest({
      agent: digestId, credential: workloadCred && workloadCred.id,
      digest: 'zzzz', expiresAt: FUTURE
    });
    const revokedWorkload = move(digestId, 'revokeCredential', {
      credential: workloadCred && workloadCred.id
    });
    const afterRevokeDigest = await agents.recordDigest({
      agent: digestId, credential: workloadCred && workloadCred.id,
      digest: nodeCrypto.createHash('sha256')
        .update('revoked-' + stamp).digest('hex'),
      expiresAt: FUTURE
    });
    const stillEmpty = agents.list({ agent: digestId });
    expect(t, replayed, 'STS-AGENT-0012', REPLAY,
      '13r. a digest already spent is refused and not stored');
    expect(t, missingExpiry, 'STS-AGENT-0014', BAD_ATT_EXP,
      '13r. a missing attestation expiry is refused');
    expect(t, garbageExpiry, 'STS-AGENT-0014', BAD_ATT_EXP,
      '13r. a garbage attestation expiry is refused');
    expect(t, badDigest, 'STS-AGENT-0009', BAD_ATT,
      '13r. a digest that is not hex is rejected');
    expect(t, afterRevokeDigest, 'STS-AGENT-0015', CRED_ACT,
      '13r. a revoked SPIFFE credential cannot attest');
    t.check(digestAgent.ok === true && workload.ok === true &&
      spent && spent.ok === true &&
      empty.agent.attestations.length === 0 &&
      revokedWorkload.ok === true &&
      stillEmpty.agent.attestations.length === 0,
      '13r. none of those refusals stored a digest',
      JSON.stringify({ spent: spent, empty: empty.agent &&
        empty.agent.attestations, still: stillEmpty.agent &&
        stillEmpty.agent.attestations }));

    const routes = agentsApi.ROUTES;
    const post = routes.filter(function (row) {
      return row.method === 'POST';
    })[0];
    const ownerRes = response();
    ownerRes.locals.apiCaller = {
      name: ownerName, kind: 'person', scopes: ['owner:write']
    };
    await posted(post, 'update', {
      id: heldId, sponsor: bob
    }, ownerRes);
    const ownerJson = JSON.parse(ownerRes.body);
    const opRes = response();
    opRes.locals.apiCaller = {
      name: opName, kind: 'person', scopes: ['owner:write']
    };
    await posted(post, 'update', {
      id: heldId, sponsor: alice
    }, opRes);
    const opJson = JSON.parse(opRes.body);
    const stranger = response();
    stranger.locals.apiCaller = {
      name: 'reader', kind: 'person', scopes: ['owner:write']
    };
    await posted(post, 'update', {
      id: heldId, sponsor: bob
    }, stranger);
    const createRes = response();
    createRes.locals.apiCaller = {
      name: ownerName, kind: 'person', scopes: ['owner:write']
    };
    await posted(post, 'create', {
      owner: ownerName, sponsor: alice, purpose: 'door ' + stamp
    }, createRes);
    const writeRes = response();
    writeRes.locals.apiCaller = {
      name: opName, kind: 'person', scopes: ['admin:write']
    };
    await posted(post, 'update', {
      id: heldId, sponsor: bob
    }, writeRes);
    const writeJson = JSON.parse(writeRes.body);
    t.check(ownerRes.statusCode === 200 && ownerJson.ok === true &&
      String(ownerJson.agent.sponsor).indexOf(bob) >= 0 &&
      ownerRes.body.indexOf('STS-') < 0 &&
      opRes.statusCode === 400 && codeOf(opRes) === 'STS-AGENT-0064' &&
      opJson.errors[0] === OPERATOR && opRes.body.indexOf('STS-') < 0 &&
      stranger.statusCode === 403 &&
      codeOf(stranger) === 'STS-AGENT-0071' &&
      createRes.statusCode === 403 &&
      codeOf(createRes) === 'STS-AGENT-0071' &&
      writeRes.statusCode === 200 && writeJson.ok === true &&
      String(writeJson.agent.sponsor).indexOf(bob) >= 0,
      '13s. the owner door admits the owner and refuses the operator',
      JSON.stringify({ owner: ownerRes.statusCode, op: opRes.body,
        stranger: stranger.statusCode, create: createRes.statusCode,
        write: writeRes.statusCode }));

    await attestationOption(t, alice, stamp);
  } catch (e) {
    log.debug('Caught in sections(): ' + ((e && e.message) || e));
    log.debug('Leaving sections().');
    throw e;
  }
  log.debug('Leaving sections().');
}

async function attestationOption(t, alice, stamp) {
  log.debug('Entering attestationOption().');
  const config = require('../common/config');
  const spiffe = 'spiffe://example.test/option/' + stamp;
  const made = make(alice, alice, { purpose: 'option ' + stamp });
  const id = made.agent && made.agent.id;
  move(id, 'activate');
  const issued = move(id, 'issueCredential', {
    kind: 'spiffe', ref: spiffe
  });
  const cred = credByRef(issued.agent, spiffe);
  const open = move('', 'resolveCredential', {
    kind: 'spiffe', ref: spiffe
  });
  t.check(made.ok === true && issued.ok === true && cred &&
    open.ok === true && open.message === USABLE && clean(open),
    '9aw. with the option off, a SPIFFE credential still resolves',
    JSON.stringify(open));
  try {
    const turned = config.setOverride('agents.requireAttestation',
      true);
    const blocked = move('', 'resolveCredential', {
      kind: 'spiffe', ref: spiffe
    });
    expect(t, blocked, 'STS-AGENT-0015', NO_DIGEST,
      '9ax. with the option on and no digest, resolve is refused');
    const attested = await move(id, 'attestWorkload', {
      credential: cred && cred.id,
      attestation: 'option-' + stamp,
      expiresAt: FUTURE
    });
    const after = move('', 'resolveCredential', {
      kind: 'spiffe', ref: spiffe
    });
    t.check(turned && turned.ok === true &&
      attested && attested.ok === true &&
      after.ok === true && after.message === USABLE &&
      JSON.stringify(after).indexOf(NO_DIGEST) < 0 &&
      clean(after),
      '9ay. a current attestWorkload digest is not that refusal',
      JSON.stringify({ attested: attested && attested.ok,
        after: after }));
  } finally {
    config.clearOverride('agents.requireAttestation');
  }
  let index = -1;
  config.SETTINGS.forEach(function (row, at) {
    if (row && row.key === 'agents.requireAttestation') {
      index = at;
    }
  });
  const saved = index >= 0 ? config.SETTINGS[index] : null;
  let missing = null;
  try {
    if (saved) {
      config.SETTINGS.splice(index, 1);
    }
    missing = move('', 'resolveCredential', {
      kind: 'spiffe', ref: spiffe
    });
  } finally {
    if (saved) {
      config.SETTINGS.splice(index, 0, saved);
    }
  }
  expect(t, missing, 'STS-CORE-0004', OPTION_UNREAD,
    '9az. a settings table with no such row refuses');
  const original = config.value;
  let thrown = null;
  let answered = null;
  config.value = function () {
    throw new Error('config unread');
  };
  try {
    answered = move('', 'resolveCredential', {
      kind: 'spiffe', ref: spiffe
    });
  } catch (e) {
    log.debug('Caught in attestationOption(): ' +
      ((e && e.message) || e));
    thrown = e;
  } finally {
    config.value = original;
  }
  const usable = !!(answered && answered.ok === true &&
    answered.message === USABLE);
  const flagged = !!(answered && answered.usable === true);
  t.check((thrown !== null ||
      (answered && answered.ok === false)) &&
    usable === false && flagged === false,
    '9ba. a thrown read is not a usable credential',
    JSON.stringify({ thrown: thrown && thrown.message,
      answered: answered }));
  log.debug('Leaving attestationOption().');
}

function saw(seen, type, subject, realm) {
  log.debug('Entering saw().');
  let found = null;
  seen.forEach(function (event) {
    if (event && event.type === type && event.subject === subject &&
        event.realm === realm && typeof event.id === 'number') {
      found = event;
    }
  });
  log.debug('Leaving saw().');
  return found;
}

function counted(seen, type, subject) {
  log.debug('Entering counted().');
  let n = 0;
  seen.forEach(function (event) {
    if (event && event.type === type && event.subject === subject) {
      n += 1;
    }
  });
  log.debug('Leaving counted().');
  return n;
}

function compromised(seen) {
  log.debug('Entering compromised().');
  let found = false;
  seen.forEach(function (event) {
    if (event && event.type === 'runtime-compromise') {
      found = true;
    }
  });
  log.debug('Leaving compromised().');
  return found;
}

function hand(signals) {
  log.debug('Entering hand().');
  const sent = signals.transmit();
  log.debug('Leaving hand().');
  return sent;
}

function signalsOf(t, alice, stamp) {
  log.debug('Entering signalsOf().');
  t.log.info('=== 14. signals ===');
  const signals = require('../ssf/agent_signals');
  const realms = require('../common/realms');
  const seen = [];
  const previous = signals.sender;
  signals.sender = function (event) {
    seen.push(event);
  };
  const realm = String(realms.currentId() || '');
  const aliceDn = personDn(alice);
  try {
    const drained = hand(signals);
    seen.length = 0;
    t.check(drained && drained.ok === true && realm !== '',
      '14. the sender is attached and the realm has a name',
      JSON.stringify({ drained: drained, realm: realm }));

    const made = make(alice, alice, { purpose: 'sig ' + stamp });
    const id = made.agent && made.agent.id;
    const active = move(id, 'activate');
    const refusedIssue = move(id, 'issueCredential', {
      kind: 'certificate', ref: 'not-a-reference'
    });
    const none = hand(signals);
    t.check(made.ok === true && active.ok === true &&
      refusedIssue.ok === false && none && none.ok === true &&
      seen.length === 0,
      '14a. a refused credential and a lifecycle act queue nothing',
      JSON.stringify({ issue: refusedIssue, seen: seen }));

    const issued = move(id, 'issueCredential', {
      kind: 'certificate', ref: fingerprint('sig-iss-' + stamp)
    });
    const issuedHand = hand(signals);
    const issuedEvent = saw(seen, 'credential-issued', id, realm);
    t.check(issued.ok === true && issuedHand && issuedHand.ok === true &&
      issuedEvent && issuedEvent.suspendAgent === undefined &&
      counted(seen, 'credential-issued', id) === 1,
      '14b. issuing a credential queues credential-issued',
      JSON.stringify(seen));

    const rotated = move(id, 'rotateCredential', {
      credential: issued.message && issued.message.split(' ')[2],
      ref: fingerprint('sig-rot-' + stamp)
    });
    hand(signals);
    t.check(rotated.ok === true &&
      saw(seen, 'credential-rotated', id, realm) &&
      counted(seen, 'credential-issued', id) === 1 &&
      counted(seen, 'credential-rotated', id) === 1,
      '14c. rotating a credential queues credential-rotated',
      JSON.stringify(seen));

    const granted = agents.delegate(grantBody(aliceDn, urnOf(id),
      aliceDn, { depth: 1 }));
    const relId = granted.relationship && granted.relationship.id;
    hand(signals);
    t.check(granted.ok === true &&
      saw(seen, 'delegation-created', relId, realm) &&
      counted(seen, 'delegation-created', relId) === 1,
      '14d. granting a delegation queues delegation-created',
      JSON.stringify({ granted: granted.ok, seen: seen }));

    const other = make(alice, alice, { purpose: 'sig-r ' + stamp });
    const otherId = other.agent && other.agent.id;
    move(otherId, 'activate');
    move(otherId, 'restrict');
    const beforeRestrict = seen.length;
    const blocked = agents.delegate(grantBody(urnOf(otherId), urnOf(id),
      aliceDn, {}));
    hand(signals);
    expect(t, blocked, 'STS-AGENT-0160', CANNOT_DELEGATE,
      '14e. a restricted agent queues no delegation');
    t.check(seen.length === beforeRestrict,
      '14e. that refusal adds no event',
      JSON.stringify(seen.slice(beforeRestrict)));

    const suspended = move(id, 'suspend');
    hand(signals);
    t.check(suspended.ok === true &&
      suspended.agent.lifecycle === 'suspended' &&
      saw(seen, 'delegation-suspended', relId, realm) &&
      counted(seen, 'delegation-suspended', relId) === 1 &&
      counted(seen, 'credential-rotated', id) === 1,
      '14f. suspending the agent queues delegation-suspended',
      JSON.stringify(seen));

    const revoked = move(id, 'revoke');
    hand(signals);
    t.check(revoked.ok === true &&
      revoked.agent.lifecycle === 'revoked' &&
      saw(seen, 'delegation-revoked', relId, realm) &&
      counted(seen, 'delegation-revoked', relId) === 1 &&
      compromised(seen) === false,
      '14g. revoking the agent queues delegation-revoked',
      JSON.stringify(seen));

    const sponsorName = 'agt-sig-s-' + stamp;
    const madeSponsor = userOf(sponsorName);
    const sponsorDn = personDn(sponsorName);
    const sponsored = make(alice, alice, {
      purpose: 'sig-spon ' + stamp });
    const sponsoredId = sponsored.agent && sponsored.agent.id;
    move(sponsoredId, 'activate');
    const named = agents.delegate(grantBody(aliceDn, urnOf(sponsoredId),
      sponsorDn, { depth: 1 }));
    const namedId = named.relationship && named.relationship.id;
    hand(signals);
    const accounts = require('../common/account_state');
    const beforeLock = counted(seen, 'delegation-suspended', namedId);
    const disabled = accounts.setDisabled(sponsorName, true, {
      actor: 'the-admin' });
    hand(signals);
    const enabled = accounts.setDisabled(sponsorName, false, {
      actor: 'the-admin' });
    hand(signals);
    t.check(madeSponsor && madeSponsor.ok !== false &&
      named.ok === true && disabled && disabled.ok === true &&
      enabled && enabled.ok === true &&
      saw(seen, 'delegation-created', namedId, realm) &&
      beforeLock === 0 &&
      counted(seen, 'delegation-suspended', namedId) === 1,
      '14h. disabling the sponsor queues delegation-suspended once',
      JSON.stringify(seen));

    const thrownAgent = make(alice, alice, {
      purpose: 'sig-throw ' + stamp });
    const thrownId = thrownAgent.agent && thrownAgent.agent.id;
    const original = signals.emit;
    signals.emit = function () {
      throw new Error('signal down');
    };
    let thrown = null;
    try {
      thrown = move(thrownId, 'issueCredential', {
        kind: 'certificate', ref: fingerprint('sig-throw-' + stamp)
      });
    } finally {
      signals.emit = original;
    }
    t.check(thrownAgent.ok === true && thrown && thrown.ok === true &&
      thrown.agent && thrown.agent.credentials.length === 1,
      '14i. a thrown emit does not fail the act',
      JSON.stringify(thrown));

    const loopAgent = make(alice, alice, { purpose: 'sig-loop ' + stamp });
    const loopId = loopAgent.agent && loopAgent.agent.id;
    move(loopId, 'activate');
    const loopGrant = agents.delegate(grantBody(aliceDn, urnOf(loopId),
      aliceDn, { depth: 1 }));
    let calls = 0;
    const asked = [];
    signals.emit = function (body) {
      calls += 1;
      asked.push(body && body.type);
      if (calls > 3) {
        throw new Error('signal loop');
      }
      return {
        ok: true,
        id: calls,
        type: body && body.type,
        subject: body && body.subject,
        realm: body && body.realm,
        suspendAgent: true
      };
    };
    let looped = null;
    try {
      looped = move(loopId, 'suspend');
    } finally {
      signals.emit = original;
    }
    t.check(loopAgent.ok === true && loopGrant.ok === true &&
      looped && looped.ok === true &&
      looped.agent.lifecycle === 'suspended' &&
      calls === 1 && asked[0] === 'delegation-suspended',
      '14j. suspendAgent does not suspend the agent again',
      JSON.stringify({ calls: calls, asked: asked,
        lifecycle: looped && looped.agent &&
          looped.agent.lifecycle }));
  } finally {
    signals.sender = previous;
    log.debug('Leaving signalsOf().');
  }
}

function principals(t, alice, bob, stamp) {
  log.debug('Entering principals().');
  t.log.info('=== 12. a group and an application ===');
  const group = 'agt-group-' + stamp;
  const madeGroup = ldap.createGroup(group, { members: [] });
  const owned = make(group, alice, { purpose: 'group ' + stamp });
  const byGroup = agents.list({ owner: group, q: stamp });
  t.check(madeGroup && madeGroup.ok === true && owned.ok === true &&
    owned.agent && String(owned.agent.owner).indexOf(group) >= 0 &&
    String(owned.agent.sponsor).indexOf(alice) >= 0 &&
    byGroup.kind === 'list' && byGroup.matched >= 1 && clean(owned),
    '12a. a group can own an agent',
    JSON.stringify({ group: madeGroup, agent: owned.agent }));
  const app = 'agt-app-' + stamp;
  const madeApp = applications.createApplication({ identifier: app });
  t.check(madeApp.ok === true, 'precondition: an application', '');
  expect(t, make(alice, app), 'STS-AGENT-0002', NOT_SPONSOR,
    '12b. an application cannot sponsor an agent');
  expect(t, make(alice, group), 'STS-AGENT-0002', NOT_SPONSOR,
    '12b. nor can a group');
  const agentDn = 'cn=00000000-0000-4000-8000-000000000099,' + agentsDn;

  t.log.info('=== 1. refusals ===');
  expect(t, agents.act('create', {}, 'the-admin'), 'STS-AGENT-0001',
    NAME_OWNER, '1a. a create with no owner names the owner');
  expect(t, make(alice, undefined), 'STS-AGENT-0002', NAME_SPONSOR,
    '1b. a create with no sponsor names the sponsor, after the owner');
  expect(t, make('nobody-' + stamp, alice), 'STS-AGENT-0001', NOT_OWNER,
    '1c. an unknown owner is not a principal');
  expect(t, make(alice, 'nobody-' + stamp), 'STS-AGENT-0002',
    NOT_SPONSOR, '1d. an unknown sponsor is not a principal');
  expect(t, make('   ', alice), 'STS-AGENT-0001', NAME_OWNER,
    '1e. a whitespace owner is missing, not a clear');
  expect(t, make('a'.repeat(1025), alice), 'STS-AGENT-0001', NOT_OWNER,
    '1f. an over-long owner is not a person, not a text rejection');
  expect(t, make(agentDn, 'nobody-' + stamp), 'STS-AGENT-0004', SELF,
    '1g. an agent DN is refused before the person check');
  expect(t, make(agentsDn, alice), 'STS-AGENT-0004', SELF,
    '1h. the agents container itself is an agent DN');
  expect(t, make('nobody-' + stamp, agentDn), 'STS-AGENT-0001',
    NOT_OWNER, '1i. a bad owner is reported before a bad sponsor');
  const pending = make(alice, bob, { purpose: 'seed ' + stamp });
  t.check(pending.ok === true, '1j. precondition: an agent exists',
    JSON.stringify(pending));
  expect(t, make(pending.agent.id, alice), 'STS-AGENT-0001', NOT_OWNER,
    '1k. a bare agent id is not a principal, not self-administration');
  expect(t, make(alice, alice, { displayName: 'n'.repeat(257) }),
    'STS-AGENT-0007', BAD_NAME, '1l. a display name over 256 is rejected');
  expect(t, make(alice, alice, { purpose: 'two\nlines' }),
    'STS-AGENT-0007', BAD_PURPOSE,
    '1m. a newline in the purpose is rejected');
  expect(t, make(alice, alice, { expiresAt: 'tomorrow' }),
    'STS-AGENT-0007', BAD_EXPIRY, '1n. an expiry must be an ISO instant');
  expect(t, make(alice, alice, { expiresAt: 'x'.repeat(65) }),
    'STS-AGENT-0007', BAD_EXPIRY,
    '1o. an expiry over 64 characters is rejected');
  expect(t, agents.act('nope', {}, 'the-admin'), 'STS-AGENT-0003',
    NOT_ALLOWED, '1p. an unknown act on the register is not a transition');

  t.log.info('=== 2. create ===');
  const created = make(alice, alice, {
    id: 'client-chosen', lifecycle: 'active', actor: 'forged',
    displayName: '   ', purpose: 'desk ' + stamp, description: 'note'
  });
  const agent = created.agent || {};
  const change = agent.lifecycleChange || {};
  t.check(created.ok === true && agent.lifecycle === 'pending' &&
    agent.effectiveLifecycle === 'pending' &&
    agent.createdBy === 'the-admin' && agent.id !== 'client-chosen' &&
    /^[0-9a-f-]{36}$/.test(agent.id) && agent.displayName === null &&
    agent.purpose === 'desk ' + stamp &&
    Array.isArray(agent.capabilities) &&
    agent.capabilities.length === 0 &&
    String(agent.dn).indexOf(',ou=agents,') >= 0 &&
    change.from === '' && change.to === 'pending' &&
    change.actor === 'the-admin' && change.reason === null &&
    created.message === 'The agent ' + agent.id +
      ' was registered and is pending.' && clean(created),
    '2. a create starts pending and ignores the body\'s id, lifecycle ' +
    'and actor', JSON.stringify(created));
  t.check(agent.owner === agent.sponsor &&
    String(agent.owner).indexOf(alice) >= 0,
    '2b. the same person may own and sponsor the agent',
    JSON.stringify(agent));

  t.log.info('=== 3. lifecycle ===');
  const id = agent.id;
  const active = move(id, 'activate');
  t.check(active.ok === true && active.agent.lifecycle === 'active' &&
    active.message === 'The agent ' + id + ' is active.',
    '3a. activate stores active', JSON.stringify(active));
  const suspended = move(id, 'suspend');
  t.check(suspended.ok === true &&
    suspended.agent.lifecycle === 'suspended',
    '3b. suspend stores suspended', JSON.stringify(suspended));
  const resumed = move(id, 'resume');
  t.check(resumed.ok === true && resumed.agent.lifecycle === 'active',
    '3c. resume from suspended stores active', JSON.stringify(resumed));
  const restricted = move(id, 'restrict');
  t.check(restricted.ok === true &&
    restricted.agent.lifecycle === 'restricted',
    '3d. restrict stores restricted', JSON.stringify(restricted));
  const resumedAgain = move(id, 'resume');
  t.check(resumedAgain.ok === true &&
    resumedAgain.agent.lifecycle === 'active',
    '3e. resume from restricted stores active',
    JSON.stringify(resumedAgain));
  const expired = move(id, 'expire');
  t.check(expired.ok === true && expired.agent.lifecycle === 'expired' &&
    expired.agent.effectiveLifecycle === 'expired',
    '3f. expire stores expired', JSON.stringify(expired));
  expect(t, move(id, 'resume'), 'STS-AGENT-0008', TERMINAL,
    '3g. a stored-expired agent cannot be resumed');
  expect(t, move(id, 'suspend'), 'STS-AGENT-0003', NOT_ALLOWED,
    '3h. another act on a stored-expired agent is not a transition');

  const second = make(bob, alice, { purpose: 'revoke ' + stamp });
  const secondId = second.agent.id;
  t.check(move(secondId, 'activate').ok === true, '3i. precondition',
    JSON.stringify(second));
  const revoked = move(secondId, 'revoke', { reason: 'left' });
  t.check(revoked.ok === true && revoked.agent.lifecycle === 'revoked' &&
    revoked.agent.lifecycleChange.reason === 'left',
    '3j. revoke stores revoked and the reason', JSON.stringify(revoked));
  expect(t, move(secondId, 'resume'), 'STS-AGENT-0008', TERMINAL,
    '3k. a revoked agent cannot be resumed');
  expect(t, move(secondId, 'activate'), 'STS-AGENT-0003', NOT_ALLOWED,
    '3l. another act on a revoked agent is not a transition');
  expect(t, move(secondId, 'update', { displayName: 'no' }),
    'STS-AGENT-0008', TERMINAL, '3m. a revoked agent cannot be updated');
  const terminated = move(secondId, 'terminate');
  t.check(terminated.ok === true &&
    terminated.agent.lifecycle === 'terminated',
    '3n. terminate of a revoked agent stores terminated',
    JSON.stringify(terminated));
  expect(t, move(secondId, 'resume'), 'STS-AGENT-0008', TERMINAL,
    '3o. a terminated agent cannot be resumed');
  const expiredTerminated = move(secondId, 'expire');
  t.check(expiredTerminated.ok === true &&
    expiredTerminated.agent.lifecycle === 'expired',
    '3p. expire of a terminated agent stores expired',
    JSON.stringify(expiredTerminated));
  expect(t, move(secondId, 'resume'), 'STS-AGENT-0008', TERMINAL,
    '3p. that agent cannot be resumed');
  expect(t, move(secondId, 'activate'), 'STS-AGENT-0003', NOT_ALLOWED,
    '3p. that agent cannot be activated');

  t.log.info('=== 4. effective expiry ===');
  const pastPending = make(alice, bob, { expiresAt: PAST,
    purpose: 'past ' + stamp });
  const pastId = pastPending.agent.id;
  t.check(pastPending.ok === true &&
    pastPending.agent.lifecycle === 'pending' &&
    pastPending.agent.effectiveLifecycle === 'expired',
    '4a. a pending agent past its expiry is still pending, and a ' +
    'reader sees expired', JSON.stringify(pastPending));
  const pendingLife = make(alice, bob, {
    purpose: 'pending-expire ' + stamp });
  const pendingExpired = move(pendingLife.agent.id, 'expire');
  t.check(pendingLife.ok === true && pendingExpired.ok === true &&
    pendingExpired.agent.lifecycle === 'expired' &&
    pendingExpired.agent.effectiveLifecycle === 'expired',
    '4b. expire of a pending agent stores expired',
    JSON.stringify(pendingExpired));
  expect(t, move(pendingLife.agent.id, 'resume'), 'STS-AGENT-0008',
    TERMINAL, '4b. that expired agent cannot be resumed');
  expect(t, move(pendingLife.agent.id, 'activate'), 'STS-AGENT-0003',
    NOT_ALLOWED, '4b. that expired agent cannot be activated');
  const pastActive = move(pastId, 'activate');
  t.check(pastActive.ok === true &&
    pastActive.agent.lifecycle === 'active' &&
    pastActive.agent.effectiveLifecycle === 'expired',
    '4c. activating that agent stores active and a reader still sees ' +
    'expired', JSON.stringify(pastActive));
  const still = move(pastId, 'update', { displayName: 'still' });
  t.check(still.ok === true && still.agent.displayName === 'still' &&
    still.agent.lifecycle === 'active',
    '4d. an active agent a reader sees as expired can be updated',
    JSON.stringify(still));
  const later = move(pastId, 'update', { expiresAt: FUTURE });
  t.check(later.ok === true &&
    later.agent.effectiveLifecycle === 'active',
    '4e. a future expiry makes the same agent active to a reader',
    JSON.stringify(later));
  const held = move(pastId, 'suspend');
  t.check(held.ok === true, '4f. precondition: suspended',
    JSON.stringify(held));
  const heldPast = move(pastId, 'update', { expiresAt: PAST });
  t.check(heldPast.ok === true &&
    heldPast.agent.lifecycle === 'suspended' &&
    heldPast.agent.effectiveLifecycle === 'suspended',
    '4g. a suspended agent past its expiry stays suspended',
    JSON.stringify(heldPast));
  const heldResume = move(pastId, 'resume');
  t.check(heldResume.ok === true &&
    heldResume.agent.lifecycle === 'active',
    '4h. that suspended agent may be resumed',
    JSON.stringify(heldResume));

  const boxed = make(bob, bob, { purpose: 'box ' + stamp });
  const boxedId = boxed.agent.id;
  t.check(move(boxedId, 'activate').ok === true &&
    move(boxedId, 'restrict').ok === true, '4i. precondition',
    JSON.stringify(boxed));
  const boxedPast = move(boxedId, 'update', { expiresAt: PAST });
  t.check(boxedPast.ok === true &&
    boxedPast.agent.lifecycle === 'restricted' &&
    boxedPast.agent.effectiveLifecycle === 'expired',
    '4j. a restricted agent past its expiry is expired to a reader',
    JSON.stringify(boxedPast));
  expect(t, move(boxedId, 'resume'), 'STS-AGENT-0008', TERMINAL,
    '4k. that agent cannot be resumed');

  t.log.info('=== 5. update ===');
  const edited = make(alice, bob, { displayName: 'Keep',
    purpose: 'P ' + stamp, description: 'D' });
  const editedId = edited.agent.id;
  const kept = move(editedId, 'update', { purpose: 'P2 ' + stamp });
  t.check(kept.ok === true && kept.agent.displayName === 'Keep' &&
    kept.agent.purpose === 'P2 ' + stamp &&
    kept.agent.description === 'D',
    '5a. an omitted field stays', JSON.stringify(kept));
  const cleared = move(editedId, 'update', { displayName: '' });
  t.check(cleared.ok === true && cleared.agent.displayName === null &&
    cleared.agent.purpose === 'P2 ' + stamp,
    '5b. an empty display name clears, and the purpose stays',
    JSON.stringify(cleared));
  expect(t, move(editedId, 'update', { owner: '' }), 'STS-AGENT-0001',
    NAME_OWNER, '5c. an empty owner is not a clear');
  const moved = move(editedId, 'update', { owner: bob });
  t.check(moved.ok === true &&
    String(moved.agent.owner).indexOf(bob) >= 0 &&
    String(moved.agent.sponsor).indexOf(alice) < 0 &&
    String(moved.agent.sponsor).indexOf(bob) >= 0,
    '5d. the owner changes and the sponsor stays',
    JSON.stringify(moved));
  const noExpiry = move(editedId, 'update', { expiresAt: '' });
  t.check(noExpiry.ok === true && noExpiry.agent.expiresAt === null,
    '5e. an empty expiry clears it', JSON.stringify(noExpiry));

  t.log.info('=== 6. list ===');
  const listed = agents.list({ q: stamp, per: 1, page: 9999 });
  t.check(listed.kind === 'list' && listed.matched >= 1 &&
    listed.page === listed.pages && listed.agents.length === 1 &&
    listed.agentsPaging.total === listed.matched &&
    listed.total >= listed.matched && listed.kind !== undefined,
    '6a. a page past the end is the last page of the match',
    JSON.stringify(listed));
  const none = agents.list({ q: stamp, lifecycle: 'not-a-state' });
  t.check(none.kind === 'list' && none.matched === 0 &&
    none.agents.length === 0 && none.total >= listed.total,
    '6b. an unknown lifecycle matches nothing and is not a missing agent',
    JSON.stringify(none));
  const one = agents.list({ agent: id });
  t.check(one.kind === 'one' && one.found === true &&
    one.agent.id === id, '6c. one id is that agent', JSON.stringify(one));
  const missing = agents.list({ agent: 'missing-' + stamp });
  t.check(missing.kind === 'missing' && codeOf(missing) ===
    'STS-AGENT-0005' && clean(missing),
    '6d. an unknown id is no such agent', JSON.stringify(missing));
  const blank = agents.list({ agent: '   ' });
  t.check(blank.kind === 'list',
    '6e. an empty agent query is the list', JSON.stringify(blank));
  const longId = agents.list({ agent: 'x'.repeat(129) });
  t.check(longId.kind === 'missing' && codeOf(longId) === 'STS-AGENT-0005',
    '6f. an id over 128 characters is no such agent',
    JSON.stringify(longId));
  const owned = agents.list({ owner: alice, q: stamp });
  t.check(owned.kind === 'list' && owned.matched >= 1 &&
    owned.agents.every(function (row) {
      return String(row.owner).indexOf(alice) >= 0;
    }), '6g. an owner filter names that person', JSON.stringify(owned));
  const seen = agents.list({ q: stamp, lifecycle: 'expired' });
  t.check(seen.matched >= 1 && seen.agents.every(function (row) {
    return row.effectiveLifecycle === 'expired';
  }), '6h. a lifecycle filter uses the lifecycle a reader sees',
    JSON.stringify(seen));

  declared(t, alice, bob, stamp);

  return bindings(t, alice, stamp).then(function () {
    return sections(t, alice, bob, stamp);
  }).then(function () {
    signalsOf(t, alice, stamp);
    principals(t, alice, bob, stamp);
    realmsOf(t, stamp);
    log.debug('Leaving body().');
    return { stamp: stamp, alice: alice, bob: bob };
  });
}

function fingerprint(label) {
  log.debug('Entering fingerprint().');
  const hex = nodeCrypto.createHash('sha256').update(String(label))
    .digest('hex');
  log.debug('Leaving fingerprint().');
  return 'certificate-sha256:' + hex;
}

function byId(agent, id) {
  log.debug('Entering byId().');
  const rows = (agent && agent.credentials) || [];
  let found = null;
  rows.forEach(function (row) {
    if (row.id === id) {
      found = row;
    }
  });
  log.debug('Leaving byId().');
  return found;
}

function attestationOf(agent, digest) {
  log.debug('Entering attestationOf().');
  const rows = (agent && agent.attestations) || [];
  let found = null;
  rows.forEach(function (row) {
    if (row.digest === digest) {
      found = row;
    }
  });
  log.debug('Leaving attestationOf().');
  return found;
}

function sameList(left, right) {
  log.debug('Entering sameList().');
  const out = JSON.stringify(left) === JSON.stringify(right);
  log.debug('Leaving sameList().');
  return out;
}

function declared(t, alice, bob, stamp) {
  log.debug('Entering declared().');
  t.log.info('=== 10. capabilities are descriptions ===');
  const bad = 'The capabilities were rejected.';
  expect(t, make(alice, alice, { capabilities: 'payroll.pay' }),
    'STS-AGENT-0007', bad,
    '10a. a capability that is not a list is rejected');
  expect(t, make(alice, alice, { capabilities: ['pay\nroll'] }),
    'STS-AGENT-0007', bad,
    '10b. a newline in a capability is rejected');
  expect(t, make(alice, alice, { capabilities: [''] }),
    'STS-AGENT-0007', bad,
    '10c. an empty capability is rejected');
  expect(t, make(alice, alice, { capabilities: ['x'.repeat(257)] }),
    'STS-AGENT-0007', bad,
    '10d. a capability over 256 characters is rejected');
  const many = [];
  for (let i = 0; i < 33; i++) {
    many.push('cap-' + i);
  }
  expect(t, make(alice, alice, { capabilities: many }),
    'STS-AGENT-0007', bad,
    '10e. more than 32 capabilities are rejected');

  const clientText = 'sts-client-' + stamp;
  const created = make(alice, alice, {
    capabilities: ['payroll.pay', ' payroll.pay ', clientText]
  });
  const agent = created.agent || {};
  t.check(created.ok === true && created.access_token === undefined &&
    sameList(agent.capabilities, ['payroll.pay', clientText]) &&
    clean(created),
    '10f. a create stores the list and issues nothing',
    JSON.stringify(created));

  const id = agent.id;
  const active = move(id, 'activate');
  t.check(active.ok === true && active.agent &&
    sameList(active.agent.capabilities, ['payroll.pay', clientText]),
    '10g. a lifecycle act keeps the list',
    JSON.stringify(active && active.agent));

  const changed = agents.act('update', {
    id: id, capabilities: ['payroll.pay', 'desk.read']
  }, 'the-admin');
  const found = agents.list({ q: 'payroll.pay' });
  const rows = found && found.agents ? found.agents : [];
  const hit = rows.some(function (row) {
    return row.id === id;
  });
  t.check(changed && changed.ok === true &&
    changed.access_token === undefined && changed.agent &&
    sameList(changed.agent.capabilities,
      ['payroll.pay', 'desk.read']) &&
    hit === false && clean(changed),
    '10h. updating the list stores it and issues nothing',
    JSON.stringify({ changed: changed, hit: hit }));

  expect(t, agents.act('update', {
    id: id, capabilities: ['payroll.pay\n']
  }, 'the-admin'), 'STS-AGENT-0007', bad,
    '10j. a bad list on update is rejected');
  const kept = agents.list({ agent: id });
  t.check(kept.kind === 'one' && kept.agent &&
    sameList(kept.agent.capabilities, ['payroll.pay', 'desk.read']),
    '10k. a rejected list leaves the stored list',
    JSON.stringify(kept.agent));

  const cleared = agents.act('update', {
    id: id, capabilities: []
  }, 'the-admin');
  t.check(cleared.ok === true && cleared.agent &&
    sameList(cleared.agent.capabilities, []) &&
    cleared.access_token === undefined,
    '10l. an empty list clears the capabilities',
    JSON.stringify(cleared.agent));
  const omitted = agents.act('update', {
    id: id, purpose: 'kept ' + stamp
  }, 'the-admin');
  t.check(omitted.ok === true && omitted.agent &&
    omitted.agent.purpose === 'kept ' + stamp &&
    sameList(omitted.agent.capabilities, []),
    '10m. an omitted list keeps the stored list',
    JSON.stringify(omitted.agent));

  t.log.info('=== 11. an agent does not administer ===');
  const seed = make(alice, bob, { purpose: 'actor ' + stamp });
  const seedId = seed.agent && seed.agent.id;
  const before = agents.list({}).total;
  const byId = make(alice, bob, { purpose: 'child ' + stamp },
    seedId);
  const afterId = agents.list({}).total;
  expect(t, byId, 'STS-AGENT-0004', NOT_ADMIN,
    '11a. an actor that is an agent id does not register');
  t.check(seed.ok === true && afterId === before,
    '11a. that refusal does not add an agent',
    JSON.stringify({ before: before, after: afterId }));

  const client = 'agt-free-' + stamp;
  const madeApp = applications.createApplication({ identifier: client });
  const beforeFree = agents.list({}).total;
  const caller = {
    kind: 'application',
    name: client,
    sub: '',
    clientId: client
  };
  const free = make(alice, bob, { purpose: 'free ' + stamp }, caller);
  const afterFree = agents.list({}).total;
  t.check(madeApp.ok === true && free.ok === true &&
    afterFree === beforeFree + 1 && clean(free),
    '11b. an unbound client is not refused as an agent',
    JSON.stringify(free));
  const stored = move(free.agent.id, 'issueCredential', {
    kind: 'oauth-client', ref: client
  });
  const beforeBound = agents.list({}).total;
  const bound = make(alice, bob, { purpose: 'bound ' + stamp }, caller);
  const afterBound = agents.list({}).total;
  expect(t, bound, 'STS-AGENT-0004', NOT_ADMIN,
    '11b. that client, once stored, does not register');
  t.check(stored.ok === true && afterBound === beforeBound,
    '11b. that refusal does not add an agent',
    JSON.stringify({ stored: stored.ok, before: beforeBound,
      after: afterBound }));
  const byOwner = move(seedId, 'update', { owner: bob }, caller);
  const bySponsor = move(seedId, 'update', { sponsor: alice }, caller);
  expect(t, byOwner, 'STS-AGENT-0004', NOT_ADMIN,
    '11b. the stored client does not change an owner');
  expect(t, bySponsor, 'STS-AGENT-0004', NOT_ADMIN,
    '11b. the stored client does not change a sponsor');

  const sponsor = seed.agent ? String(seed.agent.sponsor) : '';
  const byDn = move(seedId, 'update', { sponsor: alice },
    seed.agent && seed.agent.dn);
  const reread = agents.list({ agent: seedId });
  const stayed = reread.agent ? String(reread.agent.sponsor) : '';
  expect(t, byDn, 'STS-AGENT-0004', NOT_ADMIN,
    '11c. the agent itself does not change its sponsor');
  t.check(stayed === sponsor,
    '11c. the sponsor is unchanged',
    JSON.stringify({ stayed: stayed, sponsor: sponsor }));

  const revocable = make(alice, bob, {
    purpose: 'lock-revoke ' + stamp });
  const editable = make(alice, bob, {
    displayName: 'Locked', purpose: 'lock-edit ' + stamp });
  const accounts = require('../common/account_state');
  const off = accounts.setDisabled(alice, true, {
    actor: 'the-admin' });
  const revoked = move(revocable.agent.id, 'revoke');
  t.check(off && off.ok === true && revocable.ok === true &&
    editable.ok === true && revoked.agent &&
    revoked.agent.lifecycle === 'revoked' && clean(revoked),
    '11d. a disabled owner can still be revoked',
    JSON.stringify({ off: !!(off && off.ok),
      lifecycle: revoked.agent && revoked.agent.lifecycle }));
  expect(t, move(editable.agent.id, 'update', {
    displayName: 'No' }), 'STS-AGENT-0063', NOT_ACTIVE_OWNER,
    '11e. a display-name update stays refused');
  const reassigned = move(editable.agent.id, 'update', {
    owner: bob });
  const on = accounts.setDisabled(alice, false, {
    actor: 'the-admin' });
  t.check(reassigned.ok === true && reassigned.agent &&
    String(reassigned.agent.owner).indexOf(bob) >= 0 &&
    clean(reassigned) && on && on.ok === true &&
    accounts.isDisabled(alice) === false,
    '11f. an active person can replace a disabled owner',
    JSON.stringify(reassigned.agent));

  const urnName = {
    name: 'urn:uuid:' + seedId,
    kind: 'person',
    sub: '',
    clientId: ''
  };
  const urnSub = {
    name: 'agt-person-' + stamp,
    kind: 'person',
    sub: 'urn:uuid:' + seedId,
    clientId: ''
  };
  expect(t, make(alice, bob, { purpose: 'urn-name ' + stamp }, urnName),
    'STS-AGENT-0004', NOT_ADMIN,
    '11g. urn:uuid of an agent id does not register');
  expect(t, make(alice, bob, { purpose: 'urn-sub ' + stamp }, urnSub),
    'STS-AGENT-0004', NOT_ADMIN,
    '11g. the same subject on sub does not register');
  const urnOwner = move(seedId, 'update', { owner: bob }, urnName);
  expect(t, urnOwner, 'STS-AGENT-0004', NOT_ADMIN,
    '11g. urn:uuid of an agent id does not change an owner');

  const spiffe = 'spiffe://example.test/workload/actor-' + stamp;
  const spiffeCred = move(seedId, 'issueCredential', {
    kind: 'spiffe', ref: spiffe
  });
  t.check(spiffeCred.ok === true,
    '11h. precondition: the SPIFFE credential was stored',
    JSON.stringify(spiffeCred));
  const spiffeName = {
    name: spiffe, kind: 'person', sub: '', clientId: ''
  };
  const spiffeSub = {
    name: 'agt-person-' + stamp, kind: 'person', sub: spiffe, clientId: ''
  };
  expect(t, make(alice, bob, { purpose: 'spiffe-name ' + stamp },
    spiffeName), 'STS-AGENT-0004', NOT_ADMIN,
    '11h. a stored SPIFFE ID does not register');
  expect(t, make(alice, bob, { purpose: 'spiffe-sub ' + stamp },
    spiffeSub), 'STS-AGENT-0004', NOT_ADMIN,
    '11h. the same SPIFFE ID on sub does not register');
  const spiffeOwner = move(seedId, 'update', { owner: alice }, spiffeName);
  expect(t, spiffeOwner, 'STS-AGENT-0004', NOT_ADMIN,
    '11h. a stored SPIFFE ID does not change an owner');

  const stray = '11111111-1111-4111-8111-' +
    nodeCrypto.randomBytes(6).toString('hex');
  const beforeStray = agents.list({}).total;
  const byStray = make(alice, bob, { purpose: 'stray ' + stamp }, {
    name: stray, kind: 'person', sub: '',
    clientId: 'not-stored-' + stamp
  });
  t.check(byStray.ok === true && byStray.agent &&
    byStray.agent.createdBy === stray &&
    agents.list({}).total === beforeStray + 1 && clean(byStray),
    '11i. a bare uuid that is not an agent id is not an agent',
    JSON.stringify(byStray));
  log.debug('Leaving declared().');
}

async function bindings(t, alice, stamp) {
  log.debug('Entering bindings().');
  t.log.info('=== 9. credentials ===');
  const client = 'agt-client-' + stamp;
  const otherClient = 'agt-other-' + stamp;
  const rotatedClient = 'agt-rotated-' + stamp;
  const madeClient = applications.createApplication({ identifier: client });
  const madeOther = applications.createApplication({
    identifier: otherClient });
  const madeRotated = applications.createApplication({
    identifier: rotatedClient });
  t.check(madeClient.ok === true && madeOther.ok === true &&
    madeRotated.ok === true,
    '9 precondition: the three applications exist',
    JSON.stringify([madeClient, madeOther, madeRotated]));

  const pending = make(alice, alice, { purpose: 'cred ' + stamp });
  const pendingId = pending.agent.id;
  t.check(Array.isArray(pending.agent.credentials) &&
    pending.agent.credentials.length === 0 &&
    Array.isArray(pending.agent.attestations) &&
    pending.agent.attestations.length === 0,
    '9a. a new agent holds no credential and no attestation',
    JSON.stringify(pending.agent));

  expect(t, move(pendingId, 'issueCredential', {
    kind: 'oauth-client', ref: 'missing-' + stamp
  }), 'STS-AGENT-0009', NO_APP, '9b. an unknown client is not recorded');
  expect(t, move(pendingId, 'issueCredential', {
    kind: 'nope', ref: client
  }), 'STS-AGENT-0009', KIND, '9c. an unknown kind is rejected');
  expect(t, move(pendingId, 'issueCredential', {
    kind: 'oauth-client', ref: '   '
  }), 'STS-AGENT-0009', NAME_CRED, '9d. an empty reference is rejected');
  expect(t, move(pendingId, 'issueCredential', {
    kind: 'certificate', ref: 'certificate-sha256:ABCD'
  }), 'STS-AGENT-0009', BAD_CERT,
    '9e. a certificate reference must be 64 lowercase hex digits');

  const inactive = move(pendingId, 'issueCredential', {
    kind: 'certificate', ref: fingerprint('pending-' + stamp)
  });
  const inactiveCred = byId(inactive.agent,
    inactive.message && inactive.message.split(' ')[2]);
  t.check(inactive.ok === true && inactiveCred &&
    inactiveCred.status === 'inactive' &&
    inactiveCred.usable === false && inactiveCred.authority === false &&
    inactiveCred.history[0].act === 'issue' &&
    inactiveCred.history[0].from === '' &&
    inactiveCred.history[0].to === 'inactive' &&
    inactiveCred.history[0].actor === 'the-admin' &&
    inactive.message === 'The credential ' + inactiveCred.id +
      ' was recorded.',
    '9f. a credential on a pending agent starts inactive',
    JSON.stringify(inactive));
  const staysIssued = move(pendingId, 'issueCredential', {
    kind: 'certificate', ref: fingerprint('stays-' + stamp)
  });
  const stays = byId(staysIssued.agent,
    staysIssued.message && staysIssued.message.split(' ')[2]);
  t.check(staysIssued.ok === true && stays &&
    stays.status === 'inactive',
    '9f2. a second pending credential is also inactive',
    JSON.stringify(staysIssued));
  expect(t, move(pendingId, 'activateCredential', {
    credential: inactiveCred.id
  }), 'STS-AGENT-0015', NOT_ACTIVE_CRED,
    '9g. a pending agent cannot activate a credential');

  const active = move(pendingId, 'activate');
  t.check(active.ok === true &&
    byId(active.agent, inactiveCred.id).status === 'inactive',
    '9h. activating the agent does not activate the credential',
    JSON.stringify(active.agent.credentials));

  const issued = move(pendingId, 'issueCredential', {
    kind: 'oauth-client', ref: client
  });
  const live = byId(issued.agent,
    issued.message && issued.message.split(' ')[2]);
  t.check(issued.ok === true && live && live.status === 'active' &&
    live.usable === true && live.authority === false &&
    live.ref === client && live.kind === 'oauth-client',
    '9i. a credential on an active agent starts active and usable',
    JSON.stringify(issued));
  expect(t, move(pendingId, 'issueCredential', {
    kind: 'oauth-client', ref: client
  }), 'STS-AGENT-0010', BOUND,
    '9j. a live reference cannot be recorded twice');

  const turnedOn = move(pendingId, 'activateCredential', {
    credential: inactiveCred.id
  });
  t.check(turnedOn.ok === true &&
    byId(turnedOn.agent, inactiveCred.id).status === 'active' &&
    turnedOn.message === 'The credential ' + inactiveCred.id +
      ' is active.',
    '9k. an inactive credential becomes active by its own act',
    JSON.stringify(turnedOn));
  expect(t, move(pendingId, 'suspendCredential', {
    credential: 'missing-' + stamp
  }), 'STS-AGENT-0013', NO_CRED, '9l. an unknown credential is not moved');
  expect(t, move(pendingId, 'activateCredential', {
    credential: inactiveCred.id
  }), 'STS-AGENT-0015', CRED_ACT,
    '9m. an active credential is not activated again');

  const held = move(pendingId, 'suspendCredential', {
    credential: live.id
  });
  t.check(held.ok === true &&
    byId(held.agent, live.id).status === 'suspended' &&
    byId(held.agent, inactiveCred.id).status === 'active',
    '9n. suspending one credential leaves the other',
    JSON.stringify(held.agent.credentials));

  const agentSuspended = move(pendingId, 'suspend');
  t.check(agentSuspended.ok === true &&
    byId(agentSuspended.agent, inactiveCred.id).status === 'suspended' &&
    byId(agentSuspended.agent, live.id).status === 'suspended',
    '9o. suspending the agent suspends an active credential',
    JSON.stringify(agentSuspended.agent.credentials));
  t.check(stays &&
    byId(agentSuspended.agent, stays.id).status === 'inactive',
    '9o2. suspending the agent leaves an inactive credential',
    JSON.stringify(agentSuspended.agent.credentials));
  const agentResumed = move(pendingId, 'resume');
  t.check(agentResumed.ok === true &&
    agentResumed.agent.lifecycle === 'active' &&
    byId(agentResumed.agent, live.id).status === 'suspended' &&
    byId(agentResumed.agent, live.id).usable === false,
    '9p. resuming the agent does not reactivate a credential',
    JSON.stringify(agentResumed.agent.credentials));

  const back = move(pendingId, 'activateCredential', {
    credential: live.id
  });
  t.check(back.ok === true && byId(back.agent, live.id).usable === true,
    '9q. activating the credential makes it usable again',
    JSON.stringify(back));

  const rotated = move(pendingId, 'rotateCredential', {
    credential: live.id, ref: rotatedClient
  });
  const replaced = (rotated.agent.credentials || []).filter(
    function (row) {
      return row.rotatedFrom === live.id;
    })[0];
  t.check(rotated.ok === true && rotated.agent.id === pendingId &&
    byId(rotated.agent, live.id).status === 'revoked' &&
    replaced && replaced.status === 'active' &&
    replaced.ref === rotatedClient && replaced.authority === false &&
    rotated.message === 'The credential ' + replaced.id +
      ' replaced ' + live.id + '.',
    '9r. rotating keeps the agent and revokes the old reference',
    JSON.stringify(rotated));
  const reused = move(pendingId, 'issueCredential', {
    kind: 'oauth-client', ref: client
  });
  t.check(reused.ok === true,
    '9s. a revoked reference can be recorded again',
    JSON.stringify(reused));

  const second = make(alice, alice, { purpose: 'other ' + stamp });
  expect(t, move(second.agent.id, 'issueCredential', {
    kind: 'oauth-client', ref: rotatedClient
  }), 'STS-AGENT-0010', BOUND,
    '9t. another agent cannot take a live reference');
  const resolved = move('', 'resolveCredential', {
    kind: 'oauth-client', ref: rotatedClient
  });
  t.check(resolved.ok === true && resolved.agent.id === pendingId &&
    resolved.message === USABLE && clean(resolved),
    '9u. resolving a live reference names its agent and no authority',
    JSON.stringify(resolved));
  expect(t, move('', 'resolveCredential', {
    id: second.agent.id, kind: 'oauth-client', ref: rotatedClient
  }), 'STS-AGENT-0010', OTHER,
    '9v. a reference bound to another agent is refused');
  expect(t, move('', 'resolveCredential', {
    kind: 'oauth-client', ref: 'missing-' + stamp
  }), 'STS-AGENT-0013', NO_CRED,
    '9w. an unbound reference is no such credential');
  expect(t, move('', 'resolveCredential', {
    id: 'x'.repeat(129), kind: 'oauth-client', ref: rotatedClient
  }), 'STS-AGENT-0005', NO_AGENT,
    '9x. a resolve id over 128 characters is no such agent');

  const spiffe = 'spiffe://example.test/workload/' + stamp;
  const recorded = move(pendingId, 'issueCredential', {
    kind: 'spiffe', ref: spiffe
  });
  const workload = byId(recorded.agent,
    recorded.message && recorded.message.split(' ')[2]);
  t.check(recorded.ok === true && workload &&
    workload.ref === spiffe && workload.status === 'active',
    '9y. a SPIFFE ID is stored as the parsed identifier',
    JSON.stringify(recorded));
  expect(t, move(pendingId, 'issueCredential', {
    kind: 'spiffe', ref: 'not-a-spiffe'
  }), 'STS-AGENT-0009', NOT_SPIFFE, '9z. a SPIFFE kind needs a SPIFFE ID');
  expect(t, move(pendingId, 'issueCredential', {
    kind: 'spiffe', ref: 'spiffe://example.test'
  }), 'STS-AGENT-0009', NO_WORKLOAD,
    '9aa. a trust domain alone does not name a workload');
  expect(t, move(pendingId, 'issueCredential', {
    kind: 'spiffe', ref: 'spiffe://example.test/spire/server'
  }), 'STS-AGENT-0009', RESERVED_ID,
    '9ab. a reserved SPIFFE path is refused');
  expect(t, move(pendingId, 'attestWorkload', {
    credential: live.id, attestation: 'bytes-' + stamp,
    expiresAt: FUTURE
  }), 'STS-AGENT-0009', NOT_BINDING,
    '9ac. an attestation names a SPIFFE credential');

  const material = 'workload-attestation-' + stamp;
  const digest = nodeCrypto.createHash('sha256').update(material)
    .digest('hex');
  const attested = await move(pendingId, 'attestWorkload', {
    credential: workload.id, attestation: material, expiresAt: FUTURE
  });
  const att = attestationOf(attested.agent, digest);
  t.check(attested.ok === true && att && att.credentialId === workload.id &&
    att.fresh === true && att.expiresAt === FUTURE &&
    JSON.stringify(attested).indexOf(material) < 0 &&
    attested.message === 'The attestation ' + att.id + ' was recorded.',
    '9ad. an attestation is stored as a digest and the bytes are not',
    JSON.stringify(attested.agent.attestations));
  expect(t, move(second.agent.id, 'attestWorkload', {
    credential: workload.id, attestation: material, expiresAt: FUTURE
  }), 'STS-AGENT-0013', NO_CRED,
    '9ae. an attestation names a credential of that agent');
  const secondSpiffe = move(second.agent.id, 'activate');
  const secondId = second.agent.id;
  const secondWorkload = move(secondId, 'issueCredential', {
    kind: 'spiffe', ref: 'spiffe://example.test/other/' + stamp
  });
  const secondCred = byId(secondWorkload.agent,
    secondWorkload.message && secondWorkload.message.split(' ')[2]);
  t.check(secondSpiffe.ok === true && secondWorkload.ok === true,
    '9af. precondition: the second agent has a SPIFFE credential',
    JSON.stringify(secondWorkload));
  const replayed = await move(secondId, 'attestWorkload', {
    credential: secondCred.id, attestation: material, expiresAt: FUTURE
  });
  expect(t, replayed, 'STS-AGENT-0012', REPLAY,
    '9ag. the same digest is refused on another agent');
  expect(t, move(pendingId, 'attestWorkload', {
    credential: workload.id, attestation: '   ', expiresAt: FUTURE
  }), 'STS-AGENT-0009', BAD_ATT, '9ah. an empty attestation is rejected');
  expect(t, move(pendingId, 'attestWorkload', {
    credential: workload.id, attestation: 'later-' + stamp,
    expiresAt: PAST
  }), 'STS-AGENT-0014', BAD_ATT_EXP,
    '9ai. an attestation expiry in the past is rejected');

  const restricted = move(pendingId, 'restrict');
  t.check(restricted.ok === true &&
    byId(restricted.agent, workload.id).status === 'active' &&
    byId(restricted.agent, workload.id).usable === true,
    '9aj. restricting the agent leaves an active credential usable',
    JSON.stringify(restricted.agent.credentials));
  const expired = move(pendingId, 'expire');
  const afterExpire = byId(expired.agent, workload.id);
  t.check(expired.ok === true && afterExpire.status === 'suspended',
    '9ak. expiring the agent suspends a credential that was not revoked',
    JSON.stringify(expired.agent.credentials));
  const still = move('', 'resolveCredential', {
    kind: 'spiffe', ref: spiffe
  });
  t.check(still.ok === true && still.message === NOT_USABLE &&
    still.agent.id === pendingId,
    '9al. a suspended credential on an expired agent is not usable',
    JSON.stringify(still));
  expect(t, move(pendingId, 'issueCredential', {
    kind: 'certificate', ref: fingerprint('late-' + stamp)
  }), 'STS-AGENT-0008', TERMINAL,
    '9am. an expired agent cannot take a credential');

  const revoked = move(secondId, 'revoke');
  t.check(revoked.ok === true &&
    byId(revoked.agent, secondCred.id).status === 'revoked',
    '9an. revoking the agent revokes its credential',
    JSON.stringify(revoked.agent.credentials));
  expect(t, move(secondId, 'issueCredential', {
    kind: 'oauth-client', ref: otherClient
  }), 'STS-AGENT-0008', TERMINAL,
    '9ao. a revoked agent cannot take a credential');
  expect(t, move('', 'resolveCredential', {
    kind: 'spiffe', ref: 'spiffe://example.test/other/' + stamp
  }), 'STS-AGENT-0013', NO_CRED,
    '9ap. a revoked reference does not resolve');

  const capped = make(alice, alice, { purpose: 'cap ' + stamp });
  const cappedId = capped.agent.id;
  move(cappedId, 'activate');
  let filled = null;
  for (let i = 0; i < 32; i += 1) {
    filled = move(cappedId, 'issueCredential', {
      kind: 'certificate', ref: fingerprint('cap-' + stamp + '-' + i)
    });
  }
  t.check(filled.ok === true && filled.agent.credentials.length === 32,
    '9aq. an agent can hold 32 credentials',
    String(filled.agent.credentials.length));
  expect(t, move(cappedId, 'issueCredential', {
    kind: 'certificate', ref: fingerprint('cap-' + stamp + '-more')
  }), 'STS-AGENT-0011', FULL,
    '9ar. the 33rd credential is refused and the 32 stay');

  const attestedAgent = make(alice, alice, { purpose: 'atts ' + stamp });
  const attestedId = attestedAgent.agent.id;
  move(attestedId, 'activate');
  const capWorkload = move(attestedId, 'issueCredential', {
    kind: 'spiffe', ref: 'spiffe://example.test/cap/' + stamp
  });
  const capCred = byId(capWorkload.agent,
    capWorkload.message && capWorkload.message.split(' ')[2]);
  let lastDigest = null;
  for (let k = 0; k < 32; k += 1) {
    lastDigest = await move(attestedId, 'attestWorkload', {
      credential: capCred.id,
      attestation: 'digest-cap-' + stamp + '-' + k,
      expiresAt: FUTURE
    });
  }
  t.check(lastDigest.ok === true &&
    lastDigest.agent.attestations.length === 32,
    '9at. an agent can hold 32 attestation digests',
    String(lastDigest.agent.attestations.length));
  const overfull = await move(attestedId, 'attestWorkload', {
    credential: capCred.id,
    attestation: 'digest-cap-' + stamp + '-more',
    expiresAt: FUTURE
  });
  expect(t, overfull, 'STS-AGENT-0011', FULL,
    '9au. a full attestation list is refused rather than dropped');

  const room = make(alice, alice, { purpose: 'room ' + stamp });
  const roomId = room.agent.id;
  move(roomId, 'activate');
  const roomWorkload = move(roomId, 'issueCredential', {
    kind: 'spiffe', ref: 'spiffe://example.test/room/' + stamp
  });
  const roomCred = byId(roomWorkload.agent,
    roomWorkload.message && roomWorkload.message.split(' ')[2]);
  const spilled = await move(roomId, 'attestWorkload', {
    credential: roomCred.id,
    attestation: 'digest-cap-' + stamp + '-more',
    expiresAt: FUTURE
  });
  const spilledDigest = nodeCrypto.createHash('sha256')
    .update('digest-cap-' + stamp + '-more').digest('hex');
  const spilledRow = attestationOf(spilled.agent, spilledDigest);
  t.check(room.ok === true && roomWorkload.ok === true &&
    spilled.ok === true && spilledRow &&
    spilled.agent.attestations.length === 1,
    '9av. a digest refused for a full list is not spent',
    JSON.stringify(spilled));

  log.debug('Leaving bindings().');
}

function userOf(name) {
  log.debug('Entering userOf().');
  const made = ldap.createUser(name, { invent: false, attributes: {
    givenName: 'Agent', sn: name, mail: name + '@example.test',
    cn: name } });
  log.debug('Leaving userOf().');
  return made;
}

function personDn(name) {
  log.debug('Entering personDn().');
  const found = agents.person(name);
  const dn = found && found.dn ? found.dn : '';
  log.debug('Leaving personDn().');
  return dn;
}

function urnOf(id) {
  log.debug('Entering urnOf().');
  log.debug('Leaving urnOf().');
  return 'urn:uuid:' + id;
}

function grantBody(delegator, delegate, sponsor, extra) {
  log.debug('Entering grantBody().');
  const body = Object.assign({
    delegator: delegator,
    delegate: delegate,
    sponsor: sponsor,
    expiresAt: FUTURE,
    scopes: ['payroll.read'],
    audiences: ['https://payroll.example'],
    resources: ['acct:1'],
    heldScopes: ['payroll.read']
  }, extra || {});
  log.debug('Leaving grantBody().');
  return body;
}

function storedChange(id) {
  log.debug('Entering storedChange().');
  const credentials = require('../common/credentials');
  const row = credentials.agentStore('readAgentEntry', [id]);
  const attrs = (row && row.attributes) || {};
  let raw = '';
  Object.keys(attrs).forEach(function (name) {
    if (name.toLowerCase() === 'stsagentlifecyclechange') {
      raw = String((attrs[name] || [])[0] || '');
    }
  });
  let parsed = null;
  if (raw) {
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      log.debug('Caught in storedChange(): ' +
        ((e && e.message) || e));
      parsed = null;
    }
  }
  log.debug('Leaving storedChange().');
  return parsed;
}

function historyOf(id) {
  log.debug('Entering historyOf().');
  const change = storedChange(id) || {};
  const history = Array.isArray(change.history) ? change.history : [];
  log.debug('Leaving historyOf().');
  return history;
}

function entryUuid(id) {
  log.debug('Entering entryUuid().');
  const credentials = require('../common/credentials');
  const row = credentials.agentStore('readAgentEntry', [id]);
  const attrs = (row && row.attributes) || {};
  let value = '';
  Object.keys(attrs).forEach(function (name) {
    if (name.toLowerCase() === 'entryuuid') {
      value = String((attrs[name] || [])[0] || '');
    }
  });
  log.debug('Leaving entryUuid().');
  return value;
}

function relationships() {
  log.debug('Entering relationships().');
  const delegations = require('../common/agent_delegations');
  const listed = delegations.list() || {};
  const rows = listed.relationships || [];
  log.debug('Leaving relationships().');
  return rows;
}

function relationshipOf(id) {
  log.debug('Entering relationshipOf().');
  let found = null;
  relationships().forEach(function (row) {
    if (row && row.id === id) {
      found = row;
    }
  });
  log.debug('Leaving relationshipOf().');
  return found;
}

function sessionOf(id) {
  log.debug('Entering sessionOf().');
  const sessions = require('../common/agent_sessions');
  const listed = sessions.list() || {};
  let found = null;
  (listed.sessions || []).forEach(function (row) {
    if (row && row.id === id) {
      found = row;
    }
  });
  log.debug('Leaving sessionOf().');
  return found;
}

function credByRef(agent, ref) {
  log.debug('Entering credByRef().');
  const rows = (agent && agent.credentials) || [];
  let found = null;
  rows.forEach(function (row) {
    if (row.ref === ref && row.status !== 'revoked') {
      found = row;
    }
  });
  log.debug('Leaving credByRef().');
  return found;
}

function lifecycleRows(id) {
  log.debug('Entering lifecycleRows().');
  const audit = require('../common/audit');
  const rows = audit.list().filter(function (row) {
    return row && row.action === 'agent.lifecycle' && row.target === id;
  });
  log.debug('Leaving lifecycleRows().');
  return rows;
}

function reassignEvent(id) {
  log.debug('Entering reassignEvent().');
  let found = null;
  historyOf(id).forEach(function (event) {
    if (event && event.kind === 'reassign') {
      found = event;
    }
  });
  log.debug('Leaving reassignEvent().');
  return found;
}

async function sections(t, alice, bob, stamp) {
  log.debug('Entering sections().');
  try {
    t.log.info('=== 13. history, owners, delegations ===');
    const capped = make(alice, alice, { purpose: 'hist ' + stamp });
    const cappedId = capped.agent && capped.agent.id;
    let lastExpire = capped;
    for (let i = 0; i < 20; i += 1) {
      lastExpire = move(cappedId, 'expire');
    }
    const history = historyOf(cappedId);
    let blankFrom = false;
    history.forEach(function (event) {
      if (event && event.from === '') {
        blankFrom = true;
      }
    });
    const rows = lifecycleRows(cappedId);
    let none = false;
    let firstExpired = false;
    let again = false;
    let badRow = false;
    rows.forEach(function (row) {
      if (row.outcome !== 'success' || row.errorCode) {
        badRow = true;
      }
      if (row.summary === 'none to pending') {
        none = true;
      }
      if (row.summary === 'pending to expired') {
        firstExpired = true;
      }
      if (row.summary === 'expired to expired') {
        again = true;
      }
    });
    const shown = agents.list({ agent: cappedId });
    t.check(capped.ok === true && lastExpire.ok === true &&
      lastExpire.agent.lifecycle === 'expired' &&
      history.length === 16 && blankFrom === false &&
      shown.agent.lifecycleChange.history === undefined &&
      none === true && firstExpired === true && again === true &&
      badRow === false,
      '13a. history appends, caps, and each expire is audited',
      JSON.stringify({ length: history.length, blankFrom: blankFrom,
        none: none, firstExpired: firstExpired, again: again,
        badRow: badRow, rows: rows.length }));

    const revoked = make(alice, alice, { purpose: 'rev ' + stamp });
    const revokedId = revoked.agent.id;
    const once = move(revokedId, 'revoke');
    const twice = move(revokedId, 'revoke');
    expect(t, move(revokedId, 'resume'), 'STS-AGENT-0008', TERMINAL,
      '13b. a revoked agent cannot be resumed');
    expect(t, move(revokedId, 'activate'), 'STS-AGENT-0003', NOT_ALLOWED,
      '13b. a revoked agent cannot be activated');
    t.check(once.ok === true && twice.ok === true &&
      twice.agent.lifecycle === 'revoked',
      '13b. revoke of a revoked agent stores revoked',
      JSON.stringify(twice));

    const ended = make(alice, alice, { purpose: 'end ' + stamp });
    const endedId = ended.agent.id;
    const stopped = move(endedId, 'terminate');
    const stoppedAgain = move(endedId, 'terminate');
    const endedExpired = move(endedId, 'expire');
    expect(t, move(endedId, 'resume'), 'STS-AGENT-0008', TERMINAL,
      '13c. expire of a terminated agent does not make it resumable');
    expect(t, move(endedId, 'activate'), 'STS-AGENT-0003', NOT_ALLOWED,
      '13c. that agent cannot be activated');
    t.check(stopped.ok === true && stoppedAgain.ok === true &&
      stoppedAgain.agent.lifecycle === 'terminated' &&
      endedExpired.ok === true &&
      endedExpired.agent.lifecycle === 'expired',
      '13c. terminate again, then expire, stores expired',
      JSON.stringify(endedExpired));

    const moved = make(alice, alice, { purpose: 'own ' + stamp });
    const movedId = moved.agent.id;
    move(movedId, 'activate');
    const suspended = move(movedId, 'suspend');
    const aliceDn = personDn(alice);
    const bobDn = personDn(bob);
    const reassigned = move(movedId, 'update', { owner: bob });
    const event = reassignEvent(movedId);
    const view = agents.list({ agent: movedId });
    t.check(suspended.ok === true &&
      suspended.agent.lifecycleChange.from === 'active' &&
      suspended.agent.lifecycleChange.to === 'suspended' &&
      reassigned.ok === true &&
      String(reassigned.agent.owner) === bobDn &&
      view.agent.lifecycleChange.from === 'active' &&
      view.agent.lifecycleChange.to === 'suspended' &&
      view.agent.lifecycleChange.history === undefined &&
      event && event.from === aliceDn && event.to === bobDn,
      '13d. reassignment records both distinguished names',
      JSON.stringify({ event: event, view: view.agent &&
        view.agent.lifecycleChange }));

    const ownerName = 'agt-own-' + stamp;
    const opName = 'agt-op-' + stamp;
    const op2Name = 'agt-op2-' + stamp;
    const madeOwner = userOf(ownerName);
    const madeOp = userOf(opName);
    const madeOp2 = userOf(op2Name);
    const held = make(ownerName, alice, {
      purpose: 'ops ' + stamp,
      operators: [ownerName, opName]
    });
    const heldId = held.agent && held.agent.id;
    const ownerActor = { name: ownerName, kind: 'person' };
    const byOwner = move(heldId, 'update', {
      sponsor: bob, operators: [ownerName, opName, op2Name]
    }, ownerActor);
    const opActor = { name: opName, kind: 'person' };
    const opSponsor = move(heldId, 'update', { sponsor: alice }, opActor);
    const opOwner = move(heldId, 'update', { owner: bob }, opActor);
    const opOps = move(heldId, 'update', {
      operators: [opName]
    }, opActor);
    const adminOp = move(heldId, 'update', { sponsor: alice }, {
      name: opName, kind: 'person', administrator: true
    });
    expect(t, opSponsor, 'STS-AGENT-0064', OPERATOR,
      '13e. an operator cannot change the sponsor');
    expect(t, opOwner, 'STS-AGENT-0064', OPERATOR,
      '13e. an operator cannot change the owner');
    expect(t, opOps, 'STS-AGENT-0064', OPERATOR,
      '13e. an operator cannot change the operators');
    t.check(madeOwner && madeOwner.ok !== false &&
      madeOp && madeOp.ok !== false &&
      madeOp2 && madeOp2.ok !== false &&
      held.ok === true && byOwner.ok === true &&
      String(byOwner.agent.sponsor).indexOf(bob) >= 0 &&
      byOwner.agent.operators.indexOf(personDn(op2Name)) >= 0 &&
      adminOp.ok === true &&
      String(adminOp.agent.sponsor).indexOf(alice) >= 0,
      '13e. the owner, and an administrator who is an operator, ' +
        'change the sponsor',
      JSON.stringify({ byOwner: byOwner, adminOp: adminOp }));

    const lockName = 'agt-lock-' + stamp;
    const madeLock = userOf(lockName);
    const locked = make(lockName, lockName, {
      purpose: 'lock ' + stamp });
    const lockedId = locked.agent.id;
    move(lockedId, 'activate');
    const otherLocked = make(lockName, lockName, {
      purpose: 'lock-revoke ' + stamp });
    const accounts = require('../common/account_state');
    const off = accounts.setDisabled(lockName, true, {
      actor: 'the-admin' });
    const expireLocked = move(lockedId, 'expire');
    const restrictLocked = move(lockedId, 'restrict');
    const suspendLocked = move(lockedId, 'suspend');
    const replaceLocked = move(lockedId, 'update', { owner: alice });
    const replaced = reassignEvent(lockedId);
    const revokeLocked = move(otherLocked.agent.id, 'revoke');
    expect(t, expireLocked, 'STS-AGENT-0063', NOT_ACTIVE_OWNER,
      '13f. a disabled owner still blocks expire');
    expect(t, restrictLocked, 'STS-AGENT-0063', NOT_ACTIVE_OWNER,
      '13f. a disabled owner still blocks restrict');
    t.check(madeLock && madeLock.ok !== false && off && off.ok === true &&
      suspendLocked.ok === true &&
      suspendLocked.agent.lifecycle === 'suspended' &&
      replaceLocked.ok === true &&
      String(replaceLocked.agent.owner) === aliceDn &&
      replaced && replaced.from === personDn(lockName) &&
      replaced.to === aliceDn &&
      revokeLocked.ok === true &&
      revokeLocked.agent.lifecycle === 'revoked',
      '13f. a disabled owner does not block suspend, revoke, or ' +
        'reassignment',
      JSON.stringify({ suspend: suspendLocked.agent &&
        suspendLocked.agent.lifecycle,
        replace: replaceLocked.agent && replaceLocked.agent.owner,
        revoke: revokeLocked.agent && revokeLocked.agent.lifecycle }));

    const goneName = 'agt-gone-' + stamp;
    const madeGone = userOf(goneName);
    const goneDn = personDn(goneName);
    const goneOne = make(goneName, goneName, {
      purpose: 'gone-end ' + stamp });
    const goneTwo = make(goneName, goneName, {
      purpose: 'gone-own ' + stamp });
    const removed = ldap.deletePerson(goneDn, { door: 'the test' });
    const goneEnded = move(goneOne.agent.id, 'terminate');
    const goneMoved = move(goneTwo.agent.id, 'update', { owner: alice });
    const goneEvent = reassignEvent(goneTwo.agent.id);
    t.check(madeGone && madeGone.ok !== false &&
      removed && removed.ok === true &&
      goneEnded.ok === true &&
      goneEnded.agent.lifecycle === 'terminated' &&
      goneMoved.ok === true &&
      String(goneMoved.agent.owner) === aliceDn &&
      goneEvent && goneEvent.from === goneDn && goneEvent.to === aliceDn,
      '13g. a deleted owner does not block terminate or reassignment',
      JSON.stringify({ removed: removed, ended: goneEnded.agent &&
        goneEnded.agent.lifecycle, moved: goneMoved.agent &&
        goneMoved.agent.owner }));

    const parent = make(alice, alice, { purpose: 'del-a ' + stamp });
    const child = make(alice, alice, { purpose: 'del-b ' + stamp });
    const parentId = parent.agent.id;
    const childId = child.agent.id;
    move(parentId, 'activate');
    move(childId, 'activate');
    const root = agents.delegate(grantBody(aliceDn, urnOf(parentId),
      aliceDn, { depth: 2, delegates: [urnOf(childId)] }));
    const rootId = root.relationship && root.relationship.id;
    const hop = agents.delegate(grantBody(urnOf(parentId), urnOf(childId),
      aliceDn, { parent: rootId, delegates: [] }));
    const hopId = hop.relationship && hop.relationship.id;
    const suspendedAgent = move(parentId, 'suspend');
    const rootSuspended = relationshipOf(rootId);
    const hopSuspended = relationshipOf(hopId);
    const resumedAgent = move(parentId, 'resume');
    const rootStayed = relationshipOf(rootId);
    const hopStayed = relationshipOf(hopId);
    const delegations = require('../common/agent_delegations');
    const explicit = delegations.resume(rootId);
    const rootBack = relationshipOf(rootId);
    t.check(parent.ok === true && child.ok === true &&
      root.ok === true && hop.ok === true &&
      suspendedAgent.ok === true && resumedAgent.ok === true &&
      rootSuspended && rootSuspended.status === 'suspended' &&
      hopSuspended && hopSuspended.status === 'suspended' &&
      rootStayed && rootStayed.status === 'suspended' &&
      hopStayed && hopStayed.status === 'suspended' &&
      explicit.ok === true && rootBack && rootBack.status === 'active' &&
      relationshipOf(hopId).status === 'suspended',
      '13h. suspending the agent stores the delegations suspended, ' +
        'and resuming the agent does not resume them',
      JSON.stringify({ root: root, hop: hop,
        after: rootStayed && rootStayed.status,
        child: hopStayed && hopStayed.status,
        explicit: explicit.ok }));

    const doomed = make(alice, alice, { purpose: 'del-c ' + stamp });
    const doomedId = doomed.agent.id;
    move(doomedId, 'activate');
    const doomedGrant = agents.delegate(grantBody(aliceDn, urnOf(doomedId),
      aliceDn, { depth: 1 }));
    const doomedRel = doomedGrant.relationship && doomedGrant.relationship.id;
    move(doomedId, 'suspend');
    const beforeRevoke = relationshipOf(doomedRel);
    const revokedAgent = move(doomedId, 'revoke');
    const afterRevoke = relationshipOf(doomedRel);
    t.check(doomedGrant.ok === true &&
      beforeRevoke && beforeRevoke.status === 'suspended' &&
      revokedAgent.ok === true &&
      afterRevoke && afterRevoke.status === 'revoked',
      '13i. revoke stores a suspended delegation as revoked',
      JSON.stringify({ before: beforeRevoke && beforeRevoke.status,
        after: afterRevoke && afterRevoke.status }));

    const limited = make(alice, alice, { purpose: 'limit ' + stamp });
    const other = make(alice, alice, { purpose: 'other-s ' + stamp });
    const limitedId = limited.agent.id;
    const otherId = other.agent.id;
    move(limitedId, 'activate');
    move(otherId, 'activate');
    const sessions = require('../common/agent_sessions');
    const liveGrant = agents.delegate(grantBody(aliceDn, urnOf(limitedId),
      aliceDn, { depth: 1 }));
    const liveRel = liveGrant.relationship && liveGrant.relationship.id;
    const otherGrant = agents.delegate(grantBody(aliceDn, urnOf(otherId),
      aliceDn, { depth: 1 }));
    const mine = sessions.open({
      agentId: limitedId, delegationId: liveRel,
      audience: 'https://payroll.example'
    });
    const theirs = sessions.open({
      agentId: otherId, delegationId: otherGrant.relationship.id,
      audience: 'https://payroll.example'
    });
    const beforeCount = relationships().length;
    const restricted = move(limitedId, 'restrict');
    const refused = agents.delegate(grantBody(urnOf(limitedId),
      urnOf(otherId), aliceDn, {}));
    const afterCount = relationships().length;
    const mineAfter = sessionOf(mine.session && mine.session.id);
    const theirsAfter = sessionOf(theirs.session && theirs.session.id);
    const stillActive = relationshipOf(liveRel);
    const forwarded = otherGrant;
    expect(t, refused, 'STS-AGENT-0160', CANNOT_DELEGATE,
      '13j. a restricted agent cannot delegate further');
    t.check(limited.ok === true && liveGrant.ok === true &&
      mine.ok === true && theirs.ok === true &&
      restricted.ok === true &&
      restricted.agent.lifecycle === 'restricted' &&
      mineAfter && mineAfter.live === false &&
      theirsAfter && theirsAfter.live === true &&
      stillActive && stillActive.status === 'active' &&
      afterCount === beforeCount &&
      forwarded.ok === true && forwarded.relationship &&
      forwarded.relationship.status === 'active',
      '13j. restrict ends that agent\'s sessions and leaves the ' +
        'delegation active',
      JSON.stringify({ mine: mineAfter, theirs: theirsAfter,
        grant: stillActive && stillActive.status,
        forwarded: forwarded.ok, refused: refused }));

    const sleepy = make(alice, alice, { purpose: 'sleep ' + stamp });
    const sleepyId = sleepy.agent.id;
    move(sleepyId, 'activate');
    const napGrant = agents.delegate(grantBody(aliceDn, urnOf(sleepyId),
      aliceDn, { depth: 1 }));
    const nap = sessions.open({
      agentId: sleepyId, delegationId: napGrant.relationship.id,
      audience: 'https://payroll.example'
    });
    move(sleepyId, 'suspend');
    const napAfter = sessionOf(nap.session && nap.session.id);
    t.check(nap.ok === true && napAfter && napAfter.live === false,
      '13k. suspend ends that agent\'s live session',
      JSON.stringify(napAfter));

    const sponsorName = 'agt-spon-' + stamp;
    const madeSponsor = userOf(sponsorName);
    const sponsorDn = personDn(sponsorName);
    const sponsored = make(alice, alice, {
      purpose: 'spon-a ' + stamp });
    const byDelegator = make(alice, alice, {
      purpose: 'spon-b ' + stamp });
    move(sponsored.agent.id, 'activate');
    move(byDelegator.agent.id, 'activate');
    const named = agents.delegate(grantBody(aliceDn, urnOf(sponsored.agent.id),
      sponsorDn, { depth: 1 }));
    const onlyDelegator = agents.delegate(grantBody(sponsorDn,
      urnOf(byDelegator.agent.id), aliceDn, { depth: 1 }));
    const namedId = named.relationship && named.relationship.id;
    const delegatorId = onlyDelegator.relationship &&
      onlyDelegator.relationship.id;
    const disabled = accounts.setDisabled(sponsorName, true, {
      actor: 'the-admin' });
    const namedOff = relationshipOf(namedId);
    const delegatorStayed = relationshipOf(delegatorId);
    const enabled = accounts.setDisabled(sponsorName, false, {
      actor: 'the-admin' });
    const namedStill = relationshipOf(namedId);
    t.check(madeSponsor && madeSponsor.ok !== false &&
      named.ok === true && onlyDelegator.ok === true &&
      disabled && disabled.ok === true &&
      namedOff && namedOff.status === 'suspended' &&
      delegatorStayed && delegatorStayed.status === 'active' &&
      enabled && enabled.ok === true &&
      namedStill && namedStill.status === 'suspended',
      '13l. disabling the sponsor suspends delegations that name ' +
        'them, and enabling resumes nothing',
      JSON.stringify({ named: namedOff && namedOff.status,
        delegator: delegatorStayed && delegatorStayed.status,
        after: namedStill && namedStill.status }));

    // One person is the sponsor (section 23), so a group and an application
    // are refused where a person would have been taken.
    const sponsorGroup = 'agt-gspon-' + stamp;
    const madeSponsorGroup = ldap.createGroup(sponsorGroup,
      { members: [] });
    const sponsorApp = 'agt-aspon-' + stamp;
    const madeSponsorApp = applications.createApplication({
      identifier: sponsorApp });
    const unsponsored = make(alice, alice, { purpose: 'gspon ' + stamp });
    move(unsponsored.agent.id, 'activate');
    t.check(madeSponsorGroup.ok === true && madeSponsorApp.ok === true,
      'precondition: a group and an application', '');
    [['13l2. a group', madeSponsorGroup.dn],
      ['13l3. an application', madeSponsorApp.application.dn]]
      .forEach(function (one) {
        expect(t, agents.delegate(grantBody(aliceDn,
          urnOf(unsponsored.agent.id), one[1], { depth: 1 })),
        'STS-AGENT-0702', NOT_SPONSORED,
        one[0] + ' does not sponsor a delegation');
      });

    const deletedName = 'agt-sdone-' + stamp;
    const madeDeleted = userOf(deletedName);
    const deletedDn = personDn(deletedName);
    const dropped = make(alice, alice, { purpose: 'sdrop ' + stamp });
    move(dropped.agent.id, 'activate');
    const droppedGrant = agents.delegate(grantBody(aliceDn,
      urnOf(dropped.agent.id), deletedDn, { depth: 1 }));
    const droppedId = droppedGrant.relationship &&
      droppedGrant.relationship.id;
    const deleted = ldap.deletePerson(deletedDn, { door: 'the test' });
    const droppedAfter = relationshipOf(droppedId);
    t.check(madeDeleted && madeDeleted.ok !== false &&
      droppedGrant.ok === true && deleted && deleted.ok === true &&
      droppedAfter && droppedAfter.status === 'suspended',
      '13m. deleting the sponsor suspends the delegation',
      JSON.stringify({ deleted: deleted,
        status: droppedAfter && droppedAfter.status }));

    const quietName = 'agt-uid-' + stamp;
    const madeQuiet = userOf(quietName);
    const quietDn = personDn(quietName);
    const quiet = make(alice, alice, { purpose: 'uid ' + stamp });
    move(quiet.agent.id, 'activate');
    const quietGrant = agents.delegate(grantBody(aliceDn,
      urnOf(quiet.agent.id), quietDn, { depth: 1 }));
    const quietId = quietGrant.relationship && quietGrant.relationship.id;
    const observer = require('../common/entry_observer');
    observer.entryChanged({
      kind: 'updated', dn: quietDn, username: quietName,
      before: { uid: [quietName], pwdAccountLockedTime: [] },
      after: { uid: [quietName + 'x'], pwdAccountLockedTime: [] }
    });
    const quietAfter = relationshipOf(quietId);
    t.check(madeQuiet && madeQuiet.ok !== false &&
      quietGrant.ok === true &&
      quietAfter && quietAfter.status === 'active',
      '13n. a uid change that does not lock the sponsor suspends nothing',
      JSON.stringify(quietAfter && quietAfter.status));

    const roleAgent = make(alice, alice, { purpose: 'role ' + stamp });
    move(roleAgent.agent.id, 'activate');
    const roleGrant = agents.delegate(grantBody(aliceDn,
      urnOf(roleAgent.agent.id), aliceDn, { depth: 1 }));
    const roleId = roleGrant.relationship && roleGrant.relationship.id;
    const beforeRole = relationshipOf(roleId);
    const group = 'agt-role-' + stamp;
    const madeGroup = ldap.createGroup(group, { members: [] });
    const added = ldap.addGroupMember(group, alice);
    const afterRole = relationshipOf(roleId);
    t.check(roleGrant.ok === true && madeGroup && madeGroup.ok === true &&
      added && added.ok === true && beforeRole && afterRole &&
      afterRole.status === 'active' &&
      JSON.stringify(afterRole.scopes) ===
        JSON.stringify(beforeRole.scopes) &&
      JSON.stringify(afterRole.audiences) ===
        JSON.stringify(beforeRole.audiences) &&
      JSON.stringify(afterRole.resources) ===
        JSON.stringify(beforeRole.resources),
      '13o. adding the owner to a group leaves the delegation',
      JSON.stringify({ before: beforeRole, after: afterRole,
        added: added }));

    const uuidClient = 'agt-uuid-' + stamp;
    const uuidNext = 'agt-uuid2-' + stamp;
    const madeUuid = applications.createApplication({
      identifier: uuidClient });
    const madeUuidNext = applications.createApplication({
      identifier: uuidNext });
    const uuidAgent = make(alice, alice, { purpose: 'uuid ' + stamp });
    const uuidId = uuidAgent.agent.id;
    const uuidBefore = entryUuid(uuidId);
    move(uuidId, 'activate');
    const issued = move(uuidId, 'issueCredential', {
      kind: 'oauth-client', ref: uuidClient
    });
    const issuedCred = credByRef(issued.agent, uuidClient);
    const rotated = move(uuidId, 'rotateCredential', {
      credential: issuedCred && issuedCred.id, ref: uuidNext
    });
    const rotatedCred = credByRef(rotated.agent, uuidNext);
    const heldOff = move(uuidId, 'suspendCredential', {
      credential: rotatedCred && rotatedCred.id
    });
    const heldGone = move(uuidId, 'revokeCredential', {
      credential: rotatedCred && rotatedCred.id
    });
    const uuidAfter = entryUuid(uuidId);
    t.check(madeUuid.ok === true && madeUuidNext.ok === true &&
      uuidBefore && uuidAfter === uuidBefore &&
      issued.ok === true && rotated.ok === true &&
      heldOff.ok === true && heldGone.ok === true &&
      entryUuid(uuidId) === uuidBefore,
      '13p. issue, rotate, suspend and revoke keep the entryUUID',
      JSON.stringify({ before: uuidBefore, after: uuidAfter }));

    const idle = 'agt-idle-' + stamp;
    const live = 'agt-live-' + stamp;
    const madeIdle = applications.createApplication({ identifier: idle });
    const madeLive = applications.createApplication({ identifier: live });
    const clientAgent = make(alice, alice, {
      purpose: 'client ' + stamp });
    const clientId = clientAgent.agent.id;
    const idleIssued = move(clientId, 'issueCredential', {
      kind: 'oauth-client', ref: idle
    });
    const idleCred = credByRef(idleIssued.agent, idle);
    const idleDraft = agents.oauthClientBlock(idle);
    move(clientId, 'activate');
    const idleBlocked = agents.oauthClientBlock(idle);
    const idleOn = move(clientId, 'activateCredential', {
      credential: idleCred && idleCred.id
    });
    const idleOpen = agents.oauthClientBlock(idle);
    expect(t, idleBlocked, 'STS-AGENT-0351',
      'That OAuth client credential has not been activated.',
      '13q. a credential nobody activated is refused');
    t.check(codeOf(idleDraft) === 'STS-AGENT-0351' &&
      idleOn.ok === true,
      '13q. a client of an agent that is not active is refused',
      JSON.stringify({ draft: idleDraft, on: idleOn }));
    const liveIssued = move(clientId, 'issueCredential', {
      kind: 'oauth-client', ref: live
    });
    const liveCred = credByRef(liveIssued.agent, live);
    const liveOpen = agents.oauthClientBlock(live);
    const liveHeld = move(clientId, 'suspendCredential', {
      credential: liveCred && liveCred.id
    });
    const liveBlocked = agents.oauthClientBlock(live);
    const liveRevoked = move(clientId, 'revokeCredential', {
      credential: liveCred && liveCred.id
    });
    const revokedBlocked = agents.oauthClientBlock(live);
    const liveAgain = move(clientId, 'issueCredential', {
      kind: 'oauth-client', ref: live
    });
    const liveRows = (liveAgain.agent && liveAgain.agent.credentials || [])
      .filter(function (row) {
        return row.ref === live;
      });
    const reopened = agents.oauthClientBlock(live);
    const unknown = agents.oauthClientBlock('missing-' + stamp);
    expect(t, liveBlocked, 'STS-AGENT-0161', CLIENT_BLOCKED,
      '13q. a suspended OAuth client credential is refused');
    expect(t, revokedBlocked, 'STS-AGENT-0161', CLIENT_BLOCKED,
      '13q. a credential that is only revoked is refused');
    t.check(madeIdle.ok === true && madeLive.ok === true &&
      idleIssued.ok === true &&
      credByRef(idleIssued.agent, idle).status === 'inactive' &&
      idleOpen === null && liveIssued.ok === true && liveOpen === null &&
      liveHeld.ok === true && liveRevoked.ok === true &&
      liveAgain.ok === true && reopened === null && unknown === null &&
      liveRows.length === 2,
      '13q. an active row is not refused, and the ' +
        'revoked row stays',
      JSON.stringify({ idle: idleOpen, live: liveOpen,
        again: reopened, rows: liveRows }));

    const digestAgent = make(alice, alice, {
      purpose: 'digest ' + stamp });
    const digestId = digestAgent.agent.id;
    move(digestId, 'activate');
    const workload = move(digestId, 'issueCredential', {
      kind: 'spiffe', ref: 'spiffe://example.test/digest/' + stamp
    });
    const workloadCred = credByRef(workload.agent,
      'spiffe://example.test/digest/' + stamp);
    const planted = nodeCrypto.createHash('sha256')
      .update('planted-' + stamp).digest('hex');
    const claims = require('../cluster/cluster_claims');
    const realm = require('../common/realms').currentId();
    const spent = await claims.claim({
      scope: 'agent-attestation', value: planted, ttlMs: 60000,
      realm: realm
    });
    const replayed = await agents.recordDigest({
      agent: digestId, credential: workloadCred && workloadCred.id,
      digest: planted, expiresAt: FUTURE
    });
    const empty = agents.list({ agent: digestId });
    const missingExpiry = await agents.recordDigest({
      agent: digestId, credential: workloadCred && workloadCred.id,
      digest: nodeCrypto.createHash('sha256')
        .update('missing-' + stamp).digest('hex')
    });
    const garbageExpiry = await agents.recordDigest({
      agent: digestId, credential: workloadCred && workloadCred.id,
      digest: nodeCrypto.createHash('sha256')
        .update('garbage-' + stamp).digest('hex'),
      expiresAt: 'tomorrow'
    });
    const badDigest = await agents.recordDigest({
      agent: digestId, credential: workloadCred && workloadCred.id,
      digest: 'zzzz', expiresAt: FUTURE
    });
    const revokedWorkload = move(digestId, 'revokeCredential', {
      credential: workloadCred && workloadCred.id
    });
    const afterRevokeDigest = await agents.recordDigest({
      agent: digestId, credential: workloadCred && workloadCred.id,
      digest: nodeCrypto.createHash('sha256')
        .update('revoked-' + stamp).digest('hex'),
      expiresAt: FUTURE
    });
    const stillEmpty = agents.list({ agent: digestId });
    expect(t, replayed, 'STS-AGENT-0012', REPLAY,
      '13r. a digest already spent is refused and not stored');
    expect(t, missingExpiry, 'STS-AGENT-0014', BAD_ATT_EXP,
      '13r. a missing attestation expiry is refused');
    expect(t, garbageExpiry, 'STS-AGENT-0014', BAD_ATT_EXP,
      '13r. a garbage attestation expiry is refused');
    expect(t, badDigest, 'STS-AGENT-0009', BAD_ATT,
      '13r. a digest that is not hex is rejected');
    expect(t, afterRevokeDigest, 'STS-AGENT-0015', CRED_ACT,
      '13r. a revoked SPIFFE credential cannot attest');
    t.check(digestAgent.ok === true && workload.ok === true &&
      spent && spent.ok === true &&
      empty.agent.attestations.length === 0 &&
      revokedWorkload.ok === true &&
      stillEmpty.agent.attestations.length === 0,
      '13r. none of those refusals stored a digest',
      JSON.stringify({ spent: spent, empty: empty.agent &&
        empty.agent.attestations, still: stillEmpty.agent &&
        stillEmpty.agent.attestations }));

    const routes = agentsApi.ROUTES;
    const post = routes.filter(function (row) {
      return row.method === 'POST';
    })[0];
    const ownerRes = response();
    ownerRes.locals.apiCaller = {
      name: ownerName, kind: 'person', scopes: ['owner:write']
    };
    await posted(post, 'update', {
      id: heldId, sponsor: bob
    }, ownerRes);
    const ownerJson = JSON.parse(ownerRes.body);
    const opRes = response();
    opRes.locals.apiCaller = {
      name: opName, kind: 'person', scopes: ['owner:write']
    };
    await posted(post, 'update', {
      id: heldId, sponsor: alice
    }, opRes);
    const opJson = JSON.parse(opRes.body);
    const stranger = response();
    stranger.locals.apiCaller = {
      name: 'reader', kind: 'person', scopes: ['owner:write']
    };
    await posted(post, 'update', {
      id: heldId, sponsor: bob
    }, stranger);
    const createRes = response();
    createRes.locals.apiCaller = {
      name: ownerName, kind: 'person', scopes: ['owner:write']
    };
    await posted(post, 'create', {
      owner: ownerName, sponsor: alice, purpose: 'door ' + stamp
    }, createRes);
    const writeRes = response();
    writeRes.locals.apiCaller = {
      name: opName, kind: 'person', scopes: ['admin:write']
    };
    await posted(post, 'update', {
      id: heldId, sponsor: bob
    }, writeRes);
    const writeJson = JSON.parse(writeRes.body);
    t.check(ownerRes.statusCode === 200 && ownerJson.ok === true &&
      String(ownerJson.agent.sponsor).indexOf(bob) >= 0 &&
      ownerRes.body.indexOf('STS-') < 0 &&
      opRes.statusCode === 400 && codeOf(opRes) === 'STS-AGENT-0064' &&
      opJson.errors[0] === OPERATOR && opRes.body.indexOf('STS-') < 0 &&
      stranger.statusCode === 403 &&
      codeOf(stranger) === 'STS-AGENT-0071' &&
      createRes.statusCode === 403 &&
      codeOf(createRes) === 'STS-AGENT-0071' &&
      writeRes.statusCode === 200 && writeJson.ok === true &&
      String(writeJson.agent.sponsor).indexOf(bob) >= 0,
      '13s. the owner door admits the owner and refuses the operator',
      JSON.stringify({ owner: ownerRes.statusCode, op: opRes.body,
        stranger: stranger.statusCode, create: createRes.statusCode,
        write: writeRes.statusCode }));

    await attestationOption(t, alice, stamp);
  } catch (e) {
    log.debug('Caught in sections(): ' + ((e && e.message) || e));
    log.debug('Leaving sections().');
    throw e;
  }
  log.debug('Leaving sections().');
}

async function attestationOption(t, alice, stamp) {
  log.debug('Entering attestationOption().');
  const config = require('../common/config');
  const spiffe = 'spiffe://example.test/option/' + stamp;
  const made = make(alice, alice, { purpose: 'option ' + stamp });
  const id = made.agent && made.agent.id;
  move(id, 'activate');
  const issued = move(id, 'issueCredential', {
    kind: 'spiffe', ref: spiffe
  });
  const cred = credByRef(issued.agent, spiffe);
  const open = move('', 'resolveCredential', {
    kind: 'spiffe', ref: spiffe
  });
  t.check(made.ok === true && issued.ok === true && cred &&
    open.ok === true && open.message === USABLE && clean(open),
    '9aw. with the option off, a SPIFFE credential still resolves',
    JSON.stringify(open));
  try {
    const turned = config.setOverride('agents.requireAttestation',
      true);
    const blocked = move('', 'resolveCredential', {
      kind: 'spiffe', ref: spiffe
    });
    expect(t, blocked, 'STS-AGENT-0015', NO_DIGEST,
      '9ax. with the option on and no digest, resolve is refused');
    const attested = await move(id, 'attestWorkload', {
      credential: cred && cred.id,
      attestation: 'option-' + stamp,
      expiresAt: FUTURE
    });
    const after = move('', 'resolveCredential', {
      kind: 'spiffe', ref: spiffe
    });
    t.check(turned && turned.ok === true &&
      attested && attested.ok === true &&
      after.ok === true && after.message === USABLE &&
      JSON.stringify(after).indexOf(NO_DIGEST) < 0 &&
      clean(after),
      '9ay. a current attestWorkload digest is not that refusal',
      JSON.stringify({ attested: attested && attested.ok,
        after: after }));
  } finally {
    config.clearOverride('agents.requireAttestation');
  }
  let index = -1;
  config.SETTINGS.forEach(function (row, at) {
    if (row && row.key === 'agents.requireAttestation') {
      index = at;
    }
  });
  const saved = index >= 0 ? config.SETTINGS[index] : null;
  let missing = null;
  try {
    if (saved) {
      config.SETTINGS.splice(index, 1);
    }
    missing = move('', 'resolveCredential', {
      kind: 'spiffe', ref: spiffe
    });
  } finally {
    if (saved) {
      config.SETTINGS.splice(index, 0, saved);
    }
  }
  expect(t, missing, 'STS-CORE-0004', OPTION_UNREAD,
    '9az. a settings table with no such row refuses');
  const original = config.value;
  let thrown = null;
  let answered = null;
  config.value = function () {
    throw new Error('config unread');
  };
  try {
    answered = move('', 'resolveCredential', {
      kind: 'spiffe', ref: spiffe
    });
  } catch (e) {
    log.debug('Caught in attestationOption(): ' +
      ((e && e.message) || e));
    thrown = e;
  } finally {
    config.value = original;
  }
  const usable = !!(answered && answered.ok === true &&
    answered.message === USABLE);
  const flagged = !!(answered && answered.usable === true);
  t.check((thrown !== null ||
      (answered && answered.ok === false)) &&
    usable === false && flagged === false,
    '9ba. a thrown read is not a usable credential',
    JSON.stringify({ thrown: thrown && thrown.message,
      answered: answered }));
  log.debug('Leaving attestationOption().');
}

function saw(seen, type, subject, realm) {
  log.debug('Entering saw().');
  let found = null;
  seen.forEach(function (event) {
    if (event && event.type === type && event.subject === subject &&
        event.realm === realm && typeof event.id === 'number') {
      found = event;
    }
  });
  log.debug('Leaving saw().');
  return found;
}

function counted(seen, type, subject) {
  log.debug('Entering counted().');
  let n = 0;
  seen.forEach(function (event) {
    if (event && event.type === type && event.subject === subject) {
      n += 1;
    }
  });
  log.debug('Leaving counted().');
  return n;
}

function compromised(seen) {
  log.debug('Entering compromised().');
  let found = false;
  seen.forEach(function (event) {
    if (event && event.type === 'runtime-compromise') {
      found = true;
    }
  });
  log.debug('Leaving compromised().');
  return found;
}

function hand(signals) {
  log.debug('Entering hand().');
  const sent = signals.transmit();
  log.debug('Leaving hand().');
  return sent;
}

function signalsOf(t, alice, stamp) {
  log.debug('Entering signalsOf().');
  t.log.info('=== 14. signals ===');
  const signals = require('../ssf/agent_signals');
  const realms = require('../common/realms');
  const seen = [];
  const previous = signals.sender;
  signals.sender = function (event) {
    seen.push(event);
  };
  const realm = String(realms.currentId() || '');
  const aliceDn = personDn(alice);
  try {
    const drained = hand(signals);
    seen.length = 0;
    t.check(drained && drained.ok === true && realm !== '',
      '14. the sender is attached and the realm has a name',
      JSON.stringify({ drained: drained, realm: realm }));

    const made = make(alice, alice, { purpose: 'sig ' + stamp });
    const id = made.agent && made.agent.id;
    const active = move(id, 'activate');
    const refusedIssue = move(id, 'issueCredential', {
      kind: 'certificate', ref: 'not-a-reference'
    });
    const none = hand(signals);
    t.check(made.ok === true && active.ok === true &&
      refusedIssue.ok === false && none && none.ok === true &&
      seen.length === 0,
      '14a. a refused credential and a lifecycle act queue nothing',
      JSON.stringify({ issue: refusedIssue, seen: seen }));

    const issued = move(id, 'issueCredential', {
      kind: 'certificate', ref: fingerprint('sig-iss-' + stamp)
    });
    const issuedHand = hand(signals);
    const issuedEvent = saw(seen, 'credential-issued', id, realm);
    t.check(issued.ok === true && issuedHand && issuedHand.ok === true &&
      issuedEvent && issuedEvent.suspendAgent === undefined &&
      counted(seen, 'credential-issued', id) === 1,
      '14b. issuing a credential queues credential-issued',
      JSON.stringify(seen));

    const rotated = move(id, 'rotateCredential', {
      credential: issued.message && issued.message.split(' ')[2],
      ref: fingerprint('sig-rot-' + stamp)
    });
    hand(signals);
    t.check(rotated.ok === true &&
      saw(seen, 'credential-rotated', id, realm) &&
      counted(seen, 'credential-issued', id) === 1 &&
      counted(seen, 'credential-rotated', id) === 1,
      '14c. rotating a credential queues credential-rotated',
      JSON.stringify(seen));

    const granted = agents.delegate(grantBody(aliceDn, urnOf(id),
      aliceDn, { depth: 1 }));
    const relId = granted.relationship && granted.relationship.id;
    hand(signals);
    t.check(granted.ok === true &&
      saw(seen, 'delegation-created', relId, realm) &&
      counted(seen, 'delegation-created', relId) === 1,
      '14d. granting a delegation queues delegation-created',
      JSON.stringify({ granted: granted.ok, seen: seen }));

    const other = make(alice, alice, { purpose: 'sig-r ' + stamp });
    const otherId = other.agent && other.agent.id;
    move(otherId, 'activate');
    move(otherId, 'restrict');
    const beforeRestrict = seen.length;
    const blocked = agents.delegate(grantBody(urnOf(otherId), urnOf(id),
      aliceDn, {}));
    hand(signals);
    expect(t, blocked, 'STS-AGENT-0160', CANNOT_DELEGATE,
      '14e. a restricted agent queues no delegation');
    t.check(seen.length === beforeRestrict,
      '14e. that refusal adds no event',
      JSON.stringify(seen.slice(beforeRestrict)));

    const suspended = move(id, 'suspend');
    hand(signals);
    t.check(suspended.ok === true &&
      suspended.agent.lifecycle === 'suspended' &&
      saw(seen, 'delegation-suspended', relId, realm) &&
      counted(seen, 'delegation-suspended', relId) === 1 &&
      counted(seen, 'credential-rotated', id) === 1,
      '14f. suspending the agent queues delegation-suspended',
      JSON.stringify(seen));

    const revoked = move(id, 'revoke');
    hand(signals);
    t.check(revoked.ok === true &&
      revoked.agent.lifecycle === 'revoked' &&
      saw(seen, 'delegation-revoked', relId, realm) &&
      counted(seen, 'delegation-revoked', relId) === 1 &&
      compromised(seen) === false,
      '14g. revoking the agent queues delegation-revoked',
      JSON.stringify(seen));

    const sponsorName = 'agt-sig-s-' + stamp;
    const madeSponsor = userOf(sponsorName);
    const sponsorDn = personDn(sponsorName);
    const sponsored = make(alice, alice, {
      purpose: 'sig-spon ' + stamp });
    const sponsoredId = sponsored.agent && sponsored.agent.id;
    move(sponsoredId, 'activate');
    const named = agents.delegate(grantBody(aliceDn, urnOf(sponsoredId),
      sponsorDn, { depth: 1 }));
    const namedId = named.relationship && named.relationship.id;
    hand(signals);
    const accounts = require('../common/account_state');
    const beforeLock = counted(seen, 'delegation-suspended', namedId);
    const disabled = accounts.setDisabled(sponsorName, true, {
      actor: 'the-admin' });
    hand(signals);
    const enabled = accounts.setDisabled(sponsorName, false, {
      actor: 'the-admin' });
    hand(signals);
    t.check(madeSponsor && madeSponsor.ok !== false &&
      named.ok === true && disabled && disabled.ok === true &&
      enabled && enabled.ok === true &&
      saw(seen, 'delegation-created', namedId, realm) &&
      beforeLock === 0 &&
      counted(seen, 'delegation-suspended', namedId) === 1,
      '14h. disabling the sponsor queues delegation-suspended once',
      JSON.stringify(seen));

    const thrownAgent = make(alice, alice, {
      purpose: 'sig-throw ' + stamp });
    const thrownId = thrownAgent.agent && thrownAgent.agent.id;
    const original = signals.emit;
    signals.emit = function () {
      throw new Error('signal down');
    };
    let thrown = null;
    try {
      thrown = move(thrownId, 'issueCredential', {
        kind: 'certificate', ref: fingerprint('sig-throw-' + stamp)
      });
    } finally {
      signals.emit = original;
    }
    t.check(thrownAgent.ok === true && thrown && thrown.ok === true &&
      thrown.agent && thrown.agent.credentials.length === 1,
      '14i. a thrown emit does not fail the act',
      JSON.stringify(thrown));

    const loopAgent = make(alice, alice, { purpose: 'sig-loop ' + stamp });
    const loopId = loopAgent.agent && loopAgent.agent.id;
    move(loopId, 'activate');
    const loopGrant = agents.delegate(grantBody(aliceDn, urnOf(loopId),
      aliceDn, { depth: 1 }));
    let calls = 0;
    const asked = [];
    signals.emit = function (body) {
      calls += 1;
      asked.push(body && body.type);
      if (calls > 3) {
        throw new Error('signal loop');
      }
      return {
        ok: true,
        id: calls,
        type: body && body.type,
        subject: body && body.subject,
        realm: body && body.realm,
        suspendAgent: true
      };
    };
    let looped = null;
    try {
      looped = move(loopId, 'suspend');
    } finally {
      signals.emit = original;
    }
    t.check(loopAgent.ok === true && loopGrant.ok === true &&
      looped && looped.ok === true &&
      looped.agent.lifecycle === 'suspended' &&
      calls === 1 && asked[0] === 'delegation-suspended',
      '14j. suspendAgent does not suspend the agent again',
      JSON.stringify({ calls: calls, asked: asked,
        lifecycle: looped && looped.agent &&
          looped.agent.lifecycle }));
  } finally {
    signals.sender = previous;
    log.debug('Leaving signalsOf().');
  }
}

function principals(t, alice, bob, stamp) {
  log.debug('Entering principals().');
  t.log.info('=== 12. a group and an application ===');
  const group = 'agt-group-' + stamp;
  const madeGroup = ldap.createGroup(group, { members: [] });
  const owned = make(group, alice, { purpose: 'group ' + stamp });
  const byGroup = agents.list({ owner: group, q: stamp });
  t.check(madeGroup && madeGroup.ok === true && owned.ok === true &&
    owned.agent && String(owned.agent.owner).indexOf(group) >= 0 &&
    String(owned.agent.sponsor).indexOf(alice) >= 0 &&
    byGroup.kind === 'list' && byGroup.matched >= 1 && clean(owned),
    '12a. a group can own an agent',
    JSON.stringify({ group: madeGroup, agent: owned.agent }));
  const app = 'agt-app-' + stamp;
  const madeApp = applications.createApplication({ identifier: app });
  const sponsored = make(alice, app, { purpose: 'app ' + stamp });
  t.check(madeApp.ok === true && sponsored.ok === true &&
    sponsored.agent &&
    String(sponsored.agent.sponsor).indexOf(app) >= 0 &&
    String(sponsored.agent.owner).indexOf(alice) >= 0 &&
    clean(sponsored),
    '12b. an application can sponsor an agent',
    JSON.stringify(sponsored.agent));
  const agentDn = 'cn=00000000-0000-4000-8000-000000000099,ou=agents,' +
    ldap.baseDn();
  expect(t, make(agentDn, group), 'STS-AGENT-0004', SELF,
    '12c. an agent distinguished name is refused before a group');
  expect(t, make(alice, agentDn), 'STS-AGENT-0004', SELF,
    '12c. an agent distinguished name is refused before an application');
  const replaced = move(owned.agent.id, 'update', { owner: app });
  t.check(replaced.ok === true && replaced.agent &&
    String(replaced.agent.owner).indexOf(app) >= 0,
    '12d. an application can replace a group owner',
    JSON.stringify(replaced.agent));
  log.debug('Leaving principals().');
}

function realmsOf(t, stamp) {
  log.debug('Entering realmsOf().');
  t.log.info('=== 12. two realms ===');
  const realms = require('../common/realms');
  const idA = ('za' + String(stamp)).replace(/[^a-z0-9]/g, '').slice(0, 31);
  const idB = ('zb' + String(stamp)).replace(/[^a-z0-9]/g, '').slice(0, 31);
  const madeA = realms.create({ id: idA, name: 'A ' + stamp,
    description: 'agents A' });
  const madeB = realms.create({ id: idB, name: 'B ' + stamp,
    description: 'agents B' });
  const who = ('agtr' + String(stamp)).replace(/[^a-z0-9]/g, '')
    .slice(0, 32);
  const display = 'Shared ' + stamp;
  let agentId = '';
  try {
    if (madeA.ok && madeB.ok) {
      realms.run(madeA.realm, function () {
        const user = ldap.createUser(who, { invent: false, attributes: {
          givenName: 'Realm', sn: 'A', mail: who + '@example.test',
          cn: 'Realm A' } });
        const made = make(who, who, { displayName: display,
          purpose: 'realm-a ' + stamp });
        agentId = made.agent && made.agent.id;
        const seen = agents.list({ agent: agentId });
        t.check(user && user.ok !== false && made.ok === true &&
          seen.kind === 'one' && seen.agent && seen.agent.id === agentId,
          '12e. realm A returns the agent it registered',
          JSON.stringify(made));
      });
      realms.run(madeB.realm, function () {
        const user = ldap.createUser(who, { invent: false, attributes: {
          givenName: 'Realm', sn: 'B', mail: who + '@example.test',
          cn: 'Realm B' } });
        const missing = agents.list({ agent: agentId });
        const listed = agents.list({ q: display });
        const rows = listed.agents || [];
        let hit = false;
        rows.forEach(function (row) {
          if (row.id === agentId) {
            hit = true;
          }
        });
        const other = make(who, who, { displayName: display,
          purpose: 'realm-b ' + stamp });
        const still = agents.list({ agent: agentId });
        t.check(user && user.ok !== false &&
          missing.kind === 'missing' && hit === false &&
          other.ok === true && other.agent &&
          other.agent.id !== agentId &&
          other.agent.displayName === display &&
          still.kind === 'missing',
          '12f. realm B does not return realm A\'s agent, and the same ' +
            'display name is a different id',
          JSON.stringify({ missing: missing.kind,
            other: other.agent && other.agent.id, hit: hit }));
      });
    } else {
      t.check(false, '12e. the two realms were created',
        JSON.stringify([madeA, madeB]));
    }
  } finally {
    if (madeA && madeA.ok) {
      realms.remove(idA);
    }
    if (madeB && madeB.ok) {
      realms.remove(idB);
    }
  }
  log.debug('Leaving realmsOf().');
}

function minted(scope, clientId) {
  log.debug('Entering minted().');
  const oauth2 = require('../oauth-oidc/oauth2');
  const token = oauth2.accessToken('https://agents.example', {
    client_id: clientId,
    sub: clientId,
    grant: 'client_credentials',
    scope: scope
  });
  log.debug('Leaving minted().');
  return String(token || '');
}

function posted(post, action, payload, res, headers) {
  log.debug('Entering posted().');
  const sent = Object.assign({
    'content-type': 'application/json'
  }, headers || {});
  const work = post.handler({
    params: { action: action },
    headers: sent,
    body: JSON.stringify(payload || {})
  }, res);
  log.debug('Leaving posted().');
  return work;
}

function scopeDoor(t, post) {
  log.debug('Entering scopeDoor().');
  const auditLog = require('../common/audit');
  const realms = require('../common/realms');
  const stamp = 'scope-' + nodeCrypto.randomBytes(3).toString('hex');
  const who = 'agt-scope-' + stamp;
  const made = ldap.createUser(who, { invent: false, attributes: {
    givenName: 'Scope', sn: 'Agent', mail: who + '@example.test',
    cn: 'Scope Agent' } });
  t.check(made && made.ok !== false,
    '7 precondition: the scope person exists', JSON.stringify(made));
  const weak = response();
  weak.locals.apiCaller = { name: 'reader', scopes: ['admin:read'] };
  const update = response();
  update.locals.apiCaller = { name: 'reader', scopes: ['admin:read'] };
  const life = response();
  life.locals.apiCaller = { name: 'reader', scopes: [] };
  const garbage = response();
  const readRes = response();
  const writeRes = response();
  const client = 'agt-door-client-' + stamp;
  const clientRes = response();
  clientRes.locals.apiCaller = {
    name: client, kind: 'application', sub: '', clientId: client,
    scopes: ['admin:write']
  };
  const boundRes = response();
  boundRes.locals.apiCaller = {
    name: client, kind: 'application', sub: '', clientId: client,
    scopes: ['admin:write']
  };
  const work = posted(post, 'create', { owner: who, sponsor: who,
    purpose: 'weak ' + stamp }, weak).then(function () {
    const json = JSON.parse(weak.body);
    const rows = auditLog.list().filter(function (row) {
      return row.errorCode === 'STS-AGENT-0071';
    });
    t.check(weak.statusCode === 403 && codeOf(weak) === 'STS-AGENT-0071' &&
      json.ok === false && json.errors && json.errors[0] === NEEDS_WRITE &&
      weak.body.indexOf('STS-') < 0 && rows.length >= 1 &&
      rows[0].outcome === 'refused' &&
      rows[0].summary === errorCodes.tag('STS-AGENT-0071') +
        NEEDS_WRITE &&
      rows[0].actor === 'reader',
      '7f. a token without admin:write is 403 and audited', weak.body);
    return posted(post, 'update', { id: 'missing-scope', purpose: 'no' },
      update);
  }).then(function () {
    const json = JSON.parse(update.body);
    t.check(update.statusCode === 403 &&
      codeOf(update) === 'STS-AGENT-0071' &&
      json.errors[0] === NEEDS_WRITE && update.body.indexOf('STS-') < 0,
      '7g. an update without admin:write is refused', update.body);
    return posted(post, 'suspend', { id: 'missing-scope' }, life);
  }).then(function () {
    const json = JSON.parse(life.body);
    t.check(life.statusCode === 403 && codeOf(life) === 'STS-AGENT-0071' &&
      json.errors[0] === NEEDS_WRITE && life.body.indexOf('STS-') < 0,
      '7h. a lifecycle act without admin:write is refused', life.body);
    return posted(post, 'create', { owner: who, sponsor: who,
      purpose: 'garbage ' + stamp }, garbage, {
      authorization: 'Bearer not-a-token'
    });
  }).then(function () {
    const json = JSON.parse(garbage.body);
    t.check(garbage.statusCode === 403 &&
      codeOf(garbage) === 'STS-AGENT-0071' &&
      json.errors[0] === NEEDS_WRITE && garbage.body.indexOf('STS-') < 0,
      '7i. a token that does not verify is refused', garbage.body);
    const read = minted('admin:read', 'sts-api-client');
    return posted(post, 'create', { owner: who, sponsor: who,
      purpose: 'read ' + stamp }, readRes, {
      authorization: 'Bearer ' + read
    });
  }).then(function () {
    const json = JSON.parse(readRes.body);
    t.check(readRes.statusCode === 403 &&
      codeOf(readRes) === 'STS-AGENT-0071' &&
      json.errors[0] === NEEDS_WRITE && readRes.body.indexOf('STS-') < 0,
      '7j. a verified token without admin:write is refused', readRes.body);
    const write = minted('admin:read admin:write', 'sts-api-client');
    return posted(post, 'create', { owner: who, sponsor: who,
      purpose: 'write ' + stamp }, writeRes, {
      authorization: 'Bearer ' + write
    });
  }).then(function () {
    const json = JSON.parse(writeRes.body);
    t.check(writeRes.statusCode === 200 && json.ok === true &&
      json.agent && json.agent.lifecycle === 'pending' &&
      writeRes.body.indexOf('STS-') < 0,
      '7k. a verified token with admin:write registers', writeRes.body);
    const madeApp = applications.createApplication({ identifier: client });
    t.check(madeApp.ok === true, '7l. precondition: the client exists',
      JSON.stringify(madeApp));
    return posted(post, 'create', { owner: who, sponsor: who,
      purpose: 'client ' + stamp }, clientRes);
  }).then(function () {
    const json = JSON.parse(clientRes.body);
    t.check(clientRes.statusCode === 200 && json.ok === true &&
      json.agent && json.agent.id,
      '7l. an unbound client id is not refused at the door',
      clientRes.body);
    const issuedFor = json.agent && json.agent.id;
    const stored = issuedFor ? agents.act('issueCredential', {
      id: issuedFor, kind: 'oauth-client', ref: client
    }, 'the-admin') : { ok: false };
    t.check(stored.ok === true, '7l. the client id was stored',
      JSON.stringify(stored));
    return posted(post, 'create', { owner: who, sponsor: who,
      purpose: 'bound ' + stamp }, boundRes);
  }).then(function () {
    const json = JSON.parse(boundRes.body);
    t.check(boundRes.statusCode === 400 &&
      codeOf(boundRes) === 'STS-AGENT-0004' &&
      json.errors[0] === NOT_ADMIN && boundRes.body.indexOf('STS-') < 0,
      '7l. the stored client id does not administer the register',
      boundRes.body);
    return crossRealmToken(t, post, realms, who);
  }).then(function () {
    log.debug('Leaving scopeDoor().');
  });
  log.debug('Leaving scopeDoor(). Pending.');
  return work;
}

function crossRealmToken(t, post, realms, who) {
  log.debug('Entering crossRealmToken().');
  const id = ('zc' + nodeCrypto.randomBytes(4).toString('hex')).slice(0, 31);
  const made = realms.create({ id: id, name: id,
    description: 'agent token' });
  if (!made.ok) {
    t.check(false, '7m. a realm for the default-realm token',
      JSON.stringify(made));
    log.debug('Leaving crossRealmToken(). Not created.');
    return Promise.resolve();
  }
  const write = minted('admin:write', 'sts-api-client');
  const res = response();
  const ran = realms.run(made.realm, function () {
    return posted(post, 'create', {
      owner: who, sponsor: who, purpose: 'cross-realm'
    }, res, { authorization: 'Bearer ' + write });
  });
  return Promise.resolve(ran).then(function () {
    const json = JSON.parse(res.body);
    t.check(res.statusCode === 400 && codeOf(res) === 'STS-AGENT-0001' &&
      json.errors[0] === NOT_OWNER && res.body.indexOf('STS-') < 0,
      '7m. a default-realm token with admin:write is accepted in ' +
        'another realm', res.body);
    realms.remove(id);
    log.debug('Leaving crossRealmToken().');
  }, function (e) {
    realms.remove(id);
    log.debug('Caught in crossRealmToken(): ' + ((e && e.message) || e));
    log.debug('Leaving crossRealmToken(). Failed.');
    throw e;
  });
}

function bodyThen(t) {
  log.debug('Entering bodyThen().');
  const routes = agentsApi.ROUTES;
  const get = routes.filter(function (row) {
    return row.method === 'GET';
  })[0];
  const post = routes.filter(function (row) {
    return row.method === 'POST';
  })[0];
  const unknown = response();
  const missingOwner = response();
  const created = response();
  const gone = response();
  const list = response();
  const work = post.handler({
    params: { action: 'nope' },
    headers: { 'content-type': 'application/json' },
    body: '{}'
  }, unknown).then(function () {
    const json = JSON.parse(unknown.body);
    const names = agents.ACTIONS.join(', ');
    t.check(unknown.statusCode === 400 && codeOf(unknown) ===
      'STS-AGENT-0003' && json.ok === false &&
      json.errors[0] === 'Unknown action "nope". The actions are: ' +
        names + '.' && unknown.body.indexOf('STS-') < 0,
      '7a. an unknown action names the acts and carries no code',
      unknown.body);
    return post.handler({
      params: { action: 'create' },
      headers: { 'content-type': 'application/json' },
      body: '{}'
    }, missingOwner);
  }).then(function () {
    const json = JSON.parse(missingOwner.body);
    t.check(missingOwner.statusCode === 400 &&
      codeOf(missingOwner) === 'STS-AGENT-0001' &&
      json.errors[0] === NAME_OWNER &&
      missingOwner.body.indexOf('STS-') < 0,
      '7b. a create with no owner is 400 and carries no code',
      missingOwner.body);
    const stamp = 'door-' + nodeCrypto.randomBytes(3).toString('hex');
    const who = 'agt-door-' + stamp;
    ldap.createUser(who, { invent: false, attributes: {
      givenName: 'Door', sn: 'Agent', mail: who + '@example.test',
      cn: 'Door Agent' } });
    return post.handler({
      params: { action: 'create' },
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ owner: who, sponsor: who,
        purpose: 'door ' + stamp })
    }, created);
  }).then(function () {
    const json = JSON.parse(created.body);
    t.check(created.statusCode === 200 && json.ok === true &&
      json.agent && json.agent.lifecycle === 'pending' &&
      Array.isArray(json.agent.capabilities) &&
      json.agent.capabilities.length === 0 &&
      created.body.indexOf('STS-') < 0,
      '7c. the door registers a pending agent', created.body);
    return get.handler({ query: { agent: 'missing-door' },
      headers: {} }, gone);
  }).then(function () {
    const json = JSON.parse(gone.body);
    t.check(gone.statusCode === 404 && codeOf(gone) === 'STS-AGENT-0005' &&
      json.found === false && json.agent === null &&
      gone.body.indexOf('STS-') < 0 && json.kind === undefined,
      '7d. one missing agent is 404 and carries no code', gone.body);
    return get.handler({ query: {}, headers: {} }, list);
  }).then(function () {
    const json = JSON.parse(list.body);
    t.check(list.statusCode === 200 && Array.isArray(json.agents) &&
      json.kind === undefined && list.body.indexOf('STS-') < 0,
      '7e. the list is 200 and does not send its internal kind',
      list.body.slice(0, 400));
    return scopeDoor(t, post);
  }).then(function () {
    log.debug('Leaving bodyThen().');
  });
  log.debug('Leaving bodyThen(). Pending.');
  return work;
}

function drawn(t) {
  log.debug('Entering drawn().');
  const ctx = WebKit.context({}, true);
  const html = AgentsPage.render({
    total: 1, matched: 1, perPage: 50, page: 1, pages: 1,
    filter: { q: '', lifecycle: '', owner: '' },
    agents: [{ id: 'a<b>', displayName: 'N', purpose: 'P',
      owner: 'uid=a', sponsor: 'uid=a', lifecycle: 'pending',
      effectiveLifecycle: 'pending', expiresAt: null }],
    agentsPaging: { page: 1, pages: 1, perPage: 50, firstRow: 1,
      lastRow: 1, total: 1, param: 'page', noun: 'agents' }
  }, ctx);
  const detail = AgentsPage.render({ found: true, agent: {
    id: 'a<b>', displayName: 'N', purpose: 'P', owner: 'uid=a',
    sponsor: 'uid=a', lifecycle: 'pending',
    effectiveLifecycle: 'pending', expiresAt: null,
    description: null, createdBy: 'admin', createdAt: '20261219000000Z',
    lifecycleChange: null
  } }, ctx);
  const missing = AgentsPage.render({ found: false, agent: null,
    errors: [NO_AGENT] }, ctx);
  const notFound = missing.indexOf(NO_AGENT) >= 0 ||
    missing.indexOf('consoleAgents.notFound') >= 0;
  t.check(html.indexOf('a&lt;b&gt;') >= 0 &&
    html.indexOf('method="get"') >= 0 &&
    html.indexOf('value="create"') >= 0 &&
    detail.indexOf('value="activate"') >= 0 &&
    detail.indexOf('value="terminate"') >= 0 &&
    detail.indexOf('value="issueCredential"') >= 0 &&
    (detail.indexOf('No credentials on this agent.') >= 0 ||
      detail.indexOf('consoleAgents.noCredentials') >= 0) &&
    detail.indexOf('/admin/agents?agent=') < 0 &&
    notFound,
    '8. the page escapes an id and posts its acts',
    html.slice(0, 200) + ' | ' + missing.slice(0, 200));
  log.debug('Leaving drawn().');
}

module.exports = {
  name: 'agents',
  describe: 'The agent register (#3028): the entry, the owner and the ' +
    'sponsor, the lifecycle, credential references, workload ' +
    'attestation digests, the management API door, and the signals ' +
    'a stored act queues',
  run: run
};
