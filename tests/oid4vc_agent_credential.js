// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: oid4vc_agent_credential.js
//
// ===========================================================================
// OID4VC AGENT AND DELEGATION CREDENTIALS (#3028, section 20), in
// process, against the issuer. A credential confers no authority.
//
// The caller is that agent, its stored owner, or an administrator.
// A client id, a urn:sts:client name, a bare username and an
// application are not resolved to the agent. Presentation re-reads
// live(delegator, delegate). A human credential does not.
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const nodeCrypto = require('crypto');
const ldap = require('../ldap/ldap_server');
const applications = require('../common/applications');
const agents = require('../common/agents');
const delegations = require('../common/agent_delegations');
const errorCodes = require('../common/error_codes');
const issuer = require('../oid4vc/vc_issuer');

const log = require('bunyan').createLogger({
  name: 'oid4vc_agent_credential',
  level: process.env.LOG_LEVEL || 'info'
});

const TYPES = ['AgentCredential', 'DelegationCredential'];
const NAME = 'Name the delegator, the delegate, and the sponsor.';
const PARTY = 'That party is not a person, a group, an application, ' +
  'or an agent.';
const EMPTY = 'The intersection of the request and the relationship ' +
  'is empty.';
const DIRECTION = 'There is no delegation in that direction.';
const EXPIRED = 'That delegation is expired or revoked.';
const PARTY_CODE = 'STS-AGENT-0081';
const RELATIONSHIP_CODE = 'STS-AGENT-0106';
const PAYROLL = 'payroll.admin';
const FUTURE = '2099-01-01T00:00:00Z';

function codeOf(result) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(result);
  log.debug('Leaving codeOf().');
  return code;
}

function expect(t, result, code, sentence, what) {
  log.debug('Entering expect().');
  const errors = result && result.errors;
  const text = JSON.stringify(result);
  t.check(codeOf(result) === code && result && result.ok === false &&
    errors && errors.length === 1 && errors[0] === sentence &&
    text.indexOf('STS-') < 0 && text.indexOf('payroll') < 0 &&
    result.token === undefined && result.access_token === undefined &&
    result.scope === undefined && result.scopes === undefined &&
    result.authority !== true,
    what, text);
  log.debug('Leaving expect().');
}

function granted(t, result, what) {
  log.debug('Entering granted().');
  const text = JSON.stringify(result);
  t.check(result && result.ok === true && result.authority === false &&
    result.token === undefined && result.access_token === undefined &&
    result.scope === undefined && result.scopes === undefined &&
    text.indexOf('payroll') < 0 && text.indexOf('STS-') < 0 &&
    text.indexOf('https://payroll') < 0 && text.indexOf('revoked') < 0 &&
    codeOf(result) === '',
    what, text);
  log.debug('Leaving granted().');
}

function claims(extra) {
  log.debug('Entering claims().');
  const out = Object.assign({ scope: PAYROLL, given_name: 'Ada' },
    extra || {});
  log.debug('Leaving claims().');
  return out;
}

async function issued(configId, subjectClaims, configuration) {
  log.debug('Entering issued().');
  let result;
  try {
    result = await issuer.buildCredentialFor(configId, subjectClaims,
      null, 'https://issuer.example/oid4vci', '', 'holder', '', '', '',
      configuration);
  } catch (e) {
    // A refusal is thrown. The assertion reads that object.
    log.debug('Caught in issued(): ' + ((e && e.message) || e));
    result = e;
  }
  log.debug('Leaving issued().');
  return result;
}

function calledWith(seen, start, needle) {
  log.debug('Entering calledWith().');
  let yes = false;
  for (let i = start; i < seen.length; i++) {
    const id = String(seen[i] == null ? '' : seen[i]);
    if (id === needle || id.indexOf(needle) >= 0) {
      yes = true;
      break;
    }
  }
  log.debug('Leaving calledWith().');
  return yes;
}

function watchOne() {
  log.debug('Entering watchOne().');
  const proto = agents.Agents.prototype;
  const original = proto.one;
  const seen = [];
  function watchedOne(id) {
    log.debug('Entering watchedOne().');
    seen.push(id);
    const out = original.call(this, id);
    log.debug('Leaving watchedOne().');
    return out;
  }
  proto.one = watchedOne;
  function restore() {
    log.debug('Entering restoreOne().');
    proto.one = original;
    log.debug('Leaving restoreOne().');
  }
  log.debug('Leaving watchOne().');
  return { seen: seen, restore: restore };
}

function watchLive() {
  log.debug('Entering watchLive().');
  const original = delegations.live;
  const seen = [];
  function watchedLive(delegator, delegate) {
    log.debug('Entering watchedLive().');
    seen.push([delegator, delegate]);
    const out = original.call(delegations, delegator, delegate);
    log.debug('Leaving watchedLive().');
    return out;
  }
  delegations.live = watchedLive;
  function restore() {
    log.debug('Entering restoreLive().');
    delegations.live = original;
    log.debug('Leaving restoreLive().');
  }
  log.debug('Leaving watchLive().');
  return { seen: seen, restore: restore };
}

function person(name) {
  log.debug('Entering person().');
  const made = ldap.createUser(name, { invent: false, attributes: {
    givenName: 'Ada', sn: 'Lovelace', mail: name + '@example.test',
    cn: 'Ada Lovelace' } });
  log.debug('Leaving person().');
  return made;
}

async function run(t) {
  log.debug('Entering run().');
  const stamp = String(process.pid) + 'v' +
    nodeCrypto.randomBytes(3).toString('hex');
  const alice = 'oid4vc-ada-' + stamp;
  const bob = 'oid4vc-bob-' + stamp;
  const carolName = 'oid4vc-cy-' + stamp;
  const madeAlice = person(alice);
  const madeBob = person(bob);
  const madeCarol = person(carolName);
  t.check(madeAlice && madeAlice.ok !== false && madeAlice.dn &&
    madeBob && madeBob.ok !== false &&
    madeCarol && madeCarol.ok !== false && madeCarol.dn,
    'precondition: the people were created',
    JSON.stringify([madeAlice, madeBob, madeCarol]));
  if (!madeAlice || !madeAlice.dn || !madeCarol || !madeCarol.dn) {
    log.debug('Leaving run().');
    return;
  }
  const carolDn = madeCarol.dn;
  const username = carolName;
  const madeAgent = agents.act('create', {
    owner: alice, sponsor: bob, purpose: 'oid4vc ' + stamp
  }, 'the-admin');
  const agent = madeAgent && madeAgent.agent;
  const madeOther = agents.act('create', {
    owner: alice, sponsor: bob, purpose: 'other ' + stamp
  }, 'the-admin');
  const other = madeOther && madeOther.agent;
  t.check(madeAgent && madeAgent.ok === true && agent && agent.id &&
    agent.dn && agent.owner && madeOther && madeOther.ok === true &&
    other && other.dn && other.dn !== agent.dn,
    'precondition: the agents were registered',
    JSON.stringify([madeAgent, madeOther]));
  if (!agent || !agent.id || !agent.dn || !agent.owner || !other ||
      !other.dn) {
    log.debug('Leaving run().');
    return;
  }
  const client = 'oid4vc-agt-' + stamp;
  const madeApp = applications.createApplication({ identifier: client });
  const stored = agents.act('issueCredential', {
    id: agent.id, kind: 'oauth-client', ref: client
  }, 'the-admin');
  t.check(madeApp && madeApp.ok === true && stored && stored.ok === true,
    'precondition: the client id is stored on the agent',
    JSON.stringify({ app: madeApp && madeApp.ok, stored: stored }));
  if (!madeApp || madeApp.ok !== true || !stored || stored.ok !== true) {
    log.debug('Leaving run().');
    return;
  }
  const ownerUuid = String(ldap.entryUuidOf(madeAlice.entry) || '');
  const agentUuid = String(ldap.resourceIdOfDn(agent.dn) || '');
  const uuidShape = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
  t.check(uuidShape.test(ownerUuid) && uuidShape.test(agentUuid),
    'precondition: the entries have subjects',
    ownerUuid + ' ' + agentUuid);
  if (!uuidShape.test(ownerUuid) || !uuidShape.test(agentUuid)) {
    log.debug('Leaving run().');
    return;
  }
  const agentDn = agent.dn;
  const storedOwner = agent.owner;
  const base = ldap.baseDn();
  const nested = 'uid=' + carolName + ',ou=users,ou=agents,' + base;
  const secret = 'cn=' + agent.id + ',ou=secret-agents,' + base;
  const smith = 'cn=' + agent.id + ',ou=agentsmith,' + base;
  const urn = 'urn:uuid:' + agent.id;
  const clientUrn = 'urn:sts:client:' + client;
  let oneWatch;
  let liveWatch;
  let relationshipId = '';
  try {
    oneWatch = watchOne();
    liveWatch = watchLive();
    await issuance(t, {
      agent: agent, other: other, ownerDn: storedOwner,
      ownerName: alice, ownerSub: 'urn:uuid:' + ownerUuid,
      agentSub: 'urn:uuid:' + agentUuid,
      carolDn: carolDn, username: username, client: client,
      nested: nested,
      secret: secret, smith: smith, urn: urn, clientUrn: clientUrn,
      oneSeen: oneWatch.seen, liveSeen: liveWatch.seen
    });
    t.check(liveWatch.seen.length === 0,
      'issuance does not re-read the delegation',
      JSON.stringify(liveWatch.seen));
    relationshipId = await presentation(t, {
      agentDn: agentDn, agentId: agent.id, ownerDn: storedOwner,
      carolDn: carolDn, urn: urn, liveSeen: liveWatch.seen
    });
    await unchanged(t, {
      agentDn: agentDn, ownerDn: storedOwner,
      oneSeen: oneWatch.seen, liveSeen: liveWatch.seen
    });
  } finally {
    if (oneWatch) {
      oneWatch.restore();
    }
    if (liveWatch) {
      liveWatch.restore();
    }
    if (relationshipId) {
      delegations.revoke(relationshipId);
    }
  }
  log.debug('Leaving run().');
}

async function issuance(t, ctx) {
  log.debug('Entering issuance().');
  for (let i = 0; i < TYPES.length; i++) {
    const type = TYPES[i];
    await refused(t, ctx, type);
    await admitted(t, ctx, type);
    await tokenCaller(t, ctx, type);
  }
  log.debug('Leaving issuance().');
}

async function refused(t, ctx, type) {
  log.debug('Entering refused().');
  const who = claims();
  expect(t, await issued(type, who, { agent: ctx.agent.dn,
    caller: { name: ctx.carolDn } }), RELATIONSHIP_CODE, EMPTY,
    type + ': a stranger cannot issue it');
  expect(t, await issued(type, who, { agent: ctx.agent.dn,
    caller: { name: ctx.other.dn } }), RELATIONSHIP_CODE, EMPTY,
    type + ': another agent is not the owner');
  expect(t, await issued(type, who, { agent: ctx.agent.dn,
    caller: { name: ctx.nested } }), RELATIONSHIP_CODE, EMPTY,
    type + ': a later ou=agents is not the agent');
  expect(t, await issued(type, who, { agent: ctx.agent.dn,
    caller: ctx.username }), PARTY_CODE, PARTY,
    type + ': a bare username is not the agent');
  expect(t, await issued(type, who, { agent: ctx.agent.dn }),
    PARTY_CODE, NAME, type + ': a missing caller is refused');
  expect(t, await issued(type, who, { agent: ctx.agent.dn, caller: '' }),
    PARTY_CODE, NAME, type + ': an empty caller is refused');
  expect(t, await issued(type, who, { agent: ctx.agent.dn, caller: {} }),
    PARTY_CODE, NAME, type + ': a blank caller is refused');
  expect(t, await issued(type, who, { agent: ctx.agent.dn,
    caller: '   ' }), PARTY_CODE, NAME,
    type + ': whitespace is not a caller');
  expect(t, await issued(type, who, { agent: ctx.agent.dn,
    caller: 'the-admin' }), PARTY_CODE, PARTY,
    type + ': a string is not an administrator');
  expect(t, await issued(type, who, { agent: ctx.agent.dn,
    caller: { name: 'console-admin', administrator: false } }),
    PARTY_CODE, PARTY, type + ': the administrator bit is not implied');
  const startClient = ctx.oneSeen.length;
  expect(t, await issued(type, who, { agent: ctx.agent.dn, caller: {
    name: ctx.client, clientId: ctx.client, kind: 'application'
  } }), PARTY_CODE, PARTY, type + ': a client id is not the agent');
  t.check(calledWith(ctx.oneSeen, startClient, ctx.client) === false &&
    calledWith(ctx.oneSeen, startClient, 'urn:sts:client:') === false,
    type + ': the client id was not resolved to an entry',
    JSON.stringify(ctx.oneSeen.slice(startClient)));
  const startUrn = ctx.oneSeen.length;
  expect(t, await issued(type, who, { agent: ctx.agent.dn, caller: {
    name: ctx.clientUrn, clientId: ctx.client, kind: 'application'
  } }), PARTY_CODE, PARTY, type + ': urn:sts:client is not the agent');
  t.check(calledWith(ctx.oneSeen, startUrn, ctx.client) === false &&
    calledWith(ctx.oneSeen, startUrn, 'urn:sts:client:') === false,
    type + ': urn:sts:client was not resolved to an entry',
    JSON.stringify(ctx.oneSeen.slice(startUrn)));
  expect(t, await issued(type, who, { agent: ctx.agent.dn,
    caller: { name: ctx.agent.id } }), PARTY_CODE, PARTY,
    type + ': a bare agent id is not the agent entry');
  expect(t, await issued(type, who, { agent: ctx.agent.dn,
    caller: { name: ctx.urn } }), RELATIONSHIP_CODE, EMPTY,
    type + ': urn:uuid is not the directory entry');
  expect(t, await issued(type, who, { agent: ctx.agent.dn, caller: {
    name: ctx.agent.dn, kind: 'application'
  } }), RELATIONSHIP_CODE, EMPTY,
    type + ': kind application is not that agent');
  await unnamed(t, ctx, type, ctx.client, 'a client id');
  await unnamed(t, ctx, type, ctx.nested, 'a later ou=agents');
  await unnamed(t, ctx, type, ctx.secret, 'ou=secret-agents');
  await unnamed(t, ctx, type, ctx.smith, 'ou=agentsmith');
  expect(t, await issued(type, who, { caller: { name: ctx.ownerDn,
    administrator: true } }), PARTY_CODE, NAME,
    type + ': an administrator still needs the agent named');
  log.debug('Leaving refused().');
}

async function unnamed(t, ctx, type, agentText, what) {
  log.debug('Entering unnamed().');
  const start = ctx.oneSeen.length;
  expect(t, await issued(type, claims(), {
    agent: agentText, caller: { name: ctx.ownerDn }
  }), PARTY_CODE, NAME,
    type + ': ' + what + ' does not name the agent');
  t.check(ctx.oneSeen.length === start,
    type + ': ' + what + ' was not resolved',
    JSON.stringify(ctx.oneSeen.slice(start)));
  log.debug('Leaving unnamed().');
}

async function admitted(t, ctx, type) {
  log.debug('Entering admitted().');
  const who = claims();
  const liveBefore = ctx.liveSeen.length;
  granted(t, await issued(type, who, { agent: ctx.agent.dn,
    caller: { name: ctx.agent.dn } }),
    type + ': the agent can be issued it, with no token');
  granted(t, await issued(type, who, { agentDn: ctx.agent.dn,
    caller: ctx.ownerDn }),
    type + ': the owner can be issued it, with no token');
  granted(t, await issued(type, who, { agentId: ctx.agent.id,
    caller: { name: ctx.ownerDn, kind: 'application' } }),
    type + ': the owner is the owner when kind is application');
  granted(t, await issued(type, who, { agent: ctx.urn, caller: {
    name: ctx.agent.dn, clientId: ctx.client
  } }), type + ': the agent DN is the agent, not the client id');
  granted(t, await issued(type, who, { agentDn: ctx.agent.dn,
    caller: { name: 'console-admin', administrator: true } }),
    type + ': an administrator can be issued it, with no token');
  t.check(ctx.liveSeen.length === liveBefore,
    type + ': issuance does not call live()',
    JSON.stringify(ctx.liveSeen.slice(liveBefore)));
  const typed = await issued('IdentityCredential', {
    types: ['VerifiableCredential', type], scope: PAYROLL
  }, { agent: ctx.agent.dn, caller: { name: ctx.ownerDn } });
  granted(t, typed, type + ': the type list selects it and copies no scope');
  log.debug('Leaving admitted().');
}

async function tokenCaller(t, ctx, type) {
  log.debug('Entering tokenCaller().');
  const who = claims({ sub: 'from-the-request',
    preferred_username: ctx.username });
  const shaped = {
    verified: true,
    sub: ctx.ownerSub,
    preferred_username: ctx.username,
    credential_configuration_id: type
  };
  const unread = issuer.issuanceCallerFromToken(shaped);
  t.check(unread == null,
    type + ': a sub or preferred_username on a request-body-shaped ' +
      'object is not what the method reads',
    JSON.stringify(unread));
  expect(t, await issued(type, who, unread), PARTY_CODE, NAME,
    type + ': that object is not a caller');
  const start = ctx.oneSeen.length;
  const clientRead = issuer.issuanceCallerFromToken({
    verified: true,
    claims: {
      sub: ctx.client,
      client_id: ctx.client,
      preferred_username: ctx.username
    }
  });
  const urnRead = issuer.issuanceCallerFromToken({
    verified: true,
    claims: { sub: ctx.clientUrn, preferred_username: ctx.username }
  });
  const nameRead = issuer.issuanceCallerFromToken({
    verified: true,
    claims: { sub: ctx.username, preferred_username: ctx.username }
  });
  t.check(clientRead == null && urnRead == null && nameRead == null &&
    ctx.oneSeen.length === start,
    type + ': a client id, urn:sts:client and a username are not ' +
      'the caller',
    JSON.stringify({ client: clientRead, urn: urnRead, name: nameRead,
      seen: ctx.oneSeen.slice(start) }));
  const presented = {
    verified: true,
    accessToken: 'not-stored',
    claims: {
      sub: ctx.ownerSub,
      preferred_username: 'not-the-owner',
      client_id: ctx.client,
      administrator: true
    }
  };
  const fromToken = issuer.issuanceCallerFromToken(presented);
  const caller = fromToken && fromToken.caller;
  t.check(!!caller && caller.name === ctx.ownerName &&
    caller.sub === ctx.ownerSub && caller.dn === ctx.ownerDn &&
    caller.administrator !== true && caller.kind !== 'application' &&
    fromToken.accessToken === undefined,
    type + ': the caller is the directory entry the verified token ' +
      'names',
    JSON.stringify(fromToken));
  expect(t, await issued(type, who, fromToken), PARTY_CODE, NAME,
    type + ': the token subject does not name the configuration');
  if (caller && caller.dn === ctx.ownerDn) {
    granted(t, await issued(type, who,
      Object.assign({ agent: ctx.agent.dn }, fromToken)),
      type + ': the verified token\'s entry can be issued it, with ' +
        'no token');
  }
  const agentFrom = issuer.issuanceCallerFromToken({
    verified: true,
    claims: { sub: ctx.agentSub, preferred_username: ctx.client }
  });
  const agentCaller = agentFrom && agentFrom.caller;
  t.check(!!agentCaller && agentCaller.dn === ctx.agent.dn &&
    agentCaller.administrator !== true &&
    agentCaller.kind !== 'application' &&
    agentFrom.accessToken === undefined,
    type + ': the agent entry is the caller when the token names it',
    JSON.stringify(agentFrom));
  if (agentCaller && agentCaller.dn === ctx.agent.dn) {
    granted(t, await issued(type, who,
      Object.assign({ agent: ctx.agent.dn }, agentFrom)),
      type + ': that agent can be issued it, with no token');
  }
  const unverified = issuer.issuanceCallerFromToken({
    verified: false,
    claims: { sub: ctx.ownerSub, preferred_username: ctx.ownerName }
  });
  t.check(unverified == null,
    type + ': an unverified token is not a caller',
    JSON.stringify(unverified));
  expect(t, await issued(type, who, unverified), PARTY_CODE, NAME,
    type + ': an unverified token is refused');
  log.debug('Leaving tokenCaller().');
}

async function presentation(t, ctx) {
  log.debug('Entering presentation().');
  const made = delegations.grant({
    delegator: ctx.ownerDn,
    delegate: ctx.agentDn,
    sponsor: ctx.carolDn,
    operations: ['read'],
    scopes: ['payroll.read'],
    heldScopes: ['payroll.read'],
    audiences: ['https://payroll.example/api'],
    expiresAt: FUTURE
  });
  const relationship = made && made.relationship;
  t.check(made && made.ok === true && relationship && relationship.id,
    'precondition: the delegation is stored', JSON.stringify(made));
  if (!relationship || !relationship.id) {
    log.debug('Leaving presentation().');
    return '';
  }
  const relationshipId = relationship.id;
  try {
    const early = issuer.presentCredential({ type: TYPES[0],
      delegator: ctx.ownerDn, delegate: ctx.agentDn });
    t.check(early.ok === false && codeOf(early) === 'STS-AGENT-0395',
      'an agent nobody has activated may not use its delegation',
      JSON.stringify(early));
    agents.act('activate', { id: ctx.agentId }, 'the-admin');
    for (let i = 0; i < TYPES.length; i++) {
      const type = TYPES[i];
      const before = ctx.liveSeen.length;
      const ok = issuer.presentCredential({
        type: type,
        delegator: ctx.ownerDn,
        delegate: ctx.agentDn,
        scope: PAYROLL,
        scopes: ['payroll.read'],
        audience: 'https://payroll.example/api',
        status: 'revoked'
      });
      granted(t, ok, type + ': a live delegation is not the credential status');
      const hop = ctx.liveSeen[ctx.liveSeen.length - 1];
      t.check(ctx.liveSeen.length === before + 1 && hop &&
        hop[0] === ctx.ownerDn && hop[1] === ctx.agentDn &&
        hop.length === 2,
        type + ': live() is read delegator to delegate',
        JSON.stringify(hop));
      const byUrn = issuer.presentCredential({
        type: type,
        delegator: ctx.ownerDn,
        delegate: ctx.urn,
        scope: PAYROLL,
        status: 'revoked'
      });
      granted(t, byUrn, type + ': the agent urn is the same delegate');
      expect(t, issuer.presentCredential({
        type: type,
        delegator: ctx.agentDn,
        delegate: ctx.ownerDn,
        scope: PAYROLL,
        status: 'active',
        audience: 'https://payroll.example/api'
      }), RELATIONSHIP_CODE, DIRECTION,
        type + ': the reverse direction is refused');
      expect(t, issuer.presentCredential({
        type: type,
        delegator: ctx.urn,
        delegate: ctx.ownerDn,
        status: 'active'
      }), RELATIONSHIP_CODE, DIRECTION,
        type + ': the reverse urn is refused');
    }
    const missing = issuer.presentCredential({
      type: 'AgentCredential',
      delegator: ctx.carolDn,
      delegate: ctx.agentDn,
      status: 'active',
      scope: PAYROLL
    });
    expect(t, missing, RELATIONSHIP_CODE, DIRECTION,
      'a missing relationship is refused');
    expect(t, issuer.presentCredential({ type: 'DelegationCredential' }),
      PARTY_CODE, PARTY, 'a presentation with no parties is refused');
    delegations.revoke(relationshipId);
    expect(t, issuer.presentCredential({
      type: 'AgentCredential',
      delegator: ctx.ownerDn,
      delegate: ctx.agentDn,
      status: 'active',
      scope: PAYROLL
    }), RELATIONSHIP_CODE, EXPIRED,
      'a revoked delegation is refused');
    expect(t, issuer.presentCredential({
      type: 'DelegationCredential',
      delegator: ctx.ownerDn,
      delegate: ctx.urn,
      status: 'active'
    }), RELATIONSHIP_CODE, EXPIRED,
      'a revoked delegation stays refused for the urn');
    log.debug('Leaving presentation().');
    return relationshipId;
  } finally {
    delegations.revoke(relationshipId);
  }
}

async function unchanged(t, ctx) {
  log.debug('Entering unchanged().');
  const oneBefore = ctx.oneSeen.length;
  const liveBefore = ctx.liveSeen.length;
  const normal = await issued('IdentityCredential', { given_name: 'A',
    scope: PAYROLL }, { agent: ctx.agentDn,
    caller: { name: ctx.ownerDn } });
  t.check(ctx.oneSeen.length === oneBefore &&
    ctx.liveSeen.length === liveBefore &&
    codeOf(normal) !== PARTY_CODE &&
    codeOf(normal) !== RELATIONSHIP_CODE &&
    !(normal && normal.ok === true && normal.authority === false),
    'a normal credential type does not call the agent check',
    JSON.stringify({ code: codeOf(normal),
      one: ctx.oneSeen.length - oneBefore,
      live: ctx.liveSeen.length - liveBefore }));
  const notAgent = await issued('NotAgentCredential', {
    type: 'NotAgentCredential', scope: PAYROLL
  }, { agent: ctx.agentDn, caller: { name: ctx.ownerDn } });
  t.check(ctx.oneSeen.length === oneBefore &&
    ctx.liveSeen.length === liveBefore &&
    codeOf(notAgent) !== PARTY_CODE &&
    codeOf(notAgent) !== RELATIONSHIP_CODE &&
    !(notAgent && notAgent.ok === true && notAgent.authority === false),
    'NotAgentCredential is not an agent credential',
    JSON.stringify({ code: codeOf(notAgent) }));
  const human = issuer.presentCredential({
    type: 'IdentityCredential',
    delegator: ctx.ownerDn,
    delegate: ctx.agentDn,
    scope: PAYROLL,
    status: 'revoked'
  });
  const text = JSON.stringify(human);
  t.check(ctx.liveSeen.length === liveBefore && human &&
    human.ok === true && human.authority === false &&
    text.indexOf('payroll') < 0 && text.indexOf('STS-') < 0,
    'a human credential is not re-read as a delegation', text);
  log.debug('Leaving unchanged().');
}

module.exports = {
  name: 'oid4vc_agent_credential',
  describe: 'OID4VC agent and delegation credentials (#3028)',
  run: require('./tools/operation_classes').during('read=read',
    run)
};
