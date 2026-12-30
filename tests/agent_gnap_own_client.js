// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_gnap_own_client.js
//
// ===========================================================================
// AN AGENT'S OWN GNAP CLIENT STILL NEEDS A RELATIONSHIP (#3028).
//
// projectDerived is the real method. The agent register,
// delegations.grant, AgentHosts.create, relationshipFor,
// registeredAgentId, evaluate and agentForOauthClient are the real
// functions. Nothing here stubs them. Reversing the client lookup
// fails the check that names it.
//
// 1. The instance id is one agent's active oauth-client. The
//    existing token's subject is a person. No delegation. The
//    derivation refuses. The code is the missing relationship, not
//    STS-AGENT-0215.
// 2. The same instance, a live grant, and one host. The requested
//    scope is wider than the relationship. The passed scopes are
//    the overlap. The client instance id is not the agent id.
// 3. An instance id no agent stores, with a person subject, is not
//    an agent projection and is not a refusal.
// 4. Two agents store the instance id. The derivation refuses. It
//    is not a skip.
// 5. The original token names one agent and the deriving client is
//    another agent's. The first agent's own relationship does not
//    cover the second: with none from the first to the second, it is
//    refused.
// 6. With that relationship recorded, the second agent gets the overlap
//    of its own relationship, not the first agent's.
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES =
  'read=read,stay.b=read,pay.read=read';

const { GnapGrants } = require('../gnap/gnap_grants');
const agents = require('../common/agents');
const delegations = require('../common/agent_delegations');
const hosts = require('../common/agent_hosts');
const credentials = require('../common/credentials');
const applications = require('../common/applications');
const ldap = require('../ldap/ldap_server');

const log = require('bunyan').createLogger({
  name: 'agent_gnap_own_client',
  level: process.env.LOG_LEVEL || 'info'
});

const PERSON = 'gnap-own-person-3028';
const PERSON_SUB = 'urn:sts:person:gnap-own-3028';
const INSTANCE = 'gnap-own-client-3028';
const SUBJECT_CLIENT = 'gnap-own-subject-3028';
const PLAIN = 'gnap-own-plain-3028';
const RS = 'gnap-own-rs-3028';
const AUDIENCE = 'https://tools.example/gnap-own-3028';
const SESSION = 'signon-gnap-own-3028';
const FUTURE = '2099-01-01T00:00:00Z';
const HOLD = 'STS-AGENT-0215';
const MISSING = 'STS-AGENT-0105';
const MISSING_WHY = 'Name the relationship.';
const TWO_WHY = 'the agent projection refused the derived token';
const WIDE = ['pay.read', 'pay.write'];
const KEPT_ASK = ['stay.b', 'pay.read'];

function urnOf(id) {
  log.debug('Entering urnOf().');
  const urn = 'urn:uuid:' + String(id || '');
  log.debug('Leaving urnOf().');
  return urn;
}

function engine() {
  log.debug('Entering engine().');
  const grants = new GnapGrants(GnapGrants.defaultDeps());
  log.debug('Leaving engine().');
  return grants;
}

function access(actions) {
  log.debug('Entering access().');
  const tokens = [{
    access: [{
      actions: actions,
      locations: [AUDIENCE]
    }]
  }];
  log.debug('Leaving access().');
  return tokens;
}

function project(grants, spec) {
  log.debug('Entering project().');
  const grant = {
    id: spec.grantId,
    client: { instanceId: spec.instanceId }
  };
  const existing = {
    sub: spec.sub,
    username: spec.username
  };
  const app = { identifier: RS };
  const original = { sessionId: SESSION };
  let failed = '';
  let projected = null;
  try {
    projected = grants.projectDerived(grant, app, existing,
      spec.tokens, original);
  } catch (e) {
    // A throw is not a projection. The case records it and fails.
    log.debug('Caught in project(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  log.debug('Leaving project().');
  return { failed: failed, projected: projected };
}

function makeAgent(purpose) {
  log.debug('Entering makeAgent().');
  const made = agents.act('create', {
    owner: PERSON,
    sponsor: PERSON,
    purpose: purpose
  }, 'the-admin');
  const id = made && made.agent ? String(made.agent.id || '') : '';
  let activated = null;
  if (id) {
    activated = agents.act('activate', { id: id }, 'the-admin');
  }
  const ok = !!(made && made.ok === true && id &&
    activated && activated.ok === true);
  log.debug('Leaving makeAgent().');
  return { ok: ok, id: id };
}

function issue(id, ref) {
  log.debug('Entering issue().');
  const issued = agents.act('issueCredential', {
    id: id,
    kind: 'oauth-client',
    ref: ref
  }, 'the-admin');
  log.debug('Leaving issue().');
  return issued;
}

function grantTo(dn, agentId, scopes) {
  log.debug('Entering grantTo().');
  const made = delegations.grant({
    delegator: dn,
    delegate: urnOf(agentId),
    sponsor: dn,
    operations: ['read'],
    scopes: scopes,
    heldScopes: scopes.slice(),
    audiences: [AUDIENCE],
    expiresAt: FUTURE
  });
  log.debug('Leaving grantTo().');
  return made;
}

function hostFor(dn, clientId, name) {
  log.debug('Entering hostFor().');
  const made = hosts.create({
    dn: 'cn=gnap-own-admin,ou=people,dc=example,dc=com',
    name: 'admin',
    sub: '',
    administrator: true,
    groups: [],
    realm: 'example'
  }, {
    displayName: name,
    owners: [dn],
    clientId: clientId
  });
  log.debug('Leaving hostFor().');
  return made;
}

function credentialText(attributes) {
  log.debug('Entering credentialText().');
  let text = '';
  Object.keys(attributes || {}).forEach(function (name) {
    if (name.toLowerCase() === 'stsagentcredential') {
      const values = attributes[name];
      if (Array.isArray(values) && values.length) {
        text = String(values[0] || '');
      }
    }
  });
  log.debug('Leaving credentialText().');
  return text;
}

// issueCredential refuses a second agent for one client. The
// directory row is copied so both agents store the same active
// oauth-client. The client id is still not an agent id.
function copyCredential(fromId, toId) {
  log.debug('Entering copyCredential().');
  const source = credentials.agentStore('readAgentEntry', [fromId]);
  const target = credentials.agentStore('readAgentEntry', [toId]);
  const sourceAttrs = (source && source.attributes) || {};
  const targetAttrs = (target && target.attributes) || {};
  const text = credentialText(sourceAttrs);
  const next = {};
  Object.keys(targetAttrs).forEach(function (name) {
    const values = targetAttrs[name];
    if (Array.isArray(values)) {
      next[name] = values.slice();
    }
  });
  let wrote = false;
  if (text) {
    next.stsagentcredential = [text];
    wrote = !!credentials.agentStore('writeAgentEntry',
      [toId, next]);
  }
  log.debug('Leaving copyCredential().');
  return wrote;
}

function prepare(t) {
  log.debug('Entering prepare().');
  const user = ldap.createUser(PERSON, {
    invent: false,
    attributes: {
      givenName: 'Ada',
      sn: 'Own',
      mail: PERSON + '@example.test',
      cn: 'Ada Own'
    }
  });
  const who = agents.person(PERSON);
  const dn = who && who.kind === 'person' ? String(who.dn || '') : '';
  // Each registers its client id, which is what finds its host (#3521).
  const app = applications.createApplication({ identifier: INSTANCE,
    protocols: ['oauth2'], fields: { oauthClientId: [INSTANCE] } });
  const other = applications.createApplication({
    identifier: SUBJECT_CLIENT,
    protocols: ['oauth2'],
    fields: { oauthClientId: [SUBJECT_CLIENT] }
  });
  const primary = makeAgent('gnap own primary 3028');
  const subject = makeAgent('gnap own subject 3028');
  const twin = makeAgent('gnap own twin 3028');
  const issued = primary.ok ? issue(primary.id, INSTANCE) : null;
  const ready = dn && primary.ok && subject.ok && twin.ok &&
    issued && issued.ok === true;
  t.check(user && user.ok !== false && !!ready &&
    app && app.ok === true && other && other.ok === true &&
    dn.indexOf('ou=users') >= 0,
    'fixture: the person, the clients and the agents exist',
    JSON.stringify({
      user: !!(user && user.ok !== false),
      dn: dn,
      app: app && app.ok,
      other: other && other.ok,
      primary: primary.ok,
      subject: subject.ok,
      twin: twin.ok,
      issued: issued && issued.ok
    }));
  let out = null;
  if (ready) {
    out = {
      dn: dn,
      primary: primary.id,
      subject: subject.id,
      twin: twin.id,
      primaryRel: ''
    };
  }
  log.debug('Leaving prepare().');
  return out;
}

function missing(t, grants) {
  log.debug('Entering missing().');
  const call = project(grants, {
    grantId: 'derived-own-missing',
    instanceId: INSTANCE,
    sub: PERSON_SUB,
    username: PERSON,
    tokens: access(WIDE)
  });
  const result = call.projected;
  t.check(!call.failed && result && result.ok === false &&
    result.applies === true && result.code === MISSING &&
    result.code !== HOLD && result.why === MISSING_WHY,
    '1. an agent client with no relationship is refused, not held',
    JSON.stringify(result));
  log.debug('Leaving missing().');
}

// A person's token, derived by a client that is no agent's.
function unreadable(t, grants) {
  log.debug('Entering unreadable().');
  const ask = function (id) {
    return project(grants, { grantId: id, instanceId: SUBJECT_CLIENT,
      sub: PERSON_SUB, username: PERSON, tokens: access(WIDE) });
  };
  const plain = ask('derived-plain');
  t.check(!plain.failed && !(plain.projected && plain.projected.applies),
    '1. an ordinary client is asked nothing', JSON.stringify(plain));
  const list = agents.list;
  agents.list = function () {
    throw new Error('the directory is down');
  };
  let call = null;
  try {
    call = ask('derived-unreadable');
  } finally {
    agents.list = list;
  }
  const result = call.projected;
  t.check(!call.failed && !!result && result.applies === true &&
    result.ok === false && result.code === MISSING,
    '1. a register that cannot be read does not say it is no agent\'s',
    JSON.stringify(call));
  log.debug('Leaving unreadable().');
}

function overlap(t, grants, ready) {
  log.debug('Entering overlap().');
  const granted = grantTo(ready.dn, ready.primary, ['pay.read']);
  const relationship = granted && granted.relationship;
  if (relationship && relationship.id) {
    ready.primaryRel = relationship.id;
  }
  const host = hostFor(ready.dn, INSTANCE, 'GNAP own host');
  const bound = hosts.hostForClient(INSTANCE);
  const call = project(grants, {
    grantId: 'derived-own-overlap',
    instanceId: INSTANCE,
    sub: PERSON_SUB,
    username: PERSON,
    tokens: access(WIDE)
  });
  const result = call.projected;
  const outside = project(grants, { grantId: 'derived-own-outside',
    instanceId: INSTANCE, sub: PERSON_SUB, username: PERSON,
    tokens: access(['pay.write']) }).projected;
  t.check(!!outside && outside.ok === false && !!ready.primaryRel &&
    outside.refusedOn === ready.primaryRel && !outside.relationshipId,
  '2. a refusal says on which delegation, for its standing approvals',
  JSON.stringify(outside));
  const scopes = result && result.kept && result.kept.scopes;
  const actor = result && result.actor;
  const urn = urnOf(ready.primary);
  const actorSub = actor && typeof actor === 'object' ?
    actor.sub : actor;
  t.check(granted && granted.ok === true &&
    ready.primaryRel && host && host.ok === true && !!bound &&
    !call.failed && result && result.ok === true &&
    result.applies === true && Array.isArray(scopes) &&
    scopes.length === 1 && scopes[0] === 'pay.read' &&
    scopes.indexOf('pay.write') < 0 &&
    result.relationshipId === ready.primaryRel &&
    result.subject !== INSTANCE && result.subject !== urn &&
    actorSub !== INSTANCE &&
    JSON.stringify(result).indexOf(INSTANCE) < 0,
    '2. the overlap is the relationship, and the client is not ' +
      'the agent',
    JSON.stringify({
      granted: granted && granted.ok,
      host: host && host.ok,
      bound: bound,
      result: result
    }));
  log.debug('Leaving overlap().');
}

function ordinary(t, grants) {
  log.debug('Entering ordinary().');
  const call = project(grants, {
    grantId: 'derived-own-plain',
    instanceId: PLAIN,
    sub: PERSON_SUB,
    username: PERSON,
    tokens: access(WIDE)
  });
  const result = call.projected;
  t.check(!call.failed && result && result.ok === true &&
    result.applies === false,
    '3. a client no agent stores is not an agent projection',
    JSON.stringify(result));
  log.debug('Leaving ordinary().');
}

function doubled(t, grants, ready) {
  log.debug('Entering doubled().');
  const stored = copyCredential(ready.primary, ready.twin);
  const owner = agents.agentForOauthClient(INSTANCE);
  const call = project(grants, {
    grantId: 'derived-own-two',
    instanceId: INSTANCE,
    sub: PERSON_SUB,
    username: PERSON,
    tokens: access(WIDE)
  });
  const result = call.projected;
  t.check(stored === true && owner && owner.ok === false &&
    !call.failed && result && result.ok === false &&
    result.applies === true && result.code !== HOLD &&
    result.why === TWO_WHY,
    '4. two agents holding the client are a refusal, not a skip',
    JSON.stringify({
      stored: stored, owner: owner, result: result
    }));
  log.debug('Leaving doubled().');
}

function secondAgent(t, grants, ready) {
  log.debug('Entering secondAgent().');
  const subjectUrn = urnOf(ready.subject);
  const primaryUrn = urnOf(ready.primary);
  const issued = issue(ready.primary, SUBJECT_CLIENT);
  const host = hostFor(ready.dn, SUBJECT_CLIENT, 'GNAP own subject');
  const root = delegations.grant({
    delegator: ready.dn,
    delegate: subjectUrn,
    sponsor: ready.dn,
    operations: ['read'],
    scopes: KEPT_ASK,
    heldScopes: KEPT_ASK.slice(),
    audiences: [AUDIENCE],
    depth: 2,
    delegates: [primaryUrn],
    expiresAt: FUTURE
  });
  const rootId = root && root.relationship ? root.relationship.id : '';
  const derive = function (grantId) {
    return project(grants, {
      grantId: grantId,
      instanceId: SUBJECT_CLIENT,
      sub: subjectUrn,
      username: PERSON,
      tokens: access(KEPT_ASK)
    });
  };
  const before = derive('derived-own-second-none');
  const refused = before.projected;
  t.check(issued && issued.ok === true && host && host.ok === true &&
    root && root.ok === true && !!rootId && !before.failed &&
    refused && refused.ok === false && refused.applies === true &&
    refused.code === MISSING && refused.why === MISSING_WHY,
    '5. the first agent\'s relationship does not cover the agent ' +
      'whose client derives',
    JSON.stringify({ issued: issued, host: host, root: root,
      result: refused }));
  const child = delegations.grant({
    parent: rootId,
    delegator: subjectUrn,
    delegate: primaryUrn,
    sponsor: ready.dn,
    operations: ['read'],
    scopes: ['stay.b'],
    heldScopes: KEPT_ASK.slice(),
    audiences: [AUDIENCE],
    depth: 1,
    expiresAt: FUTURE
  });
  const childId = child && child.relationship ?
    child.relationship.id : '';
  const after = derive('derived-own-second');
  const result = after.projected;
  t.check(child && child.ok === true && !!childId && !after.failed &&
    result && result.ok === true && result.applies === true &&
    JSON.stringify(result.kept.scopes) === '["stay.b"]' &&
    result.relationshipId === childId &&
    JSON.stringify(result).indexOf(SUBJECT_CLIENT) < 0,
    '6. a relationship from the first agent to the second issues ' +
      'the second\'s overlap',
    JSON.stringify({ child: child, after: after }));
  log.debug('Leaving secondAgent().');
}

function run(t) {
  log.debug('Entering run().');
  const ready = prepare(t);
  if (ready) {
    const grants = engine();
    t.check(typeof grants.projectDerived === 'function',
      'fixture: projectDerived is on the instance',
      typeof grants.projectDerived);
    missing(t, grants);
    unreadable(t, grants);
    overlap(t, grants, ready);
    ordinary(t, grants);
    doubled(t, grants, ready);
    secondAgent(t, grants, ready);
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_gnap_own_client',
  describe: 'An agent that authenticates as its own GNAP client ' +
    'still needs a live relationship (#3028)',
  run: require('./tools/operation_classes').during('read=read,stay.b=read,pay.read=read',
    run)
};
