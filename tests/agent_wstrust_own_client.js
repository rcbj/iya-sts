// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_wstrust_own_client.js
//
// ===========================================================================
// AN AGENT'S OWN OAUTH CLIENT STILL NEEDS THE RELATIONSHIP (#3028).
//
// projectDelegation is the real method. The agent register, the
// application, the grant, the host and the session are the real
// ones. Nothing here stubs the projection, the party test, the hop,
// evaluate, or agentForOauthClient.
//
// The requester is the application. clientIdOf turns that into the
// OAuth client id. A client id is not an agent, so the register has
// to say which agent holds it. No grant is the projection's missing
// relationship (STS-AGENT-0105, "Name the relationship."), and that
// happens before the hold, so it is not STS-AGENT-0215. A live grant
// to that agent's urn issues only the overlap. A client nobody
// stores is today's non-agent answer. Two holders refuse before
// evaluate. A requester that is already an agent DN stays that
// agent: a second agent holding a different client id is not
// substituted for it. The public issue path will not store one
// client on two live agents, so the second row is written on the
// entry the register already holds.
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const wstrust = require('../ws-trust/wstrust');
const WsModel = require('../ws-trust/ws_model');
const agents = require('../common/agents');
const applications = require('../common/applications');
const credentials = require('../common/credentials');
const delegations = require('../common/agent_delegations');
const hosts = require('../common/agent_hosts');
const sessions = require('../common/agent_sessions');
const ldap = require('../ldap/ldap_server');

const log = require('bunyan').createLogger({
  name: 'agent_wstrust_own_client',
  level: process.env.LOG_LEVEL || 'info'
});

const CLIENT = 'wst-own-client-3028';
const PLAIN = 'wst-plain-3028';
const DN_CLIENT = 'wst-dn-client-3028';
const ALLOWED = 'pay.read';
const EXTRA = 'pay.secret';
const DN_SCOPE = 'dn.read';
const OTHER_SCOPE = 'other.write';
const AUDIENCE = 'https://tools.example/wst-own-3028';
const AUD_DN = 'https://tools.example/wst-dn-3028';
const FUTURE = '2099-01-01T00:00:00Z';
const JWT = WsModel.term('wst.tokenType', 'jwt');
const MISSING = 'Name the relationship.';
const EARLY = 'The agent projection refused this request.';
const HOST = 'Name the agent host.';
const CODE = 'STS-AGENT-0105';
const HOLD = 'STS-AGENT-0215';

let seq = 0;

function detail(value) {
  log.debug('Entering detail().');
  let text = '';
  try {
    text = JSON.stringify(value);
  } catch (e) {
    // A setup object that will not serialise is still the failure
    // the check prints. The case does not continue as a pass.
    log.debug('Caught in detail(): ' + ((e && e.message) || e));
    text = String((e && e.message) || e);
  }
  log.debug('Leaving detail().');
  return text;
}

function personName(label) {
  log.debug('Entering personName().');
  seq += 1;
  const name = 'wown' + label + seq + Date.now().toString(36);
  log.debug('Leaving personName().');
  return name;
}

function urnOf(id) {
  log.debug('Entering urnOf().');
  const urn = 'urn:uuid:' + String(id || '');
  log.debug('Leaving urnOf().');
  return urn;
}

function engineOf() {
  log.debug('Entering engineOf().');
  const engine = new wstrust.WsTrust(wstrust.WsTrust.defaultDeps());
  log.debug('Leaving engineOf().');
  return engine;
}

function admin() {
  log.debug('Entering admin().');
  const caller = {
    dn: 'cn=wst-own-admin,ou=people,' + ldap.baseDn(),
    name: 'wst-own-admin',
    administrator: true,
    realm: 'example'
  };
  log.debug('Leaving admin().');
  return caller;
}

function makePerson(name) {
  log.debug('Entering makePerson().');
  const made = ldap.createUser(name, { invent: false, attributes: {
    givenName: 'Wst', sn: 'Own', mail: name + '@example.test',
    cn: name
  } });
  const dn = made && made.ok === true ? String(made.dn || '') : '';
  log.debug('Leaving makePerson().');
  return { made: made, dn: dn, username: name };
}

function makeAgent(owner, purpose) {
  log.debug('Entering makeAgent().');
  const made = agents.act('create', {
    owner: owner, sponsor: owner, purpose: purpose
  }, 'wst-own-admin');
  const created = made && made.agent;
  const id = created && created.id ? String(created.id) : '';
  let activated = null;
  if (id) {
    activated = agents.act('activate', { id: id }, 'wst-own-admin');
  }
  const agent = activated && activated.ok === true ?
    activated.agent : null;
  log.debug('Leaving makeAgent().');
  return { made: made, activated: activated, agent: agent, id: id };
}

function issueClient(agentId, clientId) {
  log.debug('Entering issueClient().');
  const issued = agents.act('issueCredential', {
    id: agentId, kind: 'oauth-client', ref: clientId
  }, 'wst-own-admin');
  log.debug('Leaving issueClient().');
  return issued;
}

function makeApp(identifier, clientId, scopes, audience) {
  log.debug('Entering makeApp().');
  const fields = { oauthClientId: [clientId] };
  const asked = scopes || [];
  if (asked.length) {
    fields.oauthAllowedScope = asked.slice();
    fields.wstrustJwtScope = asked.slice();
  }
  if (audience) {
    fields.wstrustAppliesTo = [audience];
  }
  const protocols = audience ? ['oauth2', 'wstrust'] : ['oauth2'];
  const made = applications.createApplication({
    identifier: identifier,
    protocols: protocols,
    fields: fields
  });
  log.debug('Leaving makeApp().');
  return made;
}

function grantTo(person, delegate, scopes, held, audience) {
  log.debug('Entering grantTo().');
  const made = delegations.grant({
    delegator: person,
    delegate: delegate,
    sponsor: person,
    operations: ['read'],
    scopes: scopes,
    heldScopes: held,
    audiences: [audience],
    expiresAt: FUTURE
  });
  const relationship = made && made.ok === true && made.relationship;
  const id = relationship ? String(relationship.id || '') : '';
  log.debug('Leaving grantTo().');
  return { made: made, id: id };
}

function makeHost(displayName, ownerDn, clientId) {
  log.debug('Entering makeHost().');
  const made = hosts.create(admin(), {
    displayName: displayName,
    owners: [ownerDn],
    clientId: clientId
  });
  const host = made && made.ok === true && made.host;
  const id = host ? String(host.id || '') : '';
  log.debug('Leaving makeHost().');
  return { made: made, id: id };
}

function openSession(agentId, delegationId, audience) {
  log.debug('Entering openSession().');
  const opened = sessions.open({
    agentId: agentId,
    delegationId: delegationId,
    audience: audience
  });
  const row = opened && opened.ok === true && opened.session;
  const id = row ? String(row.id || '') : '';
  log.debug('Leaving openSession().');
  return { opened: opened, id: id };
}

function project(engine, subject, requester, audience, tokenId) {
  log.debug('Entering project().');
  const auth = {
    subject: subject,
    delegation: {
      element: 'ActAs',
      requester: requester,
      tokenId: tokenId
    }
  };
  let failed = '';
  let projected = null;
  try {
    projected = engine.projectDelegation(auth, audience, JWT);
  } catch (e) {
    // projectDelegation has to answer. A throw that escapes is not
    // the non-agent success, and the case records it.
    log.debug('Caught in project(): ' + ((e && e.message) || e));
    failed = (e && e.message) || String(e);
  }
  log.debug('Leaving project().');
  return { failed: failed, projected: projected };
}

function holdsClient(agentId, clientId) {
  log.debug('Entering holdsClient().');
  const listed = agents.list({ agent: agentId });
  const agent = listed && listed.agent;
  const rows = agent && agent.credentials;
  const list = Array.isArray(rows) ? rows : [];
  let yes = false;
  list.forEach(function (row) {
    const open = !!(row && row.kind === 'oauth-client' &&
      row.ref === clientId &&
      (row.status === 'active' || row.status === 'inactive'));
    if (open) {
      yes = true;
    }
  });
  log.debug('Leaving holdsClient().');
  return yes;
}

function plantDocument(clientId) {
  log.debug('Entering plantDocument().');
  const document = {
    credentials: [{
      id: 'wst-plant-3028',
      kind: 'oauth-client',
      ref: clientId,
      status: 'active',
      rotatedFrom: '',
      history: [{
        at: FUTURE,
        actor: 'wst-own-admin',
        act: 'issue',
        from: '',
        to: 'active'
      }]
    }],
    attestations: []
  };
  log.debug('Leaving plantDocument().');
  return document;
}

function plantClient(agentId, clientId) {
  log.debug('Entering plantClient().');
  const read = credentials.agentStore('readAgentEntry', [agentId]);
  const stored = read && read.attributes;
  let wrote = false;
  if (stored) {
    const attributes = {};
    Object.keys(stored).forEach(function (name) {
      if (name.toLowerCase() !== 'stsagentcredential') {
        attributes[name] = stored[name].slice();
      }
    });
    attributes.stsAgentCredential = [
      JSON.stringify(plantDocument(clientId))];
    wrote = credentials.agentStore('writeAgentEntry',
      [agentId, attributes]) === true;
  }
  log.debug('Leaving plantClient().');
  return { read: !!stored, wrote: wrote };
}

function overlap(confirmation, scope, clientId, audience) {
  log.debug('Entering overlap().');
  const scopes = confirmation && confirmation.scopes;
  const one = !!(scopes && scopes.length === 1 && scopes[0] === scope);
  const foreign = scope === ALLOWED ? EXTRA : OTHER_SCOPE;
  const clean = !!(scopes && scopes.indexOf(foreign) < 0);
  const listed = confirmation && confirmation.audiences;
  let audiencesOk = true;
  if (listed && listed.length) {
    audiencesOk = listed.length === 1 && listed[0] === audience;
  }
  const notClient = !!(confirmation &&
    confirmation.subject !== clientId &&
    confirmation.actor !== clientId &&
    confirmation.relationshipId !== clientId &&
    confirmation.sessionId !== clientId);
  log.debug('Leaving overlap().');
  return one && clean && notClient && audiencesOk;
}

function unchanged(answer) {
  log.debug('Entering unchanged().');
  const yes = !!(answer && answer.ok === true &&
    answer.applies === false && answer.errorCode === '' &&
    answer.why === '' && answer.confirmation === null);
  log.debug('Leaving unchanged().');
  return yes;
}

function missingRelationship(t, engine, world) {
  log.debug('Entering missingRelationship().');
  t.log.info('=== 1. no relationship is the projection refusal ===');
  const got = project(engine, world.person.dn, CLIENT, AUDIENCE,
    'rst-wst-own-1');
  const answer = got.projected;
  t.check(!got.failed && answer && answer.ok === false &&
    answer.applies === true && answer.errorCode === CODE &&
    answer.errorCode !== HOLD && answer.why === MISSING &&
    answer.why !== HOST && answer.why !== EARLY &&
    answer.confirmation === null,
    '1. one agent, no grant, refuses the missing relationship',
    detail({ failed: got.failed, answer: answer }));
  log.debug('Leaving missingRelationship().');
}

function liveGrant(t, engine, world) {
  log.debug('Entering liveGrant().');
  t.log.info('=== 2. the overlap of the live grant ===');
  const granted = grantTo(world.person.dn, world.urn, [ALLOWED],
    [ALLOWED, EXTRA], AUDIENCE);
  const host = makeHost('wst-own-host-3028', world.person.dn, CLIENT);
  const session = openSession(world.urn, granted.id, AUDIENCE);
  const got = project(engine, world.person.dn, CLIENT, AUDIENCE,
    'rst-wst-own-2');
  const answer = got.projected;
  const confirmation = answer && answer.confirmation;
  t.check(granted.id && host.id && session.id && !got.failed &&
    answer && answer.ok === true && answer.applies === true &&
    answer.errorCode === '' &&
    overlap(confirmation, ALLOWED, CLIENT, AUDIENCE) &&
    confirmation.relationshipId === granted.id &&
    confirmation.sessionId === session.id &&
    confirmation.subject === world.person.dn &&
    confirmation.subject !== world.urn,
    '2. the issued scope is the relationship overlap',
    detail({ grant: granted.made, host: host.made,
      session: session.opened, failed: got.failed, answer: answer }));
  log.debug('Leaving liveGrant().');
}

function plainClient(t, engine, world) {
  log.debug('Entering plainClient().');
  t.log.info('=== 3. a client no agent stores ===');
  const app = makeApp(PLAIN, PLAIN, [], '');
  const got = project(engine, world.person.dn, PLAIN, '',
    'rst-wst-own-3');
  t.check(app && app.ok === true && !got.failed &&
    unchanged(got.projected),
    '3. a client no agent stores is not a refusal',
    detail({ app: app, failed: got.failed, answer: got.projected }));
  // A person has a urn of the same form; only the register tells them apart.
  const entry = ldap.existingUserEntry(world.person.username);
  const uuid = String(((entry && entry.attributes.entryuuid) || [])[0] || '');
  const named = project(engine, urnOf(uuid), PLAIN, '', 'rst-wst-own-3b');
  const agent = project(engine, world.urn, PLAIN, '', 'rst-wst-own-3c');
  t.check(uuid !== '' && !named.failed && unchanged(named.projected) &&
    !agent.failed && !unchanged(agent.projected),
    '3. a person named by urn is not an agent, and an agent is',
    detail({ uuid: uuid, person: named, agent: agent }));
  log.debug('Leaving plainClient().');
}

function twoHolders(t, engine, world) {
  log.debug('Entering twoHolders().');
  t.log.info('=== 4. two agents store the client ===');
  const second = makeAgent(world.person.username, 'wst own second');
  const planted = second.id ?
    plantClient(second.id, CLIENT) : { read: false, wrote: false };
  const firstHolds = holdsClient(world.id, CLIENT);
  const secondHolds = second.id ? holdsClient(second.id, CLIENT) : false;
  const got = project(engine, world.person.dn, CLIENT, AUDIENCE,
    'rst-wst-own-4');
  const answer = got.projected;
  t.check(second.id && planted.wrote && firstHolds && secondHolds &&
    !got.failed && answer && answer.ok === false &&
    answer.applies === true && answer.errorCode === CODE &&
    answer.why === EARLY && answer.confirmation === null,
    '4. two holders refuse before evaluate',
    detail({ second: second.made, planted: planted,
      firstHolds: firstHolds, secondHolds: secondHolds,
      failed: got.failed, answer: answer }));
  log.debug('Leaving twoHolders().');
}

function namedDn(t, engine, world) {
  log.debug('Entering namedDn().');
  t.log.info('=== 5. an agent DN is not replaced ===');
  const named = makeAgent(world.person.username, 'wst own dn');
  const dn = named.agent && named.agent.dn ?
    String(named.agent.dn) : '';
  const app = dn ? makeApp(dn, DN_CLIENT, [DN_SCOPE, OTHER_SCOPE],
    AUD_DN) : null;
  const decoy = makeAgent(world.person.username, 'wst own decoy');
  const issued = decoy.id ? issueClient(decoy.id, DN_CLIENT) : null;
  const decoyUrn = decoy.id ? urnOf(decoy.id) : '';
  const own = dn ? grantTo(world.person.dn, dn, [DN_SCOPE],
    [DN_SCOPE, OTHER_SCOPE], AUD_DN) : { made: null, id: '' };
  const other = decoyUrn ? grantTo(world.person.dn, decoyUrn,
    [OTHER_SCOPE], [DN_SCOPE, OTHER_SCOPE], AUD_DN) :
    { made: null, id: '' };
  const host = makeHost('wst-dn-host-3028', world.person.dn, DN_CLIENT);
  const ownSession = openSession(dn, own.id, AUD_DN);
  const otherSession = openSession(decoyUrn, other.id, AUD_DN);
  // While the client is another agent's credential, who asks is not certain.
  const mixed = project(engine, world.person.dn, dn, AUD_DN,
    'rst-wst-own-5a').projected;
  t.check(mixed && mixed.ok === false && mixed.applies === true &&
    mixed.errorCode === 'STS-AGENT-0352' && !mixed.confirmation,
    '5. a client that is another agent\'s credential is refused',
    detail(mixed));
  const held = decoy.id && issued ? agents.list({ agent: decoy.id })
    .agent.credentials.filter((one) => one.ref === DN_CLIENT)[0] : null;
  const freed = agents.act('revokeCredential', { id: decoy.id,
    credential: held && held.id }, 'the-admin');
  const got = project(engine, world.person.dn, dn, AUD_DN,
    'rst-wst-own-5');
  const answer = got.projected;
  const confirmation = answer && answer.confirmation;
  t.check(dn && dn !== DN_CLIENT && app && app.ok === true &&
    issued && issued.ok === true && freed && freed.ok === true &&
    own.id && other.id && host.id && ownSession.id &&
    otherSession.id && !got.failed && answer &&
    answer.ok === true && answer.applies === true &&
    overlap(confirmation, DN_SCOPE, DN_CLIENT, AUD_DN) &&
    confirmation.relationshipId === own.id &&
    confirmation.relationshipId !== other.id &&
    confirmation.sessionId === ownSession.id &&
    confirmation.subject === world.person.dn &&
    confirmation.subject !== dn,
    '5. the requester DN stays that agent',
    detail({ named: named.made, app: app, decoy: decoy.made,
      issued: issued, own: own.made, other: other.made,
      host: host.made, failed: got.failed, answer: answer }));
  log.debug('Leaving namedDn().');
}

function run(t) {
  log.debug('Entering run().');
  const engine = engineOf();
  const person = makePerson(personName('p'));
  const app = makeApp(CLIENT, CLIENT, [ALLOWED, EXTRA], AUDIENCE);
  const built = makeAgent(person.username, 'wst own client');
  const issued = built.id ? issueClient(built.id, CLIENT) : null;
  const urn = built.id ? urnOf(built.id) : '';
  const held = built.id ? holdsClient(built.id, CLIENT) : false;
  t.check(person.dn && app && app.ok === true && built.id &&
    built.agent && built.agent.dn && issued && issued.ok === true &&
    held && urn.indexOf(built.id) > 0,
    'the client is stored on one agent',
    detail({ person: person.made, app: app, made: built.made,
      activated: built.activated, issued: issued }));
  const world = { person: person, id: built.id, urn: urn };
  missingRelationship(t, engine, world);
  liveGrant(t, engine, world);
  plainClient(t, engine, world);
  twoHolders(t, engine, world);
  namedDn(t, engine, world);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_wstrust_own_client',
  describe: 'an agent authenticating as its own OAuth client still ' +
    'needs a live relationship (#3028)',
  run: require('./tools/operation_classes').during('read=read',
    run)
};
