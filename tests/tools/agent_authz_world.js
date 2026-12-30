// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authz_world.js
//
// ---------------------------------------------------------------------------
// AN AGENT THAT MAY ACT, for the tests of its authorization (#3028, section
// 10): people, a registered and active agent with an OAuth client, the host
// that client runs on, delegations and execution sessions, all written
// through the real registers. A test takes one thing away and asks again.
//
// `inRealm()` runs a body in a trust realm of its own, so a policy it edits
// is nobody else's, and removes the realm.
// ---------------------------------------------------------------------------

const nodeCrypto = require('crypto');

const log = require('bunyan').createLogger({
  name: 'agent_authz_world', level: process.env.LOG_LEVEL || 'info' });

const FUTURE = '2099-01-01T00:00:00Z';
const RESOURCE = 'https://payroll.example/api';

// The registers, once the directory that holds them is there.
function registers() {
  log.debug('Entering registers().');
  require('../../common/app');
  const ldap = require('../../ldap/ldap_server');
  const out = {
    ldap: ldap,
    realms: require('../../common/realms'),
    applications: require('../../common/applications'),
    agents: require('../../common/agents'),
    delegations: require('../../common/agent_delegations'),
    sessions: require('../../common/agent_sessions'),
    hosts: require('../../common/agent_hosts'),
    holds: require('../../common/agent_holds'),
    facts: require('../../risk/agent_facts'),
    store: require('../../xacml/xacml_store'),
    templates: require('../../xacml/xacml_templates'),
    xml: require('../../xacml/xacml_xml'),
    policy: require('../../xacml/agent_tool_policy'),
    decision: require('../../authzen/agent_decision'),
    errorCodes: require('../../common/error_codes')
  };
  log.debug('Leaving registers().');
  return out;
}

function must(result, what) {
  log.debug('Entering must(). ' + what);
  if (!result || result.ok === false) {
    log.debug('Leaving must(). Refused.');
    throw new Error('fixture: ' + what + ': ' + JSON.stringify(result));
  }
  log.debug('Leaving must().');
  return result;
}

// Runs `body(realm)` in a realm of its own, with the directory's domain in
// `realm.domain`.
async function inRealm(k, name, body) {
  log.debug('Entering inRealm(). ' + name);
  const id = name + nodeCrypto.randomBytes(3).toString('hex');
  const made = must(k.realms.create({ id: id, name: id,
    domain: id + '.example', description: 'Created by a test' }), 'realm');
  try {
    log.debug('Leaving inRealm().');
    return await k.realms.run(made.realm, function () {
      // An operation with no class needs an approval.
      must(require('../../common/config').setOverride(
        'agents.operationClasses',
        'read=read,list=read,openid=read'), 'classes');
      return body(made.realm);
    });
  } finally {
    k.realms.remove(id);
  }
}

function person(k, name) {
  log.debug('Entering person(). ' + name);
  k.ldap.createUser(name, { invent: false, attributes: {
    givenName: 'Test', sn: name, cn: name, mail: name + '@example.test' } });
  const who = k.agents.person(name);
  if (!who || who.kind !== 'person') {
    throw new Error('fixture: no person ' + name);
  }
  log.debug('Leaving person().');
  return { name: name, dn: who.dn, sub: who.subject };
}

function application(k, client) {
  log.debug('Entering application(). ' + client);
  must(k.applications.createApplication({ identifier: client,
    kind: 'oauth2-client', name: client, fields: {
      oauthClientId: [client] } }), 'application');
  log.debug('Leaving application().');
}

// An active agent. `client` false registers one with no OAuth client, and
// `host` false leaves its client on no host.
function agent(k, owner, options) {
  log.debug('Entering agent().');
  const o = options || {};
  const id = must(k.agents.act('create', { owner: owner.name,
    sponsor: owner.name, purpose: 'test',
    capabilities: o.capabilities || [] }, 'the-admin'), 'agent').agent.id;
  must(k.agents.act('activate', { id: id }, 'the-admin'), 'activate');
  const client = 'client-' + nodeCrypto.randomBytes(4).toString('hex');
  let host = '';
  if (o.client !== false) {
    application(k, client);
    must(k.agents.act('issueCredential', { id: id, kind: 'oauth-client',
      ref: client }, 'the-admin'), 'credential');
    if (o.host !== false) {
      host = must(k.hosts.create({ administrator: true, name: 'the-admin' },
        { displayName: 'host', owners: [owner.dn], clientId: client }),
      'host').host.id;
    }
  }
  log.debug('Leaving agent().');
  return { id: id, urn: 'urn:uuid:' + id, client: client, host: host,
           dn: 'cn=' + id + ',ou=agents,' +
             owner.dn.split(',').slice(2).join(',') };
}

function grant(k, from, to, terms) {
  log.debug('Entering grant().');
  const made = must(k.delegations.grant(Object.assign({
    delegator: from, delegate: to, sponsor: from, scopes: ['openid'],
    audiences: [RESOURCE], resources: [RESOURCE], operations: ['read'],
    approval: 'none', expiresAt: FUTURE }, terms || {})), 'grant');
  log.debug('Leaving grant().');
  return made.relationship;
}

function session(k, urn, relationshipId, audience) {
  log.debug('Entering session().');
  const made = must(k.sessions.open({ agentId: urn,
    delegationId: relationshipId, audience: audience || RESOURCE }),
  'session');
  log.debug('Leaving session().');
  return made.session.id;
}

// One owner, one agent, one delegation and one session, ready to act.
function ready(k, terms) {
  log.debug('Entering ready().');
  const run = nodeCrypto.randomBytes(3).toString('hex');
  const owner = person(k, 'owner-' + run);
  const it = agent(k, owner, { capabilities: ['payroll.pay'] });
  const relationship = grant(k, owner.dn, it.urn, terms);
  // For the usual service, or the first the terms name instead.
  const named = (terms || {}).audiences || [];
  const at = named.length && named.indexOf(RESOURCE) < 0 ? named[0] : '';
  const out = { owner: owner, agent: it, relationship: relationship.id,
                session: session(k, it.urn, relationship.id, at) };
  log.debug('Leaving ready().');
  return out;
}

// The agent decision on one question: `{ permit, code, why, facts }`, or
// null when the subject is not an agent.
function ask(k, subject, over, caller) {
  log.debug('Entering ask().');
  const o = over || {};
  const answer = (o.decision || k.decision).decide({
    subject: typeof subject === 'string'
      ? { type: 'agent', id: subject } : subject,
    action: { name: o.operation || 'read' },
    resource: { type: 'api', id: o.resource || RESOURCE },
    agent: o.named || null }, caller || { kind: 'pep', name: 'a-pep',
                                          clientId: '' }, o.asker);
  log.debug('Leaving ask().');
  return answer ? Object.assign({ facts: answer.facts }, answer.verdict)
    : null;
}

// Rewrites the realm's agent policy from its template.
function editPolicy(k, params, options) {
  log.debug('Entering editPolicy().');
  const built = must(k.templates.build(k.policy.POLICY_NAME, params || {},
    { name: k.policy.POLICY_NAME }), 'template');
  must(k.store.write(k.policy.POLICY_NAME, k.xml.writePolicy(built.policy),
    Object.assign({ enabled: true, isRoot: false }, options || {})),
  'policy');
  log.debug('Leaving editPolicy().');
}

// A token exchange by the agent's own client, for its owner. `method` is the
// server's; the default leaves out what the token endpoint adds around it.
function exchange(w, over, method) {
  log.debug('Entering exchange().');
  const oauth2 = require('../../oauth-oidc/oauth2');
  const server = new oauth2.OAuth2Server(oauth2.OAuth2Server.defaultDeps());
  log.debug('Leaving exchange().');
  return server[method || 'projectTokenExchange'](Object.assign({
    grant: 'urn:ietf:params:oauth:grant-type:token-exchange',
    clientId: w.agent.client, ownSubject: true,
    subject: { sub: w.owner.name, username: w.owner.name,
               jti: 'jti-' + nodeCrypto.randomUUID() },
    scope: 'openid', audiences: [RESOURCE],
    resources: [RESOURCE] }, over || {}));
}

// The doors that issue on a delegation, each answering the code it refused
// with, or '' for a token.
function doorsOf(w) {
  log.debug('Entering doorsOf().');
  const renewal = require('../../oauth-oidc/agent_renewal');
  const gnap = require('../../gnap/gnap_grants');
  const wst = require('../../ws-trust/wstrust');
  const app = require('../../common/applications').get(w.agent.client);
  const claims = { agentId: w.agent.urn, relationshipId: w.relationship,
                   sessionId: w.session };
  const out = {
    'token exchange': async function () {
      const got = await exchange(w);
      return got.refused ? got.code : '';
    },
    'GNAP': async function () {
      const got = new gnap.GnapGrants(gnap.GnapGrants.defaultDeps())
        .projectDerived({ client: { identifier: w.agent.client,
          instanceId: w.agent.client } }, app,
        { sub: w.owner.name, username: w.owner.name,
          jti: 'jti-' + nodeCrypto.randomUUID() },
        [{ access: [{ type: 'api', actions: ['openid'],
                      locations: [RESOURCE] }] }], {}, '');
      return got.ok ? '' : got.code;
    },
    'WS-Trust': async function () {
      const got = new wst.WsTrust(wst.WsTrust.defaultDeps())
        .projectDelegation({ subject: w.owner.name, delegation: {
          element: 'ActAs', requester: w.agent.client } },
        RESOURCE, 'urn:ietf:params:oauth:token-type:jwt');
      return got.ok ? '' : got.errorCode;
    },
    'refresh': async function () {
      const got = renewal.refusal(Object.assign({ renews: {
        scopes: ['openid'], targets: [RESOURCE] } }, claims),
      [w.agent.client]);
      return got ? got.code : '';
    },
    'use': async function () {
      return renewal.ended(Object.assign({ scope: 'openid',
        aud: RESOURCE, sts_agent: w.agent.urn }, claims)) || '';
    }
  };
  log.debug('Leaving doorsOf().');
  return out;
}

module.exports = {
  FUTURE: FUTURE,
  RESOURCE: RESOURCE,
  registers: registers,
  must: must,
  inRealm: inRealm,
  person: person,
  application: application,
  agent: agent,
  grant: grant,
  session: session,
  ready: ready,
  ask: ask,
  exchange: exchange,
  doorsOf: doorsOf,
  editPolicy: editPolicy
};
