// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_wstrust_session.js
//
// ===========================================================================
// WS-TRUST SETTLES THE EXECUTION SESSION (#3028).
//
// projectDelegation over the real register, relationships, hosts and
// session store; only the application register is a fixture. ActAs with no
// session named runs in the live one, and opens one where there is none. A
// second live session does not refuse it, and the RST can name either. A
// session that has ended, another agent's, and one no store holds are
// refused and are not replaced.
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const wstrust = require('../ws-trust/wstrust');
const ldap = require('../ldap/ldap_server');
const agents = require('../common/agents');
const applications = require('../common/applications');
const delegations = require('../common/agent_delegations');
const hosts = require('../common/agent_hosts');
const sessions = require('../common/agent_sessions');

const log = require('bunyan').createLogger({
  name: 'agent_wstrust_session',
  level: process.env.LOG_LEVEL || 'info'
});

const BASE = 'dc=example,dc=com';
const PERSON = 'wss3028-alice';
const PERSON_DN = 'uid=' + PERSON + ',ou=users,' + BASE;
const APP = 'wss3028-app';
const CLIENT = 'wss3028-client';
const AUDIENCE = 'https://tools.example/wss3028';
const TERMS = { operations: ['read'], scopes: ['pay.read'], heldScopes: ['pay.read'],
  audiences: [AUDIENCE], expiresAt: '2099-01-01T00:00:00Z' };

function agent(t, name, clientId) {
  log.debug('Entering agent().');
  const made = agents.act('create', { owner: PERSON, sponsor: PERSON,
    purpose: name }, 'the-admin');
  const id = made && made.agent ? made.agent.id : '';
  const on = agents.act('activate', { id: id }, 'the-admin');
  const urn = 'urn:uuid:' + id;
  let credential = { ok: true };
  if (clientId) {
    // The application registers its client id, which finds the host
    // (#3521).
    applications.createApplication({ identifier: clientId,
      protocols: ['oauth2'], fields: { oauthClientId: [clientId] } });
    agents.act('issueCredential', { id: id, kind: 'oauth-client',
      ref: clientId }, 'the-admin');
    const held = agents.list({ agent: id }).agent.credentials[0];
    credential = { ok: !!held && held.status === 'active' };
  }
  const row = delegations.grant(Object.assign({ delegator: PERSON_DN,
    delegate: urn, sponsor: PERSON_DN, operations: ['read'] }, TERMS));
  t.check(on && on.ok === true && credential && credential.ok === true &&
    row && row.ok === true, 'fixture: ' + name,
    JSON.stringify([made, credential, row]));
  log.debug('Leaving agent().');
  return { urn: urn, relationship: row && row.relationship };
}

function engineOf() {
  log.debug('Entering engineOf().');
  const deps = wstrust.WsTrust.defaultDeps();
  const none = function () {
    return null;
  };
  deps.applications = { forClientId: none, forAppliesTo: none,
    get: function (name) {
      return name === APP ? { identifier: APP,
        fields: { oauthClientId: CLIENT } } : null;
    } };
  log.debug('Leaving engineOf().');
  return new wstrust.WsTrust(deps);
}

function actAs(engine, named) {
  log.debug('Entering actAs().');
  const delegation = { element: 'ActAs', requester: APP, tokenId: '' };
  if (named) {
    delegation.agentSession = named;
  }
  const out = engine.projectDelegation({ subject: PERSON,
    delegation: delegation }, AUDIENCE, '');
  log.debug('Leaving actAs().');
  return out;
}

function sessionOf(answer) {
  log.debug('Entering sessionOf().');
  const id = answer && answer.ok === true && answer.confirmation
    ? answer.confirmation.sessionId : '';
  log.debug('Leaving sessionOf().');
  return id;
}

function open(held) {
  log.debug('Entering open().');
  const opened = sessions.open({ agentId: held.urn,
    delegationId: held.relationship.id, audience: AUDIENCE });
  log.debug('Leaving open().');
  return opened.ok === true ? opened.session.id : JSON.stringify(opened);
}

function run(t) {
  log.debug('Entering run().');
  ldap.createUser(PERSON, { invent: false, attributes: {
    cn: 'Session Owner', sn: 'Owner' } });
  const mine = agent(t, 'wss3028 mine', CLIENT);
  const other = agent(t, 'wss3028 other', '');
  const host = hosts.create({ dn: PERSON_DN, name: 'wss3028-admin',
    administrator: true, realm: 'example' }, {
    displayName: 'wss3028 host', owners: [PERSON_DN], clientId: CLIENT });
  t.check(host && host.ok === true, 'fixture: the host',
    JSON.stringify(host));
  const engine = engineOf();
  const first = actAs(engine);
  const opened = sessionOf(first);
  t.check(!!opened && sessions.get(opened).session.live === true &&
    sessionOf(actAs(engine)) === opened,
    '1. with none live one is opened, and the next request runs in it',
    JSON.stringify(first));
  const second = open(mine);
  const either = sessionOf(actAs(engine));
  t.check(second !== opened && (either === opened || either === second),
    '2. a second live session does not refuse the request', either);
  t.check(sessionOf(actAs(engine, opened)) === opened &&
    sessionOf(actAs(engine, second)) === second,
    '3. the request can name either');
  const foreign = actAs(engine, open(other));
  const unknown = actAs(engine, 'no-such-session');
  sessions.terminate(second);
  const ended = actAs(engine, second);
  t.check([foreign, unknown, ended].every(function (one) {
    return one.ok === false && one.applies === true && !one.confirmation &&
      /^STS-AGENT-/.test(one.errorCode);
  }), '4. another agent\'s, an unknown and an ended session are refused',
    JSON.stringify([foreign, unknown, ended]));
  t.check(sessionOf(actAs(engine)) === opened,
    '5. one session ended leaves the other');
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_wstrust_session',
  describe: 'WS-Trust runs an agent in its live session, or in the one ' +
    'the request names, and refuses an ended one (#3028)',
  run: require('./tools/operation_classes').during('read=read',
    run)
};
