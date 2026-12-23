// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_token_standing.js
//
// ===========================================================================
// A STANDING APPROVAL IS NOT A CLAIM (#3028, section 13), in process.
//
// `projectTokenExchange()` once ran whatever approval the SUBJECT TOKEN
// named. This holds that it does not: with standing approval on and an
// approval that would match, a claim naming it neither runs it nor stands in
// for the approval the delegation requires.
// ===========================================================================

delete process.env.CONFIG_FILE;

const oauth2 = require('../oauth-oidc/oauth2');
const hosts = require('../common/agent_hosts');
const exchange = require('../oauth-oidc/agent_exchange');
const facts = require('../risk/agent_facts');
const delegations = require('../common/agent_delegations');
const agents = require('../common/agents');
const policy = require('../common/delegation_policy');
const standing = require('../common/agent_standing');

const log = require('bunyan').createLogger({ name: 'agent_token_standing',
  level: process.env.LOG_LEVEL || 'info' });

const AGENT = 'urn:uuid:55555555-5555-4555-8555-555555555555';
const PAY = 'https://api.example/pay';

async function cases(t, state) {
  log.debug('Entering cases().');
  const server = new oauth2.OAuth2Server(
    oauth2.OAuth2Server.defaultDeps());
  const project = function () {
    return Promise.resolve(server.projectTokenExchange({
      grant: 'urn:ietf:params:oauth:grant-type:token-exchange',
      clientId: 'standing-client', scope: 'pay', audiences: [PAY],
      actorClaims: { sub: AGENT },
      subject: { sub: 'ada', standingApprovalId: 'stand-1' } }));
  };
  const refused = await project();
  t.check(refused.refused === true && refused.code === 'STS-AGENT-0490' &&
    state.runs === 0, 'a claim that names a standing approval is no approval',
  JSON.stringify([refused, state.runs]));
  state.approval = 'none';
  const plain = await project();
  t.check(plain.refused === false && plain.approved === undefined &&
    state.runs === 0, 'and where none is required, it runs nothing',
  JSON.stringify([plain, state.runs]));
  log.debug('Leaving cases().');
}

async function run(t) {
  log.debug('Entering run().');
  const state = { approval: 'ciba', runs: 0 };
  const undo = [];
  const stub = function (object, name, fn) {
    const had = Object.prototype.hasOwnProperty.call(object, name);
    const was = object[name];
    object[name] = fn;
    undo.push(function () {
      if (had) {
        object[name] = was;
      } else {
        delete object[name];
      }
    });
  };
  stub(hosts, 'hostForClient', function () {
    return 'host-1';
  });
  stub(agents, 'agentForOauthClient', function () {
    return { ok: true, agentId: '' };
  });
  stub(policy, 'agentParty', function (text) {
    return text === AGENT;
  });
  stub(delegations, 'live', function () {
    return { ok: true, relationship: { id: 'rel-standing', delegate: AGENT,
      approval: state.approval, status: 'active' } };
  });
  stub(exchange, 'evaluate', function () {
    return { ok: true, applies: true, scopes: ['pay'], audiences: [PAY],
             sessionId: 's', relationshipId: 'rel-standing' };
  });
  stub(facts, 'evaluate', function () {
    return { ok: true, level: 'LOW' };
  });
  stub(standing, 'take', function () {
    state.runs += 1;
    return Promise.resolve({ ok: true, run: state.runs });
  });
  try {
    await cases(t, state);
  } finally {
    undo.reverse().forEach(function (one) {
      one();
    });
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_token_standing',
  describe: 'a standing approval named by a subject token approves nothing ' +
            '(#3028)',
  run: run
};
