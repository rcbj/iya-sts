// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_lab_kit.js
//
// ---------------------------------------------------------------------------
// THE COMPANION'S AGENT LAB, SET UP FOR ONE REALM (#3028, section 11).
//
// Makes a realm with a person, a web application they sign in to, four agents
// the lab plays, the gateway's own agent, the client that asks AuthZEN, and
// four tools. Every client of the lab's authenticates with the key `_setup`
// made for it, registered here as its JWKS. Three more agents' secrets are
// this side's, for what a job has to try with its own hands: `own`, `beside`,
// which `own` delegates to as it does to the gateway, and `apart`, which the
// person delegated to directly.
//
// Not a job. The companion is the container of the stack; `STS_COMPANION_URL`
// says where, and `declines()` is the skip where a run has none.
// ---------------------------------------------------------------------------

const assert = require('assert');
const fs = require('fs');
const HttpStatus = require('../../common/http_status');
const kit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const registry = require('./sts_applications.js');
const expectation = require('./expectation.js');

const log = require('bunyan').createLogger({ name: 'agent_lab_kit',
  level: process.env.LOG_LEVEL || 'info' });

const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
// What an agent may ask for at the gateway, as a permission of the gateway's.
const ENTER = 'agl.enter';
const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';
const TXN_TOKEN = 'urn:ietf:params:oauth:token-type:txn_token';
const COMPANION = String(process.env.STS_COMPANION_URL || '')
  .replace(/\/+$/, '');
const TOOLS = [['directory.search', 'search'], ['notes.read', 'read'],
  ['orders.send', 'send'], ['vault.open', 'open']];
// In no delegation.
const OUTSIDE = 'vault.open';

// The realm's own policy lets every AuthZEN question through, so what the
// agents are refused is the agent policy's.
const OPEN = [
  'namespace agl {',
  '    attribute protocol { category = environmentCat',
  '        id = "urn:sts:xacml:protocol" type = string }',
  '    policy open {',
  '        apply firstApplicable',
  '        target clause protocol == "authzen"',
  '        rule all { permit }',
  '    }',
  '}'].join('\n');

// True, having said so, where this run has no companion.
function declines() {
  log.debug('Entering declines().');
  if (!COMPANION) {
    expectation.declineToRun(log, 'this run has no companion ' +
      '(STS_COMPANION_URL is unset). ./run-tests.sh starts one in every ' +
      'local mode.');
  }
  log.debug('Leaving declines().');
  return !COMPANION;
}

// The run's trust anchors, which no companion image can hold.
function anchors() {
  log.debug('Entering anchors().');
  const file = String(process.env.NODE_EXTRA_CA_CERTS || '');
  log.debug('Leaving anchors().');
  return file ? fs.readFileSync(file, 'utf8') : '';
}

/**
 * Makes the realm and sets the lab up for it.
 *
 * @param root - the service's base URL
 * @param realm - the realm to make
 * @param [how] - `application: true`: the gateway is an application that
 *   each agent's own names in `oauthDownstreamDelegationActor`, and no agent.
 *   It has no host and nobody delegates to it
 * @returns the lab: its agents, tools and the ways to use them
 */
async function lab(root, realm, how) {
  log.debug('Entering lab(). ' + realm);
  const base = root + '/realm/' + realm;
  const applied = !!how && how.application === true;
  const stamp = kit.stamp();
  const secrets = {};
  const username = 'agl-p-' + stamp;
  const password = 'Agent-' + kit.stamp() + '-9a!B';
  const web = 'agl-web-' + stamp;
  const site = 'https://' + web + '.example.com/';
  const redirect = site + 'callback';
  const pep = 'agl-pep-' + stamp;
  const gateway = 'https://agl-gateway-' + stamp + '.example.com/';
  const enter = gateway + ENTER;
  const tools = TOOLS.map(function (one) {
    const audience = 'https://' + one[0].replace('.', '-') + '-' + stamp +
      '.example.com/';
    return { name: one[0], description: 'To ' + one[1] + '.',
      audience: audience, resource: audience,
      scope: audience + one[1], permission: one[1],
      operation: one[1] };
  });
  const within = tools.filter(function (one) {
    return one.name !== OUTSIDE;
  });
  // The gateway's own permission for a tool. An agent whose Transaction Token
  // goes through to the tool asks the gateway for it: a Transaction Token has
  // no scope its access token has not.
  const through = function (tool) {
    log.debug('Entering through().');
    log.debug('Leaving through().');
    return gateway + tool.permission;
  };
  const permissions = tools.map(function (one) {
    return one.scope;
  }).concat(enter, tools.map(through));
  const clientOf = function (name) {
    log.debug('Entering clientOf().');
    log.debug('Leaving clientOf().');
    return 'agl-' + name + '-' + stamp;
  };
  const played = ['worker', 'helper', 'careful'];
  const others = ['own', 'signer', 'beside', 'apart'];
  // Where an agent is handed a token of another agent's.
  const addressOf = function (name) {
    log.debug('Entering addressOf().');
    log.debug('Leaving addressOf().');
    return 'https://' + clientOf(name) + '.example.com';
  };
  // The API behind an address: the gateway is the agent that is one.
  const apiOf = function (tool) {
    log.debug('Entering apiOf().');
    log.debug('Leaving apiOf().');
    return clientOf('for-' + tool.name.replace('.', '-'));
  };

  async function setup(changed) {
    log.debug('Entering setup().');
    const r = await kit.call('POST', COMPANION + '/agent-lab/_setup',
      Object.assign({ lab: realm, base: base, caPem: anchors(),
        gateway: { audience: gateway, scope: enter,
                   client: clientOf('gateway'),
                   pep: pep }, tools: tools,
        agents: played.map(function (name) {
          return { name: name, client: clientOf(name),
                   audience: addressOf(name) };
        }) }, changed || {}));
    log.debug('Leaving setup(). ' + r.status);
    return r;
  }

  async function application(identifier, jwk, fields) {
    log.debug('Entering application(). ' + identifier);
    secrets[identifier] = 'Secret-' + kit.stamp() + kit.stamp();
    await kit.admin(base, '/applications/create', { identifier: identifier,
      kind: 'oauth2-client', name: identifier, protocols: ['oauth2', 'oidc'],
      fields: Object.assign({ oauthClientId: [identifier],
        oauthConfidential: 'TRUE',
        oauthAllowedScope: permissions.concat('openid'),
        oauthDelegatedPermission: permissions }, jwk ? {
        oauthTokenEndpointAuthMethod: 'private_key_jwt',
        oauthJwks: JSON.stringify({ keys: [jwk] }) } : {
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthClientSecret: secrets[identifier] }, fields) });
    log.debug('Leaving application().');
  }

  function token(identifier, form) {
    log.debug('Entering token(). ' + form.grant_type);
    log.debug('Leaving token().');
    return kit.call('POST', base + '/oauth2/token', new URLSearchParams(
      Object.assign({ client_id: identifier,
        client_secret: secrets[identifier] }, form)));
  }

  function taken(r, what) {
    log.debug('Entering taken().');
    assert.ok(r.status === HttpStatus.OK && r.json.access_token,
      what + ': ' + r.status + ' ' + r.text.slice(0, 400));
    log.debug('Leaving taken().');
    return r.json.access_token;
  }

  // The person's own token: for the web application, or for the one address
  // named, with that API's permission. One an agent exchanged is refused to
  // another.
  async function signIn(audience) {
    log.debug('Entering signIn().');
    const named = tools.filter(function (one) {
      return one.audience === audience;
    })[0];
    const scope = named ? named.scope : audience === gateway ? enter
      : 'openid';
    const granted = await chain.authorizationCode(base, { clientId: web,
      redirectUri: redirect, username: username, password: password,
      scope: scope, extra: { resource: audience || site } });
    log.debug('Leaving signIn().');
    return taken(await token(web, { grant_type: 'authorization_code',
      code: granted.code, redirect_uri: redirect,
      code_verifier: granted.verifier }), 'the web application\'s code');
  }

  // The same for one transaction, which its person has to approve: the
  // token, or null while nobody has.
  async function signed(tool, transaction) {
    log.debug('Entering signed().');
    const got = await token(clientOf('signer'), { grant_type: EXCHANGE,
      subject_token: await signIn(), subject_token_type: ACCESS_TOKEN,
      resource: tool.audience, scope: tool.scope,
      authorization_details: JSON.stringify([transaction]) });
    log.debug('Leaving signed().');
    return got.json.error === 'authorization_pending' ? null
      : taken(got, 'this side\'s agent, approved');
  }

  // A token of an agent whose secret is here, for the person or for whoever
  // `subject` is the token of.
  async function held(name, audience, scope, subject) {
    log.debug('Entering held(). ' + name);
    const from = subject || await signIn();
    log.debug('Leaving held().');
    return taken(await token(clientOf(name), { grant_type: EXCHANGE,
      subject_token: from, subject_token_type: ACCESS_TOKEN,
      resource: audience, scope: scope }), 'this side\'s agent ' + name);
  }

  function own(audience, scope) {
    log.debug('Entering own().');
    log.debug('Leaving own().');
    return held('own', audience, scope);
  }

  // A Transaction Token for the work an access token of `name`'s is part of.
  async function transactionToken(name, access, scope) {
    log.debug('Entering transactionToken(). ' + name);
    log.debug('Leaving transactionToken().');
    return taken(await token(clientOf(name), { grant_type: EXCHANGE,
      requested_token_type: TXN_TOKEN, audience: set.json.issuer,
      subject_token: access, subject_token_type: ACCESS_TOKEN,
      scope: scope }), 'a Transaction Token for ' + name);
  }

  function at(path, body, headers) {
    log.debug('Entering at(). ' + path);
    log.debug('Leaving at().');
    return kit.call(body === undefined ? 'GET' : 'POST',
      COMPANION + '/agent-lab/labs/' + realm + path, body, headers);
  }

  function bearer(value) {
    log.debug('Entering bearer().');
    log.debug('Leaving bearer().');
    return { Authorization: 'Bearer ' + value };
  }

  // Plays a script, or goes on with one: `asked` is `{ run }` then.
  async function run(name, asked) {
    log.debug('Entering run(). ' + name);
    const r = await at('/agents/' + name + '/run', asked);
    assert.ok(r.status === HttpStatus.OK && r.json.ran === true,
      name + ' ' + asked.script + ': ' + r.status + ' ' +
      r.text.slice(0, 400));
    assert.ok(r.text.indexOf('eyJ') < 0, 'a token was answered');
    log.debug('Leaving run().');
    return r.json;
  }

  await kit.admin(root, '/realms/create', { id: realm,
    domain: realm + '.example.net', name: 'agent lab (#3028)',
    overrides: { 'mail.transport': 'off',
                 'authzen.callerAuthentication': 'bearer' } });
  // Every tool's operation runs alone here: which ones ask a person is the
  // delegation's word in these jobs, and not the class's. A permission is the
  // operation of its own name, so each tool's is named as its operation is,
  // and a token approved for `send` keeps the permission to send.
  await kit.classify(base, Array.from(new Set(tools.map(function (one) {
    return one.operation;
  }))).filter(function (one) {
    return one !== 'list';
  }).map(function (one) {
    return one + '=reversible';
  }).concat('list=read', ENTER + '=read').join(','));
  const set = await setup();
  assert.strictEqual(set.status, HttpStatus.OK, 'the lab: ' +
    set.text.slice(0, 400));
  const keys = set.json.keys;

  await registry.ensurePerson(base, username, password);
  const dn = await kit.personDn(base, username);
  // Each API first, because a permission is defined before it is granted. A
  // tool is behind the gateway, and this side's agents reach it alone.
  const door = clientOf('gateway');
  const callers = played.concat(others).map(clientOf);
  for (const one of tools) {
    await application(apiOf(one), null, { oauthAudience: [one.audience],
      oauthPermissionBaseUri: one.audience,
      oauthPermission: [one.permission], oauthDelegatedPermission: [],
      appAllowedToActOnBehalfOf: others.map(clientOf) });
  }
  const receivers = tools.map(apiOf);
  // The gateway takes a token from each agent, and exchanges it for a tool's.
  await application(door, keys[door], { oauthAudience: [gateway],
    oauthPermissionBaseUri: gateway, oauthPermission: [ENTER].concat(
      tools.map(function (one) {
        return one.permission;
      })),
    oauthDelegatedPermission: permissions.filter(function (one) {
      return one.indexOf(gateway) !== 0;
    }),
    oauthGrantType: [EXCHANGE],
    appDelegationSemantics: ['delegation', 'impersonation'],
    appAllowedToActOnBehalfOf: callers,
    appAllowedToDelegateTo: receivers });
  await application(web, null, { oauthRedirectUri: [redirect],
    oauthAudience: [site],
    appAllowedToDelegateTo: receivers.concat(door, callers),
    oauthGrantType: ['authorization_code'], oauthResponseType: ['code'] });

  await application(pep, keys[pep], {
    oauthGrantType: ['client_credentials'], oauthAllowedScope: [],
    oauthDelegatedPermission: [] });
  await kit.admin(base, '/permissions/grant-permission', { client: pep,
    permission: 'urn:sts:authzen-api:authzen:evaluate' });
  const entry = await kit.call('GET', base +
    '/admin-api/applications?application=' + encodeURIComponent(pep));
  await kit.admin(base, '/groups/add-member', { group: 'authzen-peps',
    member: entry.json.dn || (entry.json.application || {}).dn });
  await kit.admin(base, '/xacml/import-alfa', { name: 'agl-open',
                                                alfa: OPEN });
  await kit.admin(base, '/xacml/set-root', { name: 'agl-open' });

  const agents = {};
  for (const name of played.concat(applied ? [] : 'gateway', others)) {
    const client = clientOf(name);
    const peers = played.indexOf(name) >= 0 ? played : others;
    if (client !== door) {
      await application(client, keys[client], {
        oauthAudience: [addressOf(name)],
        oauthGrantType: [EXCHANGE],
        appAllowedToActOnBehalfOf: peers.map(clientOf).filter(
          function (one) {
            return one !== client;
          }),
        appDelegationSemantics: ['delegation', 'impersonation'],
        appAllowedToDelegateTo: receivers.concat(door) });
      if (applied) {
        await kit.admin(base, '/applications/add', { application: client,
          attribute: 'oauthDownstreamDelegationActor', value: door });
      }
    }
    agents[name] = await kit.agent(base, username, client,
                                   name + ' ' + stamp);
    agents[name].host = (await kit.host(base, dn, client)).id;
  }
  const audiences = [gateway, addressOf('helper'), addressOf('beside')].concat(
    within.map(function (one) {
      return one.audience;
    }));
  const covered = within.map(function (one) {
    return one.scope;
  }).concat(enter, within.map(through), 'openid');

  // One delegation, `to` below `from`'s own when it has one.
  async function delegate(from, to, terms) {
    log.debug('Entering delegate(). ' + to);
    const made = await kit.delegate(base, from ? agents[from].urn : dn,
      agents[to].urn, dn, Object.assign({ scopes: covered, heldScopes: covered,
        audiences: audiences, resources: audiences, operations: ['list']
          .concat(within.map(function (one) {
            return one.operation;
          })), approval: 'none', depth: 1 },
      from ? { parent: agents[from].delegation } : {}, terms || {}));
    log.debug('Leaving delegate().');
    return made.id;
  }

  // To the gateway, below an agent's own, where the gateway is an agent.
  const inside = applied ? [] : [agents.gateway.urn];
  const onward = function (from, terms) {
    log.debug('Entering onward(). ' + from);
    log.debug('Leaving onward().');
    return applied ? agents[from].delegation
      : delegate(from, 'gateway', terms);
  };
  agents.worker.delegation = await delegate('', 'worker', { depth: 3,
    delegates: inside.concat(agents.helper.urn) });
  agents.worker.onward = await onward('worker');
  agents.helper.delegation = await delegate('worker', 'helper', { depth: 2,
    delegates: inside });
  await onward('helper');
  agents.careful.delegation = await delegate('', 'careful', { depth: 2,
    delegates: inside });
  await onward('careful', { approval: 'ciba' });
  agents.own.delegation = await delegate('', 'own', { depth: 2,
    delegates: inside.concat(agents.beside.urn) });
  agents.own.onward = await onward('own');
  agents.beside.delegation = await delegate('own', 'beside');
  agents.apart.delegation = await delegate('', 'apart');
  await delegate('', 'signer', { approval: 'ciba' });

  log.debug('Leaving lab().');
  return { base: base, realm: realm, username: username, password: password,
    dn: dn, pep: pep, door: door, gateway: gateway, enter: enter, through: through,
    addressOf: addressOf,
    agents: agents, setup: setup, signIn: signIn,
    own: own, held: held, transactionToken: transactionToken, tools: tools,
    signed: signed, at: at, bearer: bearer, run: run,
    tool: function (name) {
      return tools.filter(function (one) {
        return one.name === name;
      })[0];
    },
    mcp: function (value, method, params, headers) {
      return at('/mcp', { jsonrpc: '2.0', id: 1, method: method,
                          params: params || {} },
      Object.assign(bearer(value), headers));
    },
    calls: async function () {
      return (await at('/_calls')).json.calls;
    } };
}

module.exports = { lab: lab, declines: declines, OUTSIDE: OUTSIDE,
  ENTER: ENTER };
