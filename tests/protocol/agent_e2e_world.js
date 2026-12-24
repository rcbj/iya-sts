// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_e2e_world.js
//
// ---------------------------------------------------------------------------
// THE WORLD OF ONE AGENT SCENARIO IN FRONT OF ONE GATEWAY (#3028): a
// throwaway realm, its people, and the companion's parties set up for it
// (companion/CLAUDE.md, "The agent lab").
//
// `make()` does what is NOT the scenario's subject: the realm, the accounts,
// each party's client, the gateway's own agent and the policy that lets
// AuthZEN questions through to the agent policy. What a scenario is about, a
// person or an administrator does on a page (`agent_e2e_people.js`) through
// the acts it answers: `register()`, `grant()`, `ask()`.
//
// TWO SHAPES OF GATEWAY. One that EXCHANGES is an agent below the caller's
// delegation, and the chain in a tool's token names both. One that does not
// is what the person delegates to and signs in for, and the realm never sees
// the agent behind it. `acting()` answers the agents a tool's token must
// name, so a scenario states its facts once.
//
// Not a job.
// ---------------------------------------------------------------------------

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const HttpStatus = require('../../common/http_status');
const credentials = require('../tools/pep-credential.js');
const kit = require('./agent_job_kit.js');
const registry = require('./sts_applications.js');
const people = require('./agent_e2e_people.js');

const log = require('bunyan').createLogger({ name: 'agent_e2e_world',
  level: process.env.LOG_LEVEL || 'info' });

const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const COMPANION = String(process.env.STS_COMPANION_URL || '')
  .replace(/\/+$/, '');
const CLOSED = /^[a-z][a-z0-9-]*$/;
// What `tools/list` asks a tool's delegation for.
const SEEING = 'list';

// The realm's own policy lets every AuthZEN question through, so what the
// agents are refused is the agent policy's.
const OPEN = [
  'namespace e2e {',
  '    attribute protocol { category = environmentCat',
  '        id = "urn:sts:xacml:protocol" type = string }',
  '    policy open {',
  '        apply firstApplicable',
  '        target clause protocol == "authzen"',
  '        rule all { permit }',
  '    }',
  '}'].join('\n');

function anchors() {
  log.debug('Entering anchors().');
  const file = String(process.env.NODE_EXTRA_CA_CERTS || '');
  log.debug('Leaving anchors().');
  return file ? fs.readFileSync(file, 'utf8') : '';
}

// The words that have the model call one tool with nothing in it.
function trying(tool) {
  log.debug('Entering trying().');
  log.debug('Leaving trying().');
  return 'Only try ' + tool + '.';
}

function s256(value) {
  log.debug('Entering s256().');
  log.debug('Leaving s256().');
  return crypto.createHash('sha256').update(value).digest('base64url');
}

/**
 * Makes the world.
 *
 * @param {string} root - the service's base URL
 * @param {object} spec - the scenario's: `people`, `agents`, `services`,
 *   `peers`, `issuers`, `rules` (the model's), `classes`, `overrides`
 * @param {object} gateway - the adapter (`agent_e2e_gateways.js`)
 * @param {object} state - its `w` is the world once there is a realm, for a
 *   caller that cleans up a world half made
 * @returns {Promise<object>} the world
 */
async function make(root, spec, gateway, state) {
  log.debug('Entering make(). ' + gateway.name);
  const stamp = kit.stamp();
  const id = ('e2e-' + gateway.tag + '-' + stamp).toLowerCase();
  const base = root + '/realm/' + id;
  const host = '-' + stamp + '.example.com';
  const lab = COMPANION + '/agent-lab/labs/' + id;
  const can = gateway.can;
  const w = { id: id, root: root, base: base, lab: lab, stamp: stamp,
    gateway: gateway, spec: spec, people: {}, agents: {}, services: {},
    peers: {}, issuers: {}, anchors: [], secrets: {}, grants: {},
    audience: 'https://gateway' + host, companion: COMPANION,
    model: { name: 'small',
      key: 'sk-provider-' + crypto.randomBytes(20).toString('hex') } };
  const secrets = {};
  const clientOf = function (name) {
    log.debug('Entering clientOf(). ' + name);
    log.debug('Leaving clientOf().');
    return 'e2e-' + name + '-' + stamp;
  };
  const names = [];
  (spec.services || []).forEach(function (one) {
    w.services[one.name] = { name: one.name, client: clientOf(one.name),
      url: lab + '/services/' + one.name + '/mcp', party: 'service:' +
        one.name, tools: one.tools };
    w.services[one.name].audience = can.exchanges
      ? 'https://' + one.name + host : w.services[one.name].url;
    one.tools.forEach(function (tool) {
      names.push(tool.name);
    });
  });
  // A gateway gives a tool a name of its own, and the products differ in
  // what they put in front and which characters they keep.
  assert.ok(names.every(function (name) {
    return CLOSED.test(name);
  }) && new Set(names).size === names.length, 'each tool of a scenario has ' +
    'a name of its own, of small letters, digits and hyphens: ' + names);
  const scopes = Array.from(new Set([].concat.apply([],
    (spec.services || []).map(function (one) {
      return one.tools.map(function (tool) {
        return tool.scope;
      });
    })).concat(spec.scopes || [], (spec.peers || []).map(function (one) {
      return one.scope;
    })).filter(Boolean)));
  w.scopes = scopes;
  const web = clientOf('web');
  const pep = clientOf('pep');
  const own = w.gatewayClient = clientOf('gateway');
  const landing = lab + '/landed';

  async function application(identifier, jwk, fields) {
    log.debug('Entering application(). ' + identifier);
    secrets[identifier] = 'Secret-' + kit.stamp() + kit.stamp();
    await kit.admin(base, '/applications/create', { identifier: identifier,
      kind: 'oauth2-client', name: identifier, protocols: ['oauth2'],
      fields: Object.assign({ oauthClientId: [identifier],
        oauthConfidential: 'TRUE', oauthAllowedScope: scopes }, jwk ? {
        oauthTokenEndpointAuthMethod: 'private_key_jwt',
        oauthJwks: JSON.stringify({ keys: [jwk] }) } : {
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthClientSecret: secrets[identifier] }, fields) });
    log.debug('Leaving application().');
  }

  /** One request to the companion's lab. */
  w.at = function (path, body, headers) {
    log.debug('Entering at(). ' + path);
    log.debug('Leaving at().');
    return kit.call(body === undefined ? 'GET' : 'POST', lab + path, body,
                    headers);
  };

  /** One request to the token endpoint, as a client whose secret is here. */
  w.token = function (identifier, form) {
    log.debug('Entering token(). ' + form.grant_type);
    log.debug('Leaving token().');
    return kit.call('POST', base + '/oauth2/token', new URLSearchParams(
      Object.assign({ client_id: identifier,
        client_secret: secrets[identifier] }, form)));
  };

  w.secretOf = function (identifier) {
    log.debug('Entering secretOf().');
    log.debug('Leaving secretOf().');
    return secrets[identifier];
  };

  await kit.admin(root, '/realms/create', { id: id,
    domain: id + '.example.net', name: spec.title + ', ' + gateway.title,
    overrides: Object.assign({ 'global.mode': 'development',
      'mail.transport': 'off',
      'authzen.callerAuthentication': gateway.asksWithCertificate
        ? 'mtls' : 'bearer' }, gateway.overrides || {},
    spec.overrides || {}) });
  state.w = w;
  const classes = [SEEING + '=read'].concat(spec.classes || []);
  await kit.classify(base, classes.join(','));

  // Their pages, their names and their accounts. `admin` manages this realm
  // and `auditor` reads it; neither has anything outside it.
  for (const one of (spec.people || []).concat(['admin', 'auditor'])) {
    const username = one + '-' + stamp + (gateway.addressed
      ? '@people.example.com' : '');
    const password = 'Agent-' + kit.stamp() + '-9a!B';
    await registry.ensurePerson(base, username, password);
    w.people[one] = people.person({ base: base, name: one,
      username: username, password: password });
    w.people[one].dn = await kit.personDn(base, username);
    w.secrets[one + '\'s password'] = password;
    if (one === 'admin' || one === 'auditor') {
      await kit.admin(base, '/rbac/grant', { username: username,
        role: one === 'admin' ? 'write' : 'read' });
    }
  }

  // The parties. A client whose key the companion holds registers the public
  // half of it.
  const metadata = await kit.call('GET', base +
    '/.well-known/openid-configuration');
  assert.strictEqual(metadata.status, HttpStatus.OK,
                     metadata.text.slice(0, 300));
  w.metadata = metadata.json;
  w.setup = async function (changed) {
    log.debug('Entering setup().');
    const r = await kit.call('POST', COMPANION + '/agent-lab/_setup',
      Object.assign({ lab: id, base: base, caPem: anchors(),
        discovery: SEEING,
        gateway: { audience: w.audience, client: own, pep: pep },
        agents: (spec.agents || []).map(function (name) {
          return { name: name, client: clientOf(name) };
        }), tools: [],
        services: (spec.services || []).map(function (one) {
          const service = w.services[one.name];
          return { name: one.name, client: service.client,
            audience: service.audience, asks: !can.asksAuthzen,
            application: own, records: one.records,
            tools: one.tools.map(function (tool) {
              return Object.assign({ resource: w.resource(tool.name) }, tool);
            }) };
        }),
        model: Object.assign({ rules: (spec.rules || []).concat(
          names.map(function (name) {
            // What the kit itself has an agent try, to prove a gap.
            return { when: trying(name), calls: [{ tool: name,
              arguments: {} }], say: '{results}' };
          })) }, w.model),
        issuers: (spec.issuers || []).map(function (one) {
          return { name: one, issuer: 'https://' + one + host };
        }) }, changed || {}));
    assert.strictEqual(r.status, HttpStatus.OK, 'the companion: ' +
      r.text.slice(0, 400));
    log.debug('Leaving setup().');
    return r.json;
  };

  /** The service a tool is at. */
  w.serviceOf = function (tool) {
    log.debug('Entering serviceOf(). ' + tool);
    const found = Object.keys(w.services).filter(function (name) {
      return w.services[name].tools.some(function (one) {
        return one.name === tool;
      });
    })[0];
    assert.ok(found, 'no service has a tool ' + tool);
    log.debug('Leaving serviceOf().');
    return w.services[found];
  };

  /** What AuthZEN is asked about one tool. */
  w.resource = function (tool) {
    log.debug('Entering resource().');
    log.debug('Leaving resource().');
    return w.serviceOf(tool).audience + '/' + tool;
  };

  const set = await w.setup();
  Object.keys(set.issuers || {}).forEach(function (name) {
    w.issuers[name] = { name: name, issuer: 'https://' + name + host,
      jwks: set.issuers[name] };
  });
  await application(web, null, { oauthRedirectUri: [landing],
    oauthGrantType: ['authorization_code'], oauthResponseType: ['code'] });
  const receivers = [clientOf('gateway-api')];
  await application(receivers[0], null, { oauthAudience: [w.audience] });
  for (const name of Object.keys(w.services)) {
    const service = w.services[name];
    await application(service.client, set.keys[service.client],
                      { oauthAudience: [service.audience] });
    receivers.push(service.client);
  }
  for (const one of spec.peers || []) {
    w.peers[one.name] = { name: one.name, scope: one.scope,
      agent: one.agent, audience: 'https://' + one.name + host,
      party: 'peer:' + one.name };
    receivers.push(clientOf(one.name + '-api'));
    await application(receivers[receivers.length - 1], null,
                      { oauthAudience: [w.peers[one.name].audience] });
  }

  // Who asks AuthZEN: the product by certificate, this service's default, or
  // whoever in the companion does, by token.
  if (gateway.asksWithCertificate) {
    w.pep = await credentials.mint({
      subject: 'CN=' + pep + ',OU=agent scenarios,O=iya-sts tests' });
    const trusted = await credentials.trustRecorded(root, w.pep.anchorPem,
                                                    w.anchors);
    assert.ok(trusted.ok, 'the trust anchor was refused: ' + trusted.status);
    const through = function (method) {
      log.debug('Entering through().');
      log.debug('Leaving through().');
      return async function (url, value) {
        const r = await kit.call(method, url, value);
        return { status: r.status, body: r.json, text: r.text };
      };
    };
    await credentials.storeOnEntry({ get: through('GET'),
      post: through('POST') }, root, '/realm/' + id, pep, w.pep.leaf.pem);
    await kit.admin(base, '/groups/add-member',
                    { group: 'authzen-peps', member: pep });
    await kit.admin(base, '/xacml/authzen/set-scope',
                    { caller: pep, applications: [own] });
  } else {
    await application(pep, set.keys[pep], {
      oauthGrantType: ['client_credentials'], oauthAllowedScope: [] });
    await kit.admin(base, '/permissions/grant-permission', { client: pep,
      permission: 'urn:sts:authzen-api:authzen:evaluate' });
    const entry = await kit.call('GET', base +
      '/admin-api/applications?application=' + encodeURIComponent(pep));
    await kit.admin(base, '/groups/add-member', { group: 'authzen-peps',
      member: entry.json.dn || (entry.json.application || {}).dn });
  }
  await kit.admin(base, '/xacml/import-alfa', { name: 'e2e-open',
                                                alfa: OPEN });
  await kit.admin(base, '/xacml/set-root', { name: 'e2e-open' });

  // Each agent's client and the host it runs on. The AGENT is not made here:
  // registering it is an administrator's act, `register()`.
  async function party(name, jwk, fields) {
    log.debug('Entering party(). ' + name);
    const client = clientOf(name);
    await application(client, jwk, Object.assign({
      oauthAudience: ['https://' + client + '.example.com'],
      oauthGrantType: [EXCHANGE, 'client_credentials',
                       'urn:ietf:params:oauth:grant-type:jwt-bearer'],
      appDelegationSemantics: ['delegation'],
      appAllowedToDelegateTo: receivers }, fields || {}));
    w.agents[name] = { name: name, client: client, urn: '' };
    log.debug('Leaving party().');
  }
  for (const name of spec.agents || []) {
    await party(name, set.keys[clientOf(name)]);
  }
  await party('gateway', gateway.inCompanion ? set.keys[own] : null,
              gateway.clientFields ? gateway.clientFields(w) : {});
  w.secrets['the gateway\'s client secret'] = secrets[own];
  w.secrets['the model provider\'s key'] = w.model.key;

  /** The host an agent runs on, which the realm has to know. */
  w.hosted = async function (name) {
    log.debug('Entering hosted(). ' + name);
    const owner = w.people[(spec.people || [])[0]] || w.people.admin;
    w.agents[name].host = (await kit.host(base, owner.dn,
                                          w.agents[name].client)).id;
    log.debug('Leaving hosted().');
  };

  /**
   * The administrator registers an agent on the console, makes it active,
   * gives it its client and makes that usable.
   *
   * @param {string} name - one of the world's `agents`
   * @param {object} fields - the console's form: `purpose`, and `owner` and
   *   `sponsor` as names of people here
   * @returns {Promise<string>} what the agent's page then says
   */
  w.register = async function (name, fields) {
    log.debug('Entering register(). ' + name);
    const agent = w.agents[name];
    const said = Object.assign({ displayName: name + ' ' + stamp }, fields);
    ['owner', 'sponsor'].forEach(function (role) {
      if (w.people[said[role]]) {
        said[role] = w.people[said[role]].username;
      }
    });
    await w.hosted(name);
    agent.displayName = said.displayName;
    agent.id = await w.people.admin.register(said);
    agent.urn = 'urn:uuid:' + agent.id;
    await w.people.admin.agent(agent.id, 'activate',
                               { reason: 'Registered for work' });
    log.debug('Leaving register().');
    return w.people.admin.agent(agent.id, 'issueCredential',
      { kind: 'oauth-client', ref: agent.client });
  };

  const holder = w.people[(spec.people || [])[0]] || w.people.admin;
  Object.assign(w.agents.gateway, await kit.agent(base, holder.username, own,
    gateway.title + ' ' + stamp), { displayName: gateway.title + ' ' +
      stamp });
  await w.hosted('gateway');

  /**
   * The agents a tool's token names, the one that called the tool first.
   *
   * @param {...string} names - the agents behind the gateway, the last to
   *   act first
   * @returns {string[]} their names, the gateway's own first
   */
  w.acting = function () {
    log.debug('Entering acting().');
    const behind = Array.prototype.slice.call(arguments);
    log.debug('Leaving acting().');
    return ['gateway'].concat(can.exchanges ? behind : []);
  };

  /**
   * A person delegates to an agent, on the portal.
   *
   * @param {string} who - the person
   * @param {string} agent - the agent
   * @param {object} terms - `scopes`, `services`, `operations`, `days`,
   *   `approval`, `delegates` (agents), `peers`
   * @returns {Promise<object>} `{ id, onward }`: the delegation, and the one
   *   the gateway acts on
   */
  w.grant = async function (who, agent, terms) {
    log.debug('Entering grant(). ' + who + ' ' + agent);
    const to = can.exchanges ? agent : 'gateway';
    const reached = (terms.services || []).map(function (name) {
      return w.services[name].audience;
    }).concat((terms.peers || []).map(function (name) {
      return w.peers[name].audience;
    }));
    const audiences = (can.exchanges ? [w.audience] : []).concat(reached);
    const operations = [SEEING].concat(terms.operations);
    const delegates = (can.exchanges ? ['gateway'] : []).concat(
      terms.delegates || []).map(function (name) {
      return w.agents[name].urn;
    });
    const approval = terms.approval || 'none';
    const id = await w.people[who].grant(Object.assign({
      agent: w.agents[to].urn, scopes: terms.scopes, audiences: audiences,
      resources: audiences, operations: operations,
      expiresInDays: terms.days || 1, approval: approval },
    delegates.length ? { delegates: delegates } : {},
    terms.backupGroup ? { backupApproverGroup: terms.backupGroup } : {}));
    const made = { id: id, onward: id, person: who, agent: to,
                   scopes: terms.scopes, operations: operations };
    if (can.exchanges) {
      // What the agent lets the gateway do for it, below what it was given.
      // No person's act: an operator puts a gateway in front of an agent.
      const list = await kit.call('GET', base +
        '/admin-api/agent-delegations?relationship=' +
        encodeURIComponent(id));
      const parent = list.json.relationship || {};
      made.onward = (await kit.delegate(base, w.agents[agent].urn,
        w.agents.gateway.urn, w.people[who].dn, { scopes: terms.scopes,
          heldScopes: terms.scopes, audiences: audiences,
          resources: audiences, operations: operations, depth: 1,
          approval: approval, parent: id, expiresAt: parent.expiresAt }))
        .id;
    }
    w.grants[agent] = made;
    log.debug('Leaving grant(). ' + id);
    return made;
  };

  /**
   * A person signs in to the application their agent is in, in their own
   * browser, for a token addressed to one place.
   *
   * @param {string} who - the person
   * @param {string} [audience] - the gateway's when left out
   * @param {string[]} [wanted] - the scopes, all of the world's when left
   *   out
   * @returns {Promise<string>} the token
   */
  w.signIn = async function (who, audience, wanted) {
    log.debug('Entering signIn(). ' + who);
    const verifier = crypto.randomBytes(32).toString('base64url');
    const state = crypto.randomBytes(12).toString('hex');
    const address = w.metadata.authorization_endpoint + '?' +
      new URLSearchParams({ response_type: 'code', client_id: web,
        redirect_uri: landing, scope: (wanted || scopes).join(' '),
        state: state, code_challenge: s256(verifier),
        code_challenge_method: 'S256',
        resource: audience || w.audience });
    const landed = new URL(await w.people[who].visit(address, landing));
    assert.strictEqual(landed.searchParams.get('state'), state, who +
      '\'s sign-in ended with ' + landed.searchParams.get('error'));
    const got = await w.token(web, { grant_type: 'authorization_code',
      code: landed.searchParams.get('code'), redirect_uri: landing,
      code_verifier: verifier });
    assert.ok(got.json.access_token, who + '\'s token: ' + got.status + ' ' +
      got.text.slice(0, 300));
    const token = got.json.access_token;
    w.secrets[who + '\'s token ' + Object.keys(w.secrets).length] = token;
    w.people[who].sub = JSON.parse(Buffer.from(token.split('.')[1],
      'base64url').toString('utf8')).sub;
    log.debug('Leaving signIn().');
    return token;
  };

  /**
   * Gives an agent a task and answers what it did. The person's token is
   * asked for in their browser, one for each service behind an exchanging
   * gateway: the realm holds a token to the first audience it was exchanged
   * for.
   *
   * @param {string} agent - the agent
   * @param {object} asked - `person`, or `self` for an agent nobody asked,
   *   or `assertion` for another organization's; `message`; `services`;
   *   `peers`; `scopes`; `details` by service; `meta` by tool; `pauseAfter`
   * @returns {Promise<object>} `{ status, answer, steps, run }`
   */
  w.ask = async function (agent, asked) {
    log.debug('Entering ask(). ' + agent);
    const wanted = asked.scopes || (w.grants[agent] || {}).scopes || scopes;
    const takes = can.takesToken;
    const subject = async function () {
      log.debug('Entering subject().');
      log.debug('Leaving subject().');
      return asked.person && takes ? await w.signIn(asked.person) : undefined;
    };
    const body = { message: asked.message, pauseAfter: asked.pauseAfter,
      self: asked.self, assertion: asked.assertion, tools: [], peers: [] };
    for (const name of asked.services || []) {
      const service = w.services[name];
      const at = gateway.place(w, service);
      const token = await subject();
      body.subjectToken = body.subjectToken || token;
      body.tools.push({ name: name, url: at.url,
        access: takes ? { audience: w.audience, scope: wanted.join(' '),
          subjectToken: token, details: (asked.details || {})[name],
          headers: at.headers } : { headers: at.headers },
        meta: asked.meta });
    }
    for (const name of asked.peers || []) {
      const peer = w.peers[name];
      const at = gateway.peerPlace(w, peer);
      const token = asked.person ? await w.signIn(asked.person)
        : undefined;
      body.subjectToken = body.subjectToken || token;
      body.peers.push({ name: name, card: at.card, access: at.headers
        ? { headers: at.headers } : { audience: peer.audience,
          scope: peer.scope, subjectToken: token } });
    }
    // An agent whose gateway has no place for a model holds the provider's key
    // itself.
    const model = can.model ? gateway.modelPlace(w) : { url: w.lab +
      '/model/v1', headers: { Authorization: 'Bearer ' + w.model.key } };
    body.model = { url: model.url, name: model.name || w.model.name,
      access: can.modelTakesToken ? { audience: w.audience,
        scope: wanted.join(' '),
        subjectToken: body.subjectToken || await subject() }
        : { headers: model.headers } };
    const r = await w.at('/agents/' + agent + '/task', body);
    assert.strictEqual(r.status, HttpStatus.OK, agent + '\'s task: ' +
      r.text.slice(0, 400));
    assert.ok(r.text.indexOf('eyJ') < 0, 'a token was answered');
    log.debug('Leaving ask(). ' + r.json.status);
    return r.json;
  };

  /**
   * What the gateway needs of a person once they delegated, before the agent
   * can use it for them: a sign-in at the realm for a product that exchanges
   * nothing, the first call for one that keeps a catalog.
   *
   * @param {string} who - the person
   * @param {string} agent - their agent
   * @param {string[]} [names] - the services, all when left out
   */
  w.connect = function (who, agent, names) {
    log.debug('Entering connect(). ' + who);
    log.debug('Leaving connect().');
    return gateway.connect(w, who, agent, names || Object.keys(w.services));
  };

  /** Lets a task that waits go on, once. */
  w.goOn = async function (agent, waiting) {
    log.debug('Entering goOn(). ' + agent);
    const r = await w.at('/agents/' + agent + '/task', { run: waiting.run });
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 400));
    log.debug('Leaving goOn().');
    return r.json;
  };

  /** Breaks a party on purpose: `down`, `cut-off`, or '' to mend it. */
  w.fault = async function (party, fault) {
    log.debug('Entering fault(). ' + party + ' ' + fault);
    const r = await w.at('/_fault', { party: party, fault: fault || '' });
    assert.ok(r.json.ok, r.text.slice(0, 300));
    log.debug('Leaving fault().');
  };

  let seen = 0;
  // Each party closes over the world, and a scenario's own copy of it calls
  // these as its own.
  /**
   * What reached the parties since this was last asked. Each row says which
   * of the world's secrets were in it, by name.
   *
   * @returns {Promise<object[]>} the rows
   */
  w.arrived = async function () {
    log.debug('Entering arrived().');
    const r = await w.at('/_arrived', { after: seen, secrets: w.secrets });
    assert.ok(r.json.ok, r.text.slice(0, 300));
    seen = r.json.arrived.last;
    log.debug('Leaving arrived(). ' + r.json.arrived.rows.length);
    return r.json.arrived.rows;
  };

  /** Names the peers, once the gateway's address for each is known. */
  w.peerUp = async function () {
    log.debug('Entering peerUp().');
    const r = await w.at('/_peers', { peers: (spec.peers || []).map(
      function (one) {
        return { name: one.name, agent: one.agent,
          audience: w.peers[one.name].audience,
          description: one.description || one.name, skills: one.skills || [],
          task: one.task(w, gateway) };
      }) });
    assert.ok(r.json.ok, r.text.slice(0, 300));
    log.debug('Leaving peerUp().');
  };

  /** Ends the browsers, and the anchors this world had trusted. */
  w.close = async function (failed) {
    log.debug('Entering close().');
    for (const name of Object.keys(w.people)) {
      await w.people[name].close();
    }
    await credentials.settleAnchors(root, w.anchors, failed || null);
    log.debug('Leaving close().');
  };

  log.debug('Leaving make(). ' + id);
  return w;
}

module.exports = { make: make, trying: trying, COMPANION: COMPANION, SEEING: SEEING };
