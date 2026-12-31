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
// TWO SHAPES OF GATEWAY. One that EXCHANGES stands in front of the agent,
// and the chain in a tool's token names both. One that does not carries the
// agent's traffic, and the agent calls the services itself. `acting()`
// answers the agents a tool's token must name, so a scenario states its
// facts once.
//
// TWO FORMS OF AN EXCHANGING GATEWAY (rcbj, 2026-12-29: "let's do every use
// case both ways"), chosen by `GW_FORM`. `application`, the default and the
// form the documents and films show, is an application each agent's own
// application names in `oauthDownstreamDelegationActor`: no agent, no host and
// no delegation of its own, its exchange decided on the agent's delegation.
// `agent` is the older form the service still supports: the gateway is
// registered as an agent, with a host, and each agent hands it a delegation
// below its own, which its exchange is decided on (`onward`), and a bridge
// hangs below the gateway's. A step states what its form expects through
// `acting()`, `onward` and the gateway's `standsIn`.
//
// LITELLM sets `threeApplications`. When the scenario names no `signsInAs`,
// the first agent that is not also a service is that client, so one agent
// and one service are three applications. The other gateways are unchanged.
//
// THE REALM IS IN THE SERVICE'S OWN MODE, and one setup serves both. What
// product mode asks for is set for every world as an administrator would set
// it, and in product each person has a second factor of their own.
// `E2E_MODE=product` is a hand run of a product realm in a development
// service.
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
const fronts = require('./agent_e2e_front.js');
const facts = require('./service_facts.js');
const program = require('./agent_e2e_program.js');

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

// What the suite's stack turns down for its other jobs, as product mode ships
// it (docker-compose-run-tests.yml, the `..._ALLOW_...` variables).
const AS_SHIPPED = { 'global.mode': 'product',
  'authn.allowOptionalSecondFactor': false,
  'oauth2.allowConfidentialWithoutPkce': false,
  'oauth2.allowUndeclaredGrants': false,
  'transactions.enforce': 'on',
  'security.protocolLeavingNotice': true,
  'crypto.allowCbcJwe': false,
  'crypto.allowLegacyHashes': false };

// How many agents in a row a person can grant on the portal, unless the
// scenario's `overrides` say otherwise.
const PORTAL_HOPS = 2;
// The forms of an exchanging gateway (above), the default first.
const GATEWAY_FORMS = ['application', 'agent'];
const HOPS = 'agents.personDelegationDepth';
// The rules a product realm has on that the suite's stack turns down for
// every realm (tests/CLAUDE.md), turned back on for one world: `strict` in
// its spec, or `E2E_RULES=on`. The bound-token rule stays off.
const RULES = { 'oauth2.accessTokenRequireSenderConstraint': false,
  'oauth2.requirePushedAuthorizationRequests': true,
  'oauth2.authorizationDetailsRequirePar': true,
  'oauth2.requirePublicKeyClientAuthentication': true };
// What a person's token from another organization's issuer is called.
const IDENTITY = 'identity token';
const DAY_MS = 24 * 60 * 60 * 1000;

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
 *   `peers`, `issuers` (a name, or `{ name, people }` where some of the
 *   people have an account), `rules` (the model's), `classes`, `overrides`,
 *   `unattended`, the agents that also run with nobody present,
 *   `shortens`, an agent must not see the tools it may not call,
 *   `backends`: `{ name, kind, records, over }`, kind `saml` or `kerberos`,
 *   which take no token of this service's (`over: 'ws-trust'` for a ticket
 *   asked for at that endpoint). A service whose tools name one as their
 *   `backend` is a bridge to it, and an agent too: name it in `agents`. A
 *   tool's `under` puts its resource below that path of the service, where
 *   one word covers several. `signsInAs` names
 *   the one agent whose client IS the sign-in application (`w.web`): one
 *   client a person signs in to and the agent exchanges as, with no client
 *   of the agent's own
 * @param {object} gateway - the adapter (`agent_e2e_gateways.js`).
 *   `threeApplications` names that agent when the scenario does not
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
  const placeOf = function (name) {
    log.debug('Entering placeOf(). ' + name);
    log.debug('Leaving placeOf().');
    return 'https://' + name + host + '/';
  };
  const can = gateway.can;
  const hops = Number((spec.overrides || {})[HOPS] || PORTAL_HOPS);
  const w = { id: id, root: root, base: base, lab: lab, stamp: stamp,
    gateway: gateway, spec: spec, people: {}, agents: {}, services: {},
    peers: {}, issuers: {}, backends: {}, anchors: [], secrets: {}, grants: {},
    audience: placeOf('gateway'), companion: COMPANION,
    model: { name: 'small',
      key: 'sk-provider-' + crypto.randomBytes(20).toString('hex') } };
  const secrets = {};
  w.mode = process.env.E2E_MODE || (await facts.isProduct(root +
    '/admin-api') ? 'product' : 'development');
  w.front = await fronts.start(id);
  await w.front.open(COMPANION);
  if (gateway.signsIn) {
    await w.front.open(gateway.signsIn());
  }
  const plain = w.mode === 'product' ? program.names(base) : null;
  // Every browser started from here on takes the front's key.
  process.env.STACK_TLS_SPKI_PIN = w.front.pin;
  // THE ONE CLIENT (`signsInAs`, rcbj 2026-12-29): the agent it names has
  // no client of its own. Its client is the sign-in application's, so a
  // person signs in to the client that then exchanges her token, and every
  // token, page and record names that one client. Everywhere else an agent
  // keeps a client of its own, as an agent that is not an application does.
  // LiteLLM's `threeApplications` names the first agent that is not a
  // service, when the scenario names none.
  const three = !!gateway.threeApplications;
  const signsInAs = spec.signsInAs || (three ? ((spec.agents || []).filter(
    function (name) {
      return (spec.services || []).every(function (one) {
        return one.name !== name;
      });
    })[0] || '') : '');
  const clientOf = function (name) {
    log.debug('Entering clientOf(). ' + name);
    log.debug('Leaving clientOf().');
    return 'e2e-' + (name === signsInAs ? 'web' : name) + '-' + stamp;
  };
  /**
   * Scopes by the names they are asked for and granted by: a permission's is
   * its API's address and then its own. A token has the last part alone.
   *
   * @param {string|string[]} audiences - the APIs
   * @param {string[]} wanted - the scopes, as a token has them
   * @returns {string[]} each API's own of them
   */
  w.permissions = function (audiences, wanted) {
    log.debug('Entering permissions().');
    const out = [];
    [].concat(audiences).forEach(function (audience) {
      (declared[audience] || []).forEach(function (name) {
        if (wanted.indexOf(name) >= 0) {
          out.push(audience + name);
        }
      });
    });
    log.debug('Leaving permissions(). ' + out.length);
    return out;
  };
  const names = [];
  (spec.services || []).forEach(function (one) {
    w.services[one.name] = { name: one.name, client: clientOf(one.name),
      url: lab + '/services/' + one.name + '/mcp/', party: 'service:' +
        one.name, tools: one.tools };
    w.services[one.name].audience = can.exchanges
      ? placeOf(one.name) : w.services[one.name].url;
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
  // A scope is a permission of the API it is for, which product mode asks
  // for. `declared` is each API's own, by its address, and the gateway has
  // all of them: an agent asks it for what it then asks a service for.
  const declared = { [w.audience]: scopes };
  const permissions = [];
  function declare(audience, own) {
    log.debug('Entering declare(). ' + audience);
    declared[audience] = Array.from(new Set(own));
    log.debug('Leaving declare().');
  }
  (spec.services || []).forEach(function (one) {
    declare(w.services[one.name].audience, one.tools.map(function (tool) {
      return tool.scope;
    }));
  });
  (spec.peers || []).forEach(function (one) {
    declare(placeOf(one.name), [one.scope]);
  });
  Object.keys(declared).forEach(function (audience) {
    permissions.push.apply(permissions, w.permissions(audience,
                                                      declared[audience]));
  });
  // What an application of this world may ask for.
  w.allowed = permissions.concat('openid');
  const web = clientOf('web');
  // The client a person signs in to, which every chain for them ends with
  // beneath the first agent (rcbj, 2026-12-30; `agent_e2e_kit.js`).
  w.webClient = web;
  const site = placeOf('web');
  const own = w.gatewayClient = clientOf('gateway');
  // ONE APPLICATION REPRESENTS THE GATEWAY, in both forms (rcbj,
  // 2026-12-30): "There must be only one application object that
  // represents the gateway. It has all the configuration settings combined
  // that the two individual objects had." The second one, `gateway-api`,
  // an API of its own while a token for the gateway named it, is gone: its
  // client credentials grant, its place among the receivers an agent's
  // token may be exchanged for, and its delegating to every receiver are
  // the gateway's own client's (`ACTS`), the lab's gateway asks the realm
  // as that client (the companion falls back to `client`), and its own
  // audience, which nobody asks for, is the gateway's second (`party()`
  // below). `make()` checks the realm holds no other
  // (`oneApplicationPerParty()`).
  // The application a token for the gateway is addressed to, which an
  // authorization check about the gateway's requests is asked about: its own
  // client's. THE GATEWAY IS AN APPLICATION, NEVER AN AGENT (rcbj,
  // 2026-12-28): no agent, no host and no delegation of its own, in every
  // world.
  w.gatewayApp = own;
  const landing = w.front.at(lab + '/landed');
  Object.assign(w, { web: web, site: site, landing: landing });

  // With the rules on, a client this program is signs with a key of its own.
  w.strict = w.mode === 'product' &&
    (spec.strict === true || process.env.E2E_RULES === 'on');
  w.keys = {};
  w.keyFor = function (identifier) {
    log.debug('Entering keyFor().');
    if (!w.keys[identifier]) {
      const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
      w.keys[identifier] = { privateKey: pair.privateKey,
        jwk: Object.assign(pair.publicKey.export({ format: 'jwk' }),
          { kid: crypto.randomUUID(), alg: 'ES384', use: 'sig' }) };
    }
    log.debug('Leaving keyFor().');
    return w.keys[identifier];
  };
  const signed = function (key, header, claims) {
    log.debug('Entering signed().');
    const part = function (value) {
      return Buffer.from(JSON.stringify(value)).toString('base64url');
    };
    const text = part(header) + '.' + part(claims);
    log.debug('Leaving signed().');
    return text + '.' + crypto.sign('sha384', Buffer.from(text),
      { key: key, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  };
  const dpopKey = crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
  /** A proof of the sign-in application's key for one request (RFC 9449). */
  w.proof = function (method, url) {
    log.debug('Entering proof().');
    log.debug('Leaving proof().');
    return signed(dpopKey.privateKey, { typ: 'dpop+jwt', alg: 'ES384',
      jwk: dpopKey.publicKey.export({ format: 'jwk' }) },
    { jti: crypto.randomUUID(), htm: method, htu: url,
      iat: Math.floor(Date.now() / 1000) });
  };
  /** How a client whose key or secret is here says who it is. */
  w.clientAuth = function (identifier) {
    log.debug('Entering clientAuth().');
    if (!w.strict) {
      log.debug('Leaving clientAuth(). Secret.');
      return { client_id: identifier, client_secret: secrets[identifier] };
    }
    const held = w.keyFor(identifier);
    const now = Math.floor(Date.now() / 1000);
    log.debug('Leaving clientAuth(). Key.');
    return { client_id: identifier, client_assertion_type:
      'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
    client_assertion: signed(held.privateKey, { alg: 'ES384', typ: 'JWT',
      kid: held.jwk.kid }, { iss: identifier, sub: identifier,
      aud: w.metadata.issuer, jti: crypto.randomUUID(), iat: now,
      exp: now + 60 }) };
  };
  /**
   * The address a browser is sent to. With the rules on, the request itself
   * is pushed (RFC 9126), and the address only names it.
   */
  w.authorizeAt = async function (asked) {
    log.debug('Entering authorizeAt().');
    const at = w.metadata.authorization_endpoint + '?';
    if (!w.strict) {
      log.debug('Leaving authorizeAt().');
      return at + new URLSearchParams(asked);
    }
    const url = w.metadata.pushed_authorization_request_endpoint;
    const pushed = await kit.call('POST', url, new URLSearchParams(
      Object.assign({}, asked, w.clientAuth(asked.client_id))),
    { DPoP: w.proof('POST', url) });
    assert.ok(pushed.json.request_uri, 'the pushed request: ' +
      pushed.status + ' ' + pushed.text.slice(0, 400));
    log.debug('Leaving authorizeAt(). Pushed.');
    return at + new URLSearchParams({ client_id: asked.client_id,
      request_uri: pushed.json.request_uri });
  };

  async function application(identifier, jwk, fields) {
    log.debug('Entering application(). ' + identifier);
    secrets[identifier] = secrets[identifier] ||
      'Secret-' + kit.stamp() + kit.stamp();
    if (identifier === web && signsInAs) {
      fields = signInAndAgent(jwk, fields);
    }
    await kit.admin(base, '/applications/create', { identifier: identifier,
      kind: 'oauth2-client', name: identifier, protocols: ['oauth2', 'oidc'],
      fields: Object.assign({ oauthClientId: [identifier],
        oauthConfidential: 'TRUE',
        oauthAllowedScope: w.allowed,
        oauthDelegatedPermission: permissions }, jwk ? {
        oauthTokenEndpointAuthMethod: 'private_key_jwt',
        oauthJwks: JSON.stringify({ keys: [jwk] }) } : {
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthClientSecret: secrets[identifier] }, fields) });
    log.debug('Leaving application().');
  }

  // The one client's application (`signsInAs`): the sign-in's fields and
  // the agent's, on one entry. A person's code is redeemed here with what
  // signs this program's requests (the secret, or `jwk`), and the agent in
  // the companion exchanges with the key it holds, so both are methods of
  // the same client and both keys are its own. Everything an agent's
  // client may do (`ACTS`) is added to the sign-in's grant.
  function signInAndAgent(jwk, fields) {
    log.debug('Entering signInAndAgent().');
    const keys = [jwk, set.keys[web]].filter(Boolean);
    assert.ok(set.keys[web], 'the companion holds no key for ' + web);
    const out = Object.assign({}, ACTS, fields, {
      oauthGrantType: Array.from(new Set([].concat(fields.oauthGrantType ||
        [], ACTS.oauthGrantType))),
      // Both lists: the sign-in's, and the agent's, which is what the
      // portal offers a person from (the agents it may hand on to).
      appAllowedToDelegateTo: Array.from(new Set([].concat(
        fields.appAllowedToDelegateTo || [],
        ACTS.appAllowedToDelegateTo || []))),
      oauthTokenEndpointAuthMethod: jwk ? ['private_key_jwt']
        : ['client_secret_post', 'private_key_jwt'],
      oauthJwks: JSON.stringify({ keys: keys }) }, jwk ? {}
      : { oauthClientSecret: secrets[web] });
    log.debug('Leaving signInAndAgent().');
    return out;
  }

  // An API with its own permissions, which are there before anybody is
  // granted one, so it holds none itself.
  async function api(identifier, jwk, audience, fields) {
    log.debug('Entering api(). ' + identifier);
    await application(identifier, jwk, Object.assign({
      oauthAudience: [audience], oauthPermissionBaseUri: audience,
      oauthPermission: declared[audience], oauthAllowedScope: [],
      oauthDelegatedPermission: [],
      appAllowedToActOnBehalfOf: callers.filter(function (one) {
        return one !== identifier;
      }) }, fields || {}));
    log.debug('Leaving api().');
  }

  /** One request to the companion's lab. */
  w.at = function (path, body, headers) {
    log.debug('Entering at(). ' + path);
    log.debug('Leaving at().');
    return kit.call(body === undefined ? 'GET' : 'POST', lab + path, body,
                    headers);
  };

  /** One request to the token endpoint, as a client whose secret or key is
   * here. */
  w.token = function (identifier, form, headers) {
    log.debug('Entering token(). ' + form.grant_type);
    log.debug('Leaving token().');
    const url = base + '/oauth2/token';
    return kit.call('POST', url, new URLSearchParams(
      Object.assign(w.clientAuth(identifier), form)),
    w.strict ? Object.assign({ DPoP: w.proof('POST', url) }, headers)
      : headers);
  };

  w.secretOf = function (identifier) {
    log.debug('Entering secretOf().');
    log.debug('Leaving secretOf().');
    return secrets[identifier];
  };

  // A realm has a KDC of its own only where it is made with one.
  if ((spec.backends || []).some(function (one) {
    return one.kind === 'kerberos';
  })) {
    w.kerberosRealm = (id + '.example.net').toUpperCase();
  }
  await kit.admin(root, '/realms/create', { id: id,
    domain: id + '.example.net', name: spec.title + ', ' + gateway.title,
    overrides: Object.assign({}, w.strict ? RULES : {},
      w.mode === 'product' ? AS_SHIPPED
      : { 'global.mode': w.mode }, {
      // Where the gateway is told of what changed.
      'security.outboundAllowedHosts': 'private,loopback,' +
        new URL(landing).hostname }, w.front.caFile
      ? { 'ssf.pushCaFile': w.front.caFile } : {}, { 'mail.transport': 'off',
      'authzen.callerAuthentication': gateway.asksWithCertificate ||
        gateway.asksByEnvoy ? 'mtls' : 'bearer' }, w.kerberosRealm ? {
      'krb5.realm': w.kerberosRealm, 'krb5.enabled': true,
      'oauth2.tokenExchangeKerberosOutput': true,
      'wstrust.issueKerberos': true } : {},
    gateway.overrides || {}, spec.overrides || {}) });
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
      username: username, password: password,
      factor: w.mode === 'product' });
    w.people[one].dn = await kit.personDn(base, username);
    w.secrets[one + '\'s password'] = password;
    if (one === 'admin' || one === 'auditor') {
      await kit.admin(base, '/rbac/grant', { username: username,
        role: one === 'admin' ? 'write' : 'read' });
    }
  }

  // A record is somebody's by the subject the realm's tokens name them by. A
  // scenario writes one of its people.
  const subjects = {};
  for (const one of spec.people || []) {
    const r = await kit.call('GET', base + '/admin-api/users?user=' +
      encodeURIComponent(w.people[one].username));
    subjects[one] = String((r.json || {}).subject || '');
    assert.ok(/^urn:uuid:/.test(subjects[one]), r.text.slice(0, 400));
  }
  function recordsOf(service) {
    log.debug('Entering recordsOf().');
    const out = {};
    Object.keys(service.records || {}).forEach(function (name) {
      out[name] = service.records[name].map(function (record) {
        return subjects[record.owner]
          ? Object.assign({}, record, { owner: subjects[record.owner] })
          : record;
      });
    });
    log.debug('Leaving recordsOf().');
    return out;
  }

  // The parties. A client whose key the companion holds registers the public
  // half of it.
  const metadata = await kit.call('GET', base +
    '/.well-known/openid-configuration');
  assert.strictEqual(metadata.status, HttpStatus.OK,
                     metadata.text.slice(0, 300));
  w.metadata = metadata.json;
  // A realm makes and certifies its post-quantum keys when its key set is
  // first read, which can take longer than the ten seconds a gateway gives
  // that read (#3251). So it is read here once, with no limit of this job's,
  // and how long it took is said. It can go when that ticket is done.
  const asked = Date.now();
  const keys = await kit.call('GET', metadata.json.jwks_uri);
  assert.ok(keys.status === HttpStatus.OK && (keys.json.keys || []).length,
            'the realm publishes its keys: ' + keys.status);
  log.info('the first read of the realm\'s ' + keys.json.keys.length +
           ' keys took ' + (Date.now() - asked) + ' ms');
  w.setup = async function (changed) {
    log.debug('Entering setup().');
    // What `changed.gateway` says is added to the gateway's own, so a
    // scenario can turn one option of it on (`approvals`).
    const more = Object.assign({}, changed || {});
    const gatewayMore = more.gateway || {};
    delete more.gateway;
    const r = await kit.call('POST', COMPANION + '/agent-lab/_setup',
      Object.assign({ lab: id, base: base, caPem: anchors(),
        discovery: SEEING,
        // No `pep`: whoever asks AuthZEN asks as its own client, the
        // gateway's or a service's (`authzenCallers()`).
        // The gateway asks about the token's current actor, never an agent
        // behind it in a nested `act` (#3683): in the agent form that is the
        // gateway's own agent.
        gateway: Object.assign({ audience: w.audience, client: own,
          // No `api`: the lab's gateway asks as its own client.
        },
        gatewayMore),
        agents: (spec.agents || []).map(function (name) {
          return { name: name, client: clientOf(name) };
        }), tools: [],
        services: (spec.services || []).map(function (one) {
          const service = w.services[one.name];
          return { name: one.name, client: service.client,
            audience: service.audience, asks: !can.asksAuthzen,
            // A service that asks for itself asks about its own application:
            // the realm counts an approval only for the question of the
            // service it was given for, never the gateway's
            // (authzen/agent_decision.ts, `carries()`).
            application: service.client, records: recordsOf(one),
            secret: isAgent(one.name) ? secrets[service.client] : undefined,
            tools: one.tools.map(function (tool) {
              return Object.assign({ resource: w.resource(tool.name) }, tool,
                { scope: w.permissions(service.audience, [tool.scope])[0] });
            }) };
        }),
        model: Object.assign({ rules: (spec.rules || []).concat(
          names.concat((spec.peers || []).map(function (peer) {
            return peer.name;
          })).map(function (name) {
            // What the kit itself has an agent try, to prove a gap.
            return { when: trying(name), calls: [{ tool: name,
              arguments: names.indexOf(name) < 0 ? { message: 'Hello.' }
                : {} }],
            say: '{results}' };
          })) }, w.model),
        issuers: (spec.issuers || []).map(function (one) {
          const name = one.name || one;
          return { name: name, issuer: 'https://' + name + host,
            people: (one.people || []).map(function (who) {
              return who + '-at-' + name + '-' + stamp;
            }) };
        }),
        backends: (spec.backends || []).map(function (one) {
          return Object.assign({ records: one.records, over: one.over },
                               w.backends[one.name]);
        }) }, more));
    assert.strictEqual(r.status, HttpStatus.OK, 'the companion: ' +
      r.text.slice(0, 400));
    log.debug('Leaving setup().');
    return r.json;
  };

  // Which of the agents an API lets act for somebody.
  const callers = (spec.agents || []).concat('gateway').map(clientOf);
  // What was there before: a relying party of assertions, or a Kerberos
  // service with a keytab. Each is one more place a token can be for.
  // The gateway's own client is none of them: it is the one that
  // delegates to them (`ACTS`), and a door to itself would be a loop.
  const receivers = [];
  for (const one of spec.backends || []) {
    const audience = placeOf(one.name);
    // The services that have something done there act for the person too.
    const bridges = callers.concat((spec.services || []).filter(
      function (service) {
        return service.tools.some(function (tool) {
          return tool.backend === one.name;
        });
      }).map(function (service) {
      return clientOf(service.name);
    }));
    const kept = w.backends[one.name] = { name: one.name, kind: one.kind,
      audience: audience, party: 'backend:' + one.name };
    if (one.kind === 'kerberos') {
      const made = await kit.admin(base, '/kerberos/principals/create-service',
                                   { spn: 'HTTP/' + one.name + host });
      kept.principal = 'HTTP/' + one.name + host + '@' + w.kerberosRealm;
      kept.keytab = made.keytab;
      w.secrets[one.name + '\'s keytab'] = made.keytab;
      for (const named of ['oauthAudience', 'wstrustAppliesTo']) {
        await kit.admin(base, '/applications/add', { application:
          kept.principal, attribute: named, value: audience });
      }
      for (const bridge of bridges) {
        await kit.admin(base, '/applications/add', { application:
          kept.principal, attribute: 'appAllowedToActOnBehalfOf',
        value: bridge });
      }
      receivers.push(kept.principal);
    } else {
      await application(clientOf(one.name), null, { oauthAudience: [audience],
        wstrustAppliesTo: [audience], samlEntityId: [audience],
        appAllowedToActOnBehalfOf: bridges });
      receivers.push(clientOf(one.name));
    }
  }

  // Whether a service is one of the agents, and what an agent's client needs.
  function isAgent(name) {
    log.debug('Entering isAgent(). ' + name);
    log.debug('Leaving isAgent().');
    return (spec.agents || []).indexOf(name) >= 0;
  }
  const ACTS = { oauthGrantType: [EXCHANGE, 'client_credentials',
    'urn:ietf:params:oauth:grant-type:jwt-bearer',
    'urn:ietf:params:oauth:grant-type:jwt-dpop'],
  appDelegationSemantics: ['delegation'],
  appAllowedToDelegateTo: receivers };
  Object.keys(w.services).filter(isAgent).forEach(function (name) {
    secrets[w.services[name].client] = 'Secret-' + kit.stamp() + kit.stamp();
    w.secrets[name + '\'s client secret'] = secrets[w.services[name].client];
  });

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
    const service = w.serviceOf(tool);
    const under = service.tools.filter(function (one) {
      return one.name === tool;
    })[0].under;
    log.debug('Leaving resource().');
    return service.audience + (under ? under + '/' : '') + tool;
  };

  const set = await w.setup();
  Object.keys(set.issuers || {}).forEach(function (name) {
    w.issuers[name] = { name: name, issuer: 'https://' + name + host,
      jwks: set.issuers[name] };
  });
  // The gateway is addressed as ITSELF (#3028): the agent's token for it
  // names its own client's audience, so the gateway's audience and
  // permissions are on its client's application, its one.
  for (const name of Object.keys(w.services)) {
    const service = w.services[name];
    // A bridge asks by a key where it can. WS-Trust's UsernameToken has a
    // secret, and WS-Trust knows the token inside `ActAs` as this API's by
    // `wstrustAppliesTo` only, where the token endpoint finds it by its
    // audience too (#3273).
    await api(service.client, set.keys[service.client], service.audience,
      isAgent(name) ? Object.assign({
        wstrustAppliesTo: [service.audience],
        oauthClientSecret: secrets[service.client] }, ACTS) : {});
    if (isAgent(name)) {
      w.agents[name] = { name: name, client: service.client, urn: '' };
    }
    receivers.push(service.client);
  }
  // A PEER IS ITS AGENT'S ONE APPLICATION (rcbj, 2026-12-30: "Do not
  // create multiple application objects to represent the same thing"). The
  // address a token for the peer is issued to, and its permissions, are on
  // the application of the agent that is the peer (`party()` below); it
  // was `e2e-<peer>-api-<stamp>`, an API of its own. A token an agent was
  // called with is for the gateway or for a peer, and what is behind that
  // is asked for with it: the peer's agent delegates to every receiver by
  // its `ACTS`, as the gateway does.
  for (const one of spec.peers || []) {
    w.peers[one.name] = { name: one.name, scope: one.scope,
      agent: one.agent, audience: placeOf(one.name),
      party: 'peer:' + one.name, client: clientOf(one.agent) };
    receivers.push(clientOf(one.agent));
  }
  await application(web, w.strict ? w.keyFor(web).jwk : null,
                    { oauthRedirectUri: [landing],
    oauthAudience: [site], oauthGrantType: ['authorization_code'],
    oauthResponseType: ['code'],
    // The gateway too: the agent exchanges a token for the person, issued
    // for this application, for one addressed to the gateway, and in
    // product the delegation rule asks this application to delegate to it
    // (`delegation_policy.ts`). The gateway is no receiver of its own
    // (`receivers`, above).
    appAllowedToDelegateTo: receivers.concat(own) });

  // A gateway that asks by external authorization. Its certificate is one the
  // realm issued, which is also how the realm is chosen, and the rules on the
  // gateway's API say which question each request is. A tool has an act of
  // its own, and whatever only opens the connection or lists tools is `list`.
  async function gatewayRulesOn(application) {
    log.debug('Entering gatewayRulesOn(). ' + application);
    for (const value of w.gatewayRules || []) {
      await kit.admin(base, '/applications/add', { application: application,
        attribute: 'appExtAuthzRule', value: value });
    }
    log.debug('Leaving gatewayRulesOn().');
  }

  // The rules on the gateway's API that say which question each request
  // is. Its certificate is issued below, on its one application, once that
  // is made (`authzenCallers()`).
  async function asksByEnvoy() {
    log.debug('Entering asksByEnvoy().');
    w.gatewayRules = [].concat.apply([], (spec.services || []).map(
      function (one) {
        const at = w.services[one.name].audience;
        const rule = function (rpc, action, id, tool) {
          log.debug('Entering rule(). ' + rpc);
          log.debug('Leaving rule().');
          return JSON.stringify(Object.assign({
            path: '/' + one.name + '/mcp', method: 'POST', rpc: rpc },
          tool ? { tool: tool } : {}, { action: action,
            type: tool ? 'tool' : 'mcp-server', id: id }));
        };
        return ['initialize', 'notifications/initialized', 'ping',
                'tools/list'].map(function (rpc) {
          return rule(rpc, SEEING, at);
        }).concat(one.tools.map(function (tool) {
          return rule('tools/call', tool.operation, w.resource(tool.name),
                      tool.name);
        }));
      }));
    // The gateway client's own application is made below, with the other
    // parties, and its rules wait for it.
    log.debug('Leaving asksByEnvoy().');
  }

  if (gateway.asksByEnvoy) {
    await asksByEnvoy();
  }
  await kit.admin(base, '/xacml/import-alfa', { name: 'e2e-open',
                                                alfa: OPEN });
  await kit.admin(base, '/xacml/set-root', { name: 'e2e-open' });

  // WHO ASKS AUTHZEN, AND AS WHOM (rcbj, 2026-12-30: "Do not create
  // multiple application objects to represent the same thing"). Whoever
  // asks is a party this world has an application for already, and asks as
  // that one: the gateway, by its certificate (external authorization, or
  // `asksWithCertificate`) or by a token for its own client; or, where the
  // gateway asks nobody, each service for itself, by a token for the
  // service's own client. There is no client of its own for asking (it was
  // `e2e-pep-<stamp>`, one caller for the gateway and every service).
  async function member(identifier) {
    log.debug('Entering member(). ' + identifier);
    const entry = await kit.call('GET', base +
      '/admin-api/applications?application=' + encodeURIComponent(identifier));
    await kit.admin(base, '/groups/add-member', { group: 'authzen-peps',
      member: entry.json.dn || (entry.json.application || {}).dn });
    log.debug('Leaving member().');
  }

  async function asksByToken(identifier) {
    log.debug('Entering asksByToken(). ' + identifier);
    await kit.admin(base, '/permissions/grant-permission', {
      client: identifier,
      permission: 'urn:sts:authzen-api:authzen:evaluate' });
    await member(identifier);
    log.debug('Leaving asksByToken().');
  }

  async function authzenCallers() {
    log.debug('Entering authzenCallers().');
    if (gateway.asksByEnvoy) {
      // The gateway's client certificate is issued on its one application,
      // which is what each decision is about.
      await kit.admin(base, '/applications/add', { application: own,
        attribute: 'appAuthzenApplication', value: w.gatewayApp });
      await member(own);
      const password = crypto.randomBytes(18).toString('base64url');
      const made = await kit.admin(base,
        '/applications/issue-tls-client-certificate', { application: own,
          password: password, keyAlg: 'ec-p384', label: 'gateway' });
      w.asker = { certPem: [made.certificate.certificatePem].concat(
        made.certificate.chainPem || []).join('\n'),
      keyPem: String(crypto.createPrivateKey({ key: made.files.key.text,
        format: 'pem', passphrase: password }).export({ format: 'pem',
                                                        type: 'pkcs8' })) };
    } else if (gateway.asksWithCertificate) {
      // LiteLLM. The realm issues the certificate on the gateway's one
      // application, and that application is the only one it may ask about.
      await member(own);
      const password = crypto.randomBytes(18).toString('base64url');
      const made = await kit.admin(base,
        '/applications/issue-tls-client-certificate', { application: own,
          password: password, keyAlg: 'ec-p384', label: 'gateway' });
      w.asker = { certPem: [made.certificate.certificatePem].concat(
        made.certificate.chainPem || []).join('\n'),
      keyPem: String(crypto.createPrivateKey({ key: made.files.key.text,
        format: 'pem', passphrase: password }).export({ format: 'pem',
                                                        type: 'pkcs8' })) };
      await kit.admin(base, '/xacml/authzen/set-scope',
                      { caller: own, applications: [own] });
    } else if (can.asksAuthzen) {
      // The gateway in the companion asks as its own client, whose grants
      // already hold `client_credentials` (`ACTS`).
      await asksByToken(own);
    } else {
      // A service asks about its own application, as its own client.
      for (const name of Object.keys(w.services)) {
        const client = w.services[name].client;
        if (!isAgent(name)) {
          await kit.admin(base, '/applications/add', { application: client,
            attribute: 'oauthGrantType', value: 'client_credentials' });
        }
        await asksByToken(client);
        await kit.admin(base, '/xacml/authzen/set-scope',
                        { caller: client, applications: [client] });
      }
    }
    log.debug('Leaving authzenCallers().');
  }

  // Each agent's client and the host it runs on. The AGENT is not made here:
  // registering it is an administrator's act, `register()`.
  async function party(name, jwk, fields) {
    log.debug('Entering party(). ' + name);
    const client = clientOf(name);
    // The peers this agent is: their addresses and permissions are its own.
    const peers = Object.keys(w.peers).filter(function (one) {
      return w.peers[one].agent === name;
    }).map(function (one) {
      return w.peers[one].audience;
    });
    const others = function (list) {
      log.debug('Entering others().');
      log.debug('Leaving others().');
      return list.filter(function (one) {
        return one !== client;
      });
    };
    await application(client, jwk, Object.assign({
      oauthAudience: ['https://' + client + '.example.com'].concat(peers) },
    ACTS, { appAllowedToDelegateTo: others(receivers) }, peers.length ? {
      oauthPermissionBaseUri: peers[0],
      oauthPermission: [].concat.apply([], peers.map(function (one) {
        return declared[one];
      })),
      appAllowedToActOnBehalfOf: others(callers) } : {}, fields || {}));
    w.agents[name] = { name: name, client: client, urn: '' };
    log.debug('Leaving party().');
  }
  for (const name of (spec.agents || []).filter(function (one) {
    return !w.services[one];
  })) {
    if (name === signsInAs) {
      // Its client is the sign-in application, made above.
      w.agents[name] = { name: name, client: web, urn: '' };
      continue;
    }
    await party(name, set.keys[clientOf(name)]);
  }
  await party('gateway', gateway.inCompanion ? set.keys[own]
    : w.strict ? w.keyFor(own).jwk : null,
              Object.assign({
                // Its own address, and the one the second application had
                // (`gateway-api`), carried over with the rest of that one's
                // settings: nobody asks for a token to it.
                oauthAudience: [w.audience, placeOf('gateway-api')],
                oauthPermissionBaseUri: w.audience,
                oauthPermission: declared[w.audience],
                appAllowedToActOnBehalfOf: callers.filter(function (one) {
                  return one !== own;
                }) },
              gateway.clientFields ? gateway.clientFields(w) : {}));
  w.secrets['the gateway\'s client secret'] = secrets[own];
  await gatewayRulesOn(own);
  await authzenCallers();
  // A client that asks for itself is issued a permission by its role. After
  // the gateway's application, which defines the permissions of the
  // gateway's own address: a role is given only a permission some
  // application defines.
  if (spec.unattended) {
    const role = 'unattended-' + stamp;
    await kit.admin(base, '/roles/create-role', { role: role });
    for (const name of spec.unattended) {
      await kit.admin(base, '/roles/add-member', { role: role,
        kind: 'application', member: clientOf(name) });
    }
    for (const one of permissions) {
      await kit.admin(base, '/roles/add-permission',
                      { role: role, permission: one });
    }
  }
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
   * The administrator registers an agent on the console, naming the host
   * it runs on, and makes it active. The application is set on the host
   * and the agent's own OAuth client is left out (#3695): it acts as its
   * host's application.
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
    said.host = agent.host;
    agent.displayName = said.displayName;
    agent.id = await w.people.admin.register(said);
    agent.urn = 'urn:uuid:' + agent.id;
    log.debug('Leaving register().');
    return w.people.admin.agent(agent.id, 'activate',
                                { reason: 'Registered for work' });
  };

  const called = gateway.title + ' ' + stamp;
  // `spec.gatewayForm` is the kit's, one of GATEWAY_FORMS.
  w.gatewayForm = spec.gatewayForm === 'agent' ? 'agent' : 'application';
  if (w.gatewayForm === 'agent') {
    // THE GATEWAY ALSO REGISTERED AS AN AGENT, the older form: it keeps its
    // application, which is the agent's credential, and is registered and
    // active as an agent too, on a host of its own (rcbj, 2026-12-29: the
    // gateway is always an application). Each agent hands it a
    // delegation below its own (`grant()`), and a token's `act` names it by
    // its agent's urn.
    const holder = w.people[(spec.people || [])[0]] || w.people.admin;
    Object.assign(w.agents.gateway, await kit.agent(base, holder.username,
      own, 'A gateway in front of agents.', called),
    { displayName: called, standsIn: false });
    await w.hosted('gateway');
    // The lab's gateway is told its agent's name.
    await w.setup();
  } else {
    // THE GATEWAY AS AN APPLICATION (rcbj, 2026-12-28): no agent, no host and
    // no delegation of its own. Each agent's application names it in
    // `oauthDownstreamDelegationActor` (below), and its exchange is decided on
    // the agent's
    // delegation. Its exchange is an ordinary one, so a token's `act` names
    // it by its client id: `urn:sts:client:<id>` where the realm writes a
    // client's subject that way (RFC 9700 mode), which the kit reads as the
    // same name.
    Object.assign(w.agents.gateway, { id: '', displayName: called,
      urn: own, standsIn: true });
  }
  // Each agent's application names its gateway in both forms: the gateway is
  // always an application, and in the agent form the client it names is the
  // gateway agent's own. A person's approval for the agent carries over to a
  // gateway registered as an agent only where the agent's application names
  // it (#3585), so without this line the agent form could never pay.
  for (const name of Object.keys(w.agents).filter(function (one) {
    return one !== 'gateway';
  })) {
    await kit.admin(base, '/applications/add', {
      application: w.agents[name].client,
      attribute: 'oauthDownstreamDelegationActor', value: own });
    // In the agent form the agent may hand on to the gateway, and its
    // application says so: the portal offers a person the agents an agent's
    // client delegates to, so a grant made there is one the gateway can be
    // below (depth 2). The one client (`signsInAs`) is such an application.
    if (w.gatewayForm === 'agent') {
      const entry = (await kit.call('GET', base +
        '/admin-api/applications?application=' +
        encodeURIComponent(w.agents[name].client))).json || {};
      // The answer's shape is the model's; the list is wherever it holds
      // the attribute.
      const listed = [];
      (function walk(o) {
        if (!o || typeof o !== 'object') {
          return;
        }
        if (Array.isArray(o.appAllowedToDelegateTo) ||
            typeof o.appAllowedToDelegateTo === 'string') {
          listed.push(...[].concat(o.appAllowedToDelegateTo));
        }
        Object.keys(o).forEach(function (k) {
          if (k !== 'appAllowedToDelegateTo') {
            walk(o[k]);
          }
        });
      })(entry);
      if (listed.indexOf(own) < 0) {
        await kit.admin(base, '/applications/add', {
          application: w.agents[name].client,
          attribute: 'appAllowedToDelegateTo', value: own });
      }
    }
  }
  // A gateway registered as an agent is handed a delegation below each
  // agent's, where it exchanges.
  const gatewayHop = can.exchanges && w.gatewayForm === 'agent';

  /**
   * The agents a tool's token names, the one that called the tool first.
   *
   * @param {...string} names - the agents behind the gateway, the last to
   *   act first
   * @returns {string[]} their names: the gateway first where it exchanged
   *   their token, and only theirs where they called the tool themselves
   */
  w.acting = function () {
    log.debug('Entering acting().');
    const behind = Array.prototype.slice.call(arguments);
    log.debug('Leaving acting().');
    return can.exchanges ? ['gateway'].concat(behind) : behind;
  };

  // A delegation below another, from its delegate to one of the agents. It is
  // no wider than what is above it.
  async function below(parent, from, to, narrower) {
    log.debug('Entering below(). ' + to);
    const listed = await kit.call('GET', base +
      '/admin-api/agent-delegations?relationship=' +
      encodeURIComponent(parent.id));
    const above = (listed.json || {}).relationship;
    assert.ok(above, listed.text.slice(0, 300));
    const terms = Object.assign({}, narrower, {
      expiresAt: narrower.expiresAt || above.expiresAt });
    const passed = w.permissions(parent.audiences, narrower.scopes ||
                                 parent.scopes);
    const made = await kit.delegate(base, from, w.agents[to].urn,
      w.people[parent.person].dn, Object.assign({ audiences: parent.audiences,
        resources: parent.audiences, operations: parent.operations,
        depth: 1, approval: parent.approval, parent: parent.id }, terms,
      { scopes: passed, heldScopes: passed }));
    log.debug('Leaving below(). ' + made.id);
    return made.id;
  }

  /**
   * A person delegates to an agent, on the portal.
   *
   * @param {string} who - the person
   * @param {string} agent - the agent
   * @param {object} terms - `scopes`, `services`, `operations`, `days`,
   *   `approval`, `delegates` (agents), `peers`, `depth` (2 unless said),
   *   `backends`, and `bridges`, the agents that reach them for this one,
   *   each with a delegation below its own, and `unattended`, for an agent
   *   that also runs with nobody present
   * @returns {Promise<object>} `{ id, onward }`: the delegation, and the one
   *   a gateway's exchange is decided on, which is the same
   */
  w.grant = async function (who, agent, terms) {
    log.debug('Entering grant(). ' + who + ' ' + agent);
    // Only an agent is delegated to, never the gateway (rcbj, 2026-12-28).
    // A gateway that exchanges is let by the agent's application to
    // exchange its tokens; one that does not carries the agent's model
    // traffic, and the agent calls the services itself.
    assert.notStrictEqual(agent, 'gateway', 'nobody delegates to a gateway');
    const to = agent;
    const reached = (terms.services || []).map(function (name) {
      return w.services[name].audience;
    }).concat((terms.peers || []).map(function (name) {
      return w.peers[name].audience;
    }), (terms.backends || []).map(function (name) {
      return w.backends[name].audience;
    }));
    const bridges = terms.bridges || [];
    const audiences = (can.exchanges ? [w.audience] : []).concat(reached);
    const operations = [SEEING].concat(terms.operations);
    // In the agent form the gateway is one the agent may hand on to, and
    // the bridges, which hang below the gateway's delegation then, stay on
    // the list: a child's list cannot name more than its parent's.
    const delegates = (gatewayHop ? ['gateway'] : []).concat(bridges,
      terms.delegates || []).map(function (name) {
      return w.agents[name].urn;
    });
    const approval = terms.approval || 'none';
    const asked = Object.assign({
      scopes: w.permissions(audiences, terms.scopes),
      audiences: audiences, resources: audiences, operations: operations,
      approval: approval }, delegates.length ? { delegates: delegates } : {},
    terms.backupGroup ? { backupApproverGroup: terms.backupGroup } : {},
    terms.unattended ? { unattended: true } : {});
    // More agents in a row than the realm lets a person allow is an
    // administrator's act.
    const id = terms.depth > hops ? (await kit.delegate(base,
      w.people[who].dn, w.agents[to].urn, w.people[who].dn,
      Object.assign(asked, { depth: terms.depth, expiresAt: new Date(
        Date.now() + (terms.days || 1) * DAY_MS).toISOString() }))).id
      : await w.people[who].grant(Object.assign({ agent: w.agents[to].urn,
        expiresInDays: terms.days || 1 }, asked,
      terms.depth ? { depth: terms.depth } : {}));
    // `onward` is the delegation a gateway's exchange is decided on: the
    // agent's own.
    const made = { id: id, onward: id, person: who, agent: to,
      depth: terms.depth || PORTAL_HOPS, scopes: terms.scopes,
      operations: operations, approval: approval, audiences: audiences };
    if (gatewayHop) {
      // THE AGENT FORM: what the agent lets the gateway do for it, below
      // what it was given. No person's act: an operator puts a gateway in
      // front of an agent.
      made.onward = await below(made, w.agents[agent].urn, 'gateway',
        bridges.length ? { depth: 2, delegates: bridges.map(function (name) {
          return w.agents[name].urn;
        }) } : {});
    }
    for (const name of bridges) {
      // A bridge reaches a back end for the agent, on a delegation below the
      // agent's, or, in the agent form, below the gateway's.
      w.grants[name] = { id: gatewayHop
        ? await below(Object.assign({}, made, { id: made.onward }),
                      w.agents.gateway.urn, name, {})
        : await below(made, w.agents[agent].urn, name, {}) };
    }
    w.grants[agent] = made;
    log.debug('Leaving grant(). ' + id);
    return made;
  };

  /**
   * An agent hands part of what it was given to another agent, which may use
   * the gateway for it. The person's grant has to name the other agent in
   * `delegates` and leave a hop for it, and one for an exchanging gateway:
   * `depth` 3 there.
   *
   * @param {string} from - the agent with a grant
   * @param {string} to - the other
   * @param {object} [terms] - `scopes`, `operations` and `expiresAt`, each
   *   the same as above when left out
   * @returns {Promise<object>} `{ id, onward }`, as `grant()` answers
   */
  /**
   * The delegation a gateway's exchange of an agent's token is decided on,
   * for a delegation a scenario made itself: the agent's own, or, in the
   * agent form, one the agent hands the gateway below it.
   *
   * @param {object} made - the agent's delegation, as `grant()` answers it
   * @param {string} agent - the agent
   * @returns {Promise<string>} the delegation's id
   */
  w.toGateway = async function (made, agent) {
    log.debug('Entering toGateway(). ' + agent);
    const id = gatewayHop ? await below(made, w.agents[agent].urn,
                                        'gateway', {}) : made.id;
    log.debug('Leaving toGateway(). ' + id);
    return id;
  };
  w.handOff = async function (from, to, terms) {
    log.debug('Entering handOff(). ' + from + ' ' + to);
    const parent = w.grants[from];
    const asked = terms || {};
    const made = Object.assign({}, parent, { agent: to,
      depth: parent.depth - 1, scopes: asked.scopes || parent.scopes,
      operations: asked.operations ? [SEEING].concat(asked.operations)
        : parent.operations });
    made.id = await below(parent, w.agents[from].urn, to, Object.assign({
      scopes: made.scopes, operations: made.operations, depth: made.depth,
      expiresAt: asked.expiresAt }, gatewayHop
      ? { delegates: [w.agents.gateway.urn] } : {}));
    // In the agent form the gateway's exchange is decided on a delegation
    // the new agent hands it in turn.
    made.onward = gatewayHop ? await below(made, w.agents[to].urn, 'gateway',
                                           {}) : made.id;
    w.grants[to] = made;
    log.debug('Leaving handOff(). ' + made.id);
    return made;
  };

  /**
   * What the application checks of an ID token: the signature with the
   * published key, who issued it, whom it is for, that it is still good, and
   * that it answers this sign-in.
   *
   * @param {string} idToken - the ID token
   * @param {string} nonce - what the application sent
   * @returns {Promise<object>} its header and its claims
   */
  w.checksIdToken = async function (idToken, nonce) {
    log.debug('Entering checksIdToken().');
    assert.ok(idToken, 'the sign-in brought no ID token');
    const parts = idToken.split('.');
    const read = (part) => JSON.parse(Buffer.from(part, 'base64url')
      .toString('utf8'));
    const header = read(parts[0]);
    const claims = read(parts[1]);
    const jwk = (await kit.call('GET', w.metadata.jwks_uri)).json.keys
      .find((one) => one.kid === header.kid);
    assert.ok(jwk, 'the key of the ID token is not published');
    const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    const signed = Buffer.from(parts[0] + '.' + parts[1]);
    const signature = Buffer.from(parts[2], 'base64url');
    const hash = 'sha' + String(header.alg).slice(2);
    assert.ok(/^(RS|ES)(256|384|512)$/.test(header.alg), header.alg);
    assert.ok(crypto.verify(hash, signed, jwk.kty === 'EC'
      ? { key: key, dsaEncoding: 'ieee-p1363' } : key, signature),
    'the ID token\'s signature');
    assert.strictEqual(claims.iss, w.metadata.issuer);
    assert.ok([].concat(claims.aud).includes(web), 'its audience');
    assert.ok(claims.exp > Date.now() / 1000, 'it has expired');
    assert.strictEqual(claims.nonce, nonce, 'its nonce');
    log.debug('Leaving checksIdToken().');
    return { header, claims };
  };

  /**
   * A person signs in to the application their agent is in, in their own
   * browser, for a token addressed to one place.
   *
   * @param {string} who - the person
   * @param {string} [audience] - the application itself when left out,
   *   whose token an agent exchanges
   * @param {string[]} [wanted] - the scopes, all of the world's when left
   *   out
   * @returns {Promise<string>} the token
   */
  w.signIn = async function (who, audience, wanted) {
    log.debug('Entering signIn(). ' + who);
    const verifier = crypto.randomBytes(32).toString('base64url');
    const state = crypto.randomBytes(12).toString('hex');
    const nonce = crypto.randomBytes(12).toString('hex');
    const address = await w.authorizeAt({
        response_type: 'code', client_id: web,
        redirect_uri: landing, scope: audience ? ['openid'].concat(
          w.permissions(audience, wanted || scopes)).join(' ') : 'openid',
        state: state, nonce: nonce, code_challenge: s256(verifier),
        code_challenge_method: 'S256',
        resource: audience || site });
    const landed = new URL(await w.people[who].visit(address, landing));
    assert.strictEqual(landed.searchParams.get('state'), state, who +
      '\'s sign-in ended with ' + landed.searchParams.get('error'));
    const got = await w.token(web, { grant_type: 'authorization_code',
      code: landed.searchParams.get('code'), redirect_uri: landing,
      code_verifier: verifier });
    assert.ok(got.json.access_token, who + '\'s token: ' + got.status + ' ' +
      got.text.slice(0, 300));
    const token = got.json.access_token;
    // OpenID Connect: the ID token says who signed in, and the application
    // checks it as Core 1.0 section 3.1.3.7 says before it uses anything.
    w.idToken = await w.checksIdToken(got.json.id_token, nonce);
    w.secrets[who + '\'s token ' + Object.keys(w.secrets).length] = token;
    // The ID token checked above is also what a task may show as its
    // subject token, and the film shows its nonce.
    w.rawIdToken = got.json.id_token;
    w.nonce = nonce;
    w.people[who].sub = w.idToken.claims.sub;
    log.debug('Leaving signIn().');
    return token;
  };

  /**
   * A person signs in at another organization's issuer, in their own
   * browser, for one of its agents.
   *
   * @param {string} who - the person, one of the issuer's `people`
   * @param {string} issuer - the issuer
   * @param {string} agent - the agent
   * @returns {Promise<object>} `{ token, subject, shown }`: the identity
   *   token, who they are there, and a picture of the page they saw
   */
  w.signInAt = async function (who, issuer, agent) {
    log.debug('Entering signInAt(). ' + who + ' ' + issuer);
    const at = lab + '/issuers/' + issuer;
    // That issuer is the companion's, and so is where it sends people.
    const back = lab + '/landed';
    const verifier = crypto.randomBytes(32).toString('base64url');
    const state = crypto.randomBytes(12).toString('hex');
    const address = at + '/authorize?' + new URLSearchParams({
      response_type: 'code', client_id: w.agents[agent].client,
      redirect_uri: back, state: state, code_challenge: s256(verifier),
      code_challenge_method: 'S256' });
    await w.people[who].at(address);
    const shown = { text: await w.people[who].shows(),
                    picture: await w.people[who].screenshot() };
    const landed = new URL(await w.people[who].visit(address, back));
    assert.strictEqual(landed.searchParams.get('state'), state);
    const got = await kit.call('POST', at + '/token', new URLSearchParams({
      grant_type: 'authorization_code', client_id: w.agents[agent].client,
      code: landed.searchParams.get('code'), code_verifier: verifier }));
    assert.ok(got.json.id_token, who + ' at ' + issuer + ': ' + got.status +
      ' ' + got.text.slice(0, 300));
    w.secrets[who + '\'s ' + IDENTITY + ' ' + Object.keys(w.secrets).length] =
      got.json.id_token;
    log.debug('Leaving signInAt().');
    return { token: got.json.id_token, shown: shown,
      subject: JSON.parse(Buffer.from(got.json.id_token.split('.')[1],
                                      'base64url').toString('utf8')).sub };
  };

  // `meta` by the name the gateway lists each tool under.
  function metaOf(name, meta) {
    log.debug('Entering metaOf(). ' + name);
    const out = {};
    w.services[name].tools.forEach(function (one) {
      if ((meta || {})[one.name]) {
        out[gateway.toolName(w.services[name], one.name)] = meta[one.name];
      }
    });
    log.debug('Leaving metaOf().');
    return out;
  }

  // Where an agent works, and what lets it in: at each service and at the
  // model through the gateway, and at each peer. `subject()` is a token to
  // exchange, a new one each time.
  async function taskOf(agent, asked, subject) {
    log.debug('Entering taskOf(). ' + agent);
    const wanted = w.permissions(w.audience, asked.scopes ||
      (w.grants[agent] || {}).scopes || scopes);
    const body = { message: asked.message, pauseAfter: asked.pauseAfter,
      pauseAt: asked.pauseAt, self: asked.self, assertion: asked.assertion,
      workload: asked.workload, identity: asked.identity, holds: asked.holds,
      proof: asked.proof, tools: [], peers: [] };
    const routes = [];
    // The realm holds a token to the first audience it was exchanged for, so
    // each place has one of its own, and the model shares a service's.
    let forGateway;
    for (const name of asked.services || []) {
      const at = gateway.place(w, w.services[name]);
      const route = asked.outbound ? asked.outbound + '-' + name : '';
      if (route) {
        routes.push({ name: route, url: at.url });
      }
      // An outside agent has a token of the realm's and no key of a
      // gateway's, whatever the gateway takes.
      const byToken = can.takesToken || !!asked.identity;
      const token = byToken ? await subject() : undefined;
      forGateway = forGateway || token;
      body.tools.push({ name: name, version: asked.version,
        url: route ? lab + '/outbound/' + route
        : at.url, access: byToken ? { audience: w.audience,
          scope: wanted.join(' '), subjectToken: token,
          subjectTokenType: asked.subjectTokenType,
          details: (asked.details || {})[name],
          headers: can.takesToken ? at.headers : undefined,
          header: gateway.header, target: at.url,
          scheme: can.checksKey ? 'DPoP' : 'Bearer' }
          : { headers: at.headers }, meta: metaOf(name, asked.meta),
        known: ((asked.known || {})[name] || []).map(function (tool) {
          return gateway.toolName(w.services[name], tool);
        }) });
    }
    // A gateway that stands in front of no agent has no address for one.
    for (const name of can.a2a ? asked.peers || [] : []) {
      // `at.gate` is a gateway that is let in at with a token of its own,
      // beside the one for the peer.
      const peer = w.peers[name];
      const at = gateway.peerPlace(w, peer);
      body.peers.push({ name: name, card: at.card, url: at.url,
        access: { audience: peer.audience,
          scope: w.permissions(peer.audience, [peer.scope])[0],
          subjectToken: await subject(), headers: at.headers,
          gate: at.gate ? { audience: w.audience, scope: wanted.join(' '),
            subjectToken: await subject(), header: gateway.gateHeader }
            : undefined } });
    }
    if (routes.length) {
      const set = await w.at('/_outbound', { routes: routes });
      assert.ok(set.json.ok, set.text.slice(0, 300));
    }
    // An agent whose gateway has no place for a model holds the provider's key
    // itself, and so does one that has a model of its own.
    const through = can.model && !asked.ownModel;
    const model = through ? gateway.modelPlace(w) : { url: w.lab +
      '/model/v1', headers: { Authorization: 'Bearer ' + w.model.key } };
    body.model = { url: model.url, name: model.name || w.model.name,
      // Sent as the tools' token is: a gateway that checks no key takes a
      // token bound to one as a bearer token.
      access: through && can.modelTakesToken ? { audience: w.audience,
        scope: wanted.join(' '), header: gateway.header,
        subjectToken: forGateway || await subject(),
        subjectTokenType: asked.subjectTokenType,
        scheme: can.checksKey ? 'DPoP' : 'Bearer' }
        : { headers: model.headers } };
    log.debug('Leaving taskOf().');
    return body;
  }

  /**
   * Gives an agent a task and answers what it did. The person's token is
   * asked for in their browser, one for each service behind an exchanging
   * gateway: the realm holds a token to the first audience it was exchanged
   * for.
   *
   * @param {string} agent - the agent
   * @param {object} asked - `person`, or `self` for an agent nobody asked,
   *   or `assertion` for another organization's; `workload`, the JWT-SVID it
   *   shows as the actor token; `message`; `services`; `peers`; `scopes`;
   *   `details` by service; `meta` by tool; `pauseAfter`;
   *   `pauseAt: 'call'`, which waits with the model's first call to make;
   *   `version`, the MCP version the agent speaks, or the earlier one;
   *   `known`, by service, the tools somebody told the agent of, which it
   *   tries though the gateway did not list them. For an agent of another
   *   organization: `identity`, `{ issuer, token }` from `signInAt()`;
   *   `holds`, that its token is bound to a key of its own, and `proof`, what
   *   is wrong with the proof of it; `outbound`, the gateway its requests
   *   leave by, whose routes are then `outbound:<its name>-<service>`;
   *   `ownModel`, that it asks a model without this organization's gateway
   * @returns {Promise<object>} `{ status, answer, steps, run }`
   */
  w.ask = async function (agent, asked) {
    log.debug('Entering ask(). ' + agent);
    const type = asked.subjectTokenType || w.subjectTokenType;
    const body = await taskOf(agent, Object.assign({}, asked,
      { subjectTokenType: type }), function () {
      return asked.person ? w.subjectOf(asked.person, type) : undefined;
    });
    const r = await w.at('/agents/' + agent + '/task', body);
    assert.strictEqual(r.status, HttpStatus.OK, agent + '\'s task: ' +
      r.text.slice(0, 400));
    assert.ok(r.text.indexOf('eyJ') < 0, 'a token was answered');
    log.debug('Leaving ask(). ' + r.json.status);
    return r.json;
  };

  /**
   * The token an agent exchanges for a person, from a new sign-in in their
   * browser: the access token, or the ID Token of the same sign-in where
   * the type asked for names one. A world whose agent shows the ID Token
   * whenever it is not told otherwise says so in `w.subjectTokenType`.
   *
   * @param {string} who - the person
   * @param {string} [type] - the subject token type the agent shows
   * @returns {Promise<string>} the token
   */
  w.subjectOf = async function (who, type) {
    log.debug('Entering subjectOf(). ' + who);
    const token = await w.signIn(who);
    if (/id_token$/.test(String(type || w.subjectTokenType || ''))) {
      assert.ok(w.rawIdToken, 'the sign-in issued no ID token');
      log.debug('Leaving subjectOf(). The ID token.');
      return w.rawIdToken;
    }
    log.debug('Leaving subjectOf().');
    return token;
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
  w.connect = async function (who, agent, names) {
    log.debug('Entering connect(). ' + who);
    await gateway.connect(w, who, agent, names || Object.keys(w.services));
    await w.peerUp();
    log.debug('Leaving connect().');
  };

  /**
   * A person asks the model themselves, from their own application, at the
   * gateway in front of it.
   *
   * @param {string} who - the person
   * @param {string} message - what they ask
   * @returns {Promise<object>} `{ status, text, answer }`
   */
  w.askModel = async function (who, message) {
    log.debug('Entering askModel(). ' + who);
    const at = gateway.modelPlace(w);
    const headers = Object.assign({}, at.headers);
    if (can.modelTakesToken) {
      const token = await w.signIn(who, w.audience);
      [].concat(gateway.header || 'Authorization').forEach(function (name) {
        headers[name] = 'Bearer ' + token;
      });
    }
    const r = await kit.call('POST', at.url + '/chat/completions', {
      model: at.name || w.model.name,
      messages: [{ role: 'user', content: message }] }, headers);
    const choice = ((r.json || {}).choices || [])[0] || {};
    log.debug('Leaving askModel(). ' + r.status);
    return { status: r.status, text: r.text,
             answer: String((choice.message || {}).content || '') };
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

  /**
   * Sets the peers up. Each does what it is asked as its own agent, with the
   * services and the `peers` its row names and the token it was handed, so
   * it is set up again
   * once the gateway has an address for each service.
   */
  w.peerUp = async function () {
    log.debug('Entering peerUp().');
    const peers = [];
    for (const one of spec.peers || []) {
      peers.push({ name: one.name, agent: one.agent,
        audience: w.peers[one.name].audience, skills: one.skills || [],
        // It asks about a token for it as its agent's one application.
        api: { client: clientOf(one.agent) },
        description: one.description || one.name,
        task: await taskOf(one.agent, { services: one.services,
          peers: one.peers, scopes: one.scopes },
        async function () {
          log.debug('Entering subject(). What it is handed.');
          log.debug('Leaving subject().');
          return undefined;
        }) });
    }
    if (peers.length) {
      const r = await w.at('/_peers', { peers: peers });
      assert.ok(r.json.ok, r.text.slice(0, 300));
    }
    log.debug('Leaving peerUp().');
  };

  /** What each peer's agent did in its tasks: `[{ id, state, steps }]`. */
  w.peerTasks = async function () {
    log.debug('Entering peerTasks().');
    const r = await w.at('/_arrived', { after: seen, secrets: {} });
    log.debug('Leaving peerTasks().');
    return r.json.tasks;
  };

  /** Ends the browsers, and the anchors this world had trusted. */
  w.close = async function (failed) {
    log.debug('Entering close().');
    for (const name of Object.keys(w.people)) {
      await w.people[name].close();
    }
    await w.front.close();
    if (plain) {
      plain();
    }
    await credentials.settleAnchors(root, w.anchors, failed || null);
    log.debug('Leaving close().');
  };

  // One application per party: the gateway's, each service's, each back
  // end's that is an application, and none for asking AuthZEN.
  const parties = { gateway: own, pep: null };
  Object.keys(w.services).forEach(function (name) {
    parties[name] = w.services[name].client;
  });
  (spec.backends || []).forEach(function (one) {
    if (one.kind !== 'kerberos') {
      parties[one.name] = clientOf(one.name);
    }
  });
  // A peer is its agent's application, and has none of its own.
  Object.keys(w.peers).forEach(function (name) {
    parties[w.peers[name].agent] = w.peers[name].client;
  });
  await oneApplicationPerParty(base, parties, stamp);
  log.debug('Leaving make(). ' + id);
  return w;
}

/**
 * That the realm holds ONE application for each party of this world (rcbj,
 * 2026-12-30: "Do not create multiple application objects to represent the
 * same thing"): for the gateway its own client's, in either form, and no
 * other of this world's naming it (`e2e-gateway-api-<stamp>` was one); for
 * each service and back end its own; and none for a party that has no
 * application at all (`null`), as asking AuthZEN, which was
 * `e2e-pep-<stamp>`. A host, an agent and a delegation name an application;
 * none makes another.
 *
 * @param {string} base - the realm's base URL
 * @param {object} parties - each party's name and its one client id, or
 *   `null` for one that has none
 * @param {string} stamp - the world's stamp, the end of each of its names
 */
async function oneApplicationPerParty(base, parties, stamp) {
  log.debug('Entering oneApplicationPerParty().');
  for (const name of Object.keys(parties)) {
    const prefix = 'e2e-' + name;
    const listed = await kit.call('GET', base + '/admin-api/applications?' +
      new URLSearchParams({ q: prefix, per: '200' }).toString());
    assert.strictEqual(listed.status, HttpStatus.OK,
                       listed.text.slice(0, 300));
    const found = (listed.json.applications || []).map(function (one) {
      return String(one.identifier || '');
    }).filter(function (identifier) {
      return identifier.indexOf(prefix + '-') === 0 &&
        identifier.slice(-(stamp.length + 1)) === '-' + stamp;
    });
    assert.deepStrictEqual(found, parties[name] ? [parties[name]] : [],
      'the ' + name + ' is not one application: ' + JSON.stringify(found));
  }
  log.debug('Leaving oneApplicationPerParty().');
}

module.exports = { make: make, trying: trying, GATEWAY_FORMS: GATEWAY_FORMS,
  COMPANION: COMPANION,
  SEEING: SEEING, IDENTITY: IDENTITY };
