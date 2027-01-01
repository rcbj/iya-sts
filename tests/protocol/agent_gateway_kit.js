// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_gateway_kit.js
//
// ---------------------------------------------------------------------------
// ONE REALM SET UP FOR ONE REAL MCP GATEWAY (#3028, section 19).
//
// The gateways nobody here wrote run beside the test stack
// (docker-compose-agent-gateways.yml), each driven by a job of its own. This
// is what those jobs share. `realm()` makes a throwaway realm through
// /admin-api:
//
//   a person       signs in to a web application for a token addressed to
//                  the gateway;
//   the worker     an agent. It exchanges that token (RFC 8693) for one that
//                  names it, and calls the gateway with it;
//   the gateway    an OAuth client of its own, which exchanges again for one
//                  tool server at a time. It is an application that stands in
//                  for the worker or, the second time the job runs, an agent
//                  below the worker's delegation (`play()`);
//   two servers    of tools, each with an audience of its own;
//   an enforcement
//   point          a client certificate that may ask AuthZEN about this one
//                  application.
//
// LITELLM'S REALM IS THREE APPLICATIONS (rcbj, 2026-12-31), and only when
// `options.threeApplications` is set, which one job sets. The person signs
// in at the worker's own client. The gateway's one entry holds the audience,
// the exchange and the certificate. One tool server answers `search`,
// `publish`, `pay` and `purge`. Every other job keeps the shape above.
//
// THE FOUR TOOLS ARE FOUR ANSWERS. `search` and `book` may be seen and
// called. `publish` may be seen and not called, so the two questions are
// two. `purge` is in nobody's delegation, so it is not even seen.
//
// EVERY SECRET IS MADE HERE, in this run, and reaches the gateway through a
// volume that is removed with the stack. The gateway's directory is
// `AGENT_GATEWAYS_DIR/<name>`; `place()` writes a file there for the
// gateway's own user and nobody else's.
//
// `declines()` is the skip for a run that brought no gateway up. A run that
// named one that does not answer FAILS.
//
// Not a job.
// ---------------------------------------------------------------------------

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const https = require('https');
const path = require('path');
const HttpStatus = require('../../common/http_status');
const serviceTrust = require('../tools/service_trust.js');
const credentials = require('../tools/pep-credential.js');
const kit = require('./agent_job_kit.js');
const chain = require('./token_exchange_chain_kit.js');
const registry = require('./sts_applications.js');
const expectation = require('./expectation.js');
const toolServers = require('./agent_gateway_tools.js');

const log = require('bunyan').createLogger({ name: 'agent_gateway_kit',
  level: process.env.LOG_LEVEL || 'info' });

const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';
const TEMPLATES = path.join(__dirname, '..', 'agent-gateways');
// What `tools/list` asks a tool's delegation for.
const SEEING = 'list';
// What the gateway is registered as: a job runs with each.
const FORMS = { APPLICATION: 'application', AGENT: 'agent' };

// The realm's own policy lets every AuthZEN question through, so what the
// agents are refused is the agent policy's.
const OPEN = [
  'namespace agw {',
  '    attribute protocol { category = environmentCat',
  '        id = "urn:sts:xacml:protocol" type = string }',
  '    policy open {',
  '        apply firstApplicable',
  '        target clause protocol == "authzen"',
  '        rule all { permit }',
  '    }',
  '}'].join('\n');

// Where the gateway answers, or '' where this run has none.
function gatewayUrl(name) {
  log.debug('Entering gatewayUrl(). ' + name);
  log.debug('Leaving gatewayUrl().');
  return String(process.env['AGENT_GATEWAY_' + name.toUpperCase() +
    '_URL'] || '').replace(/\/+$/, '');
}

// True, having said so, where this run brought no gateway up.
function declines(name) {
  log.debug('Entering declines(). ' + name);
  const none = !gatewayUrl(name);
  if (none) {
    expectation.declineToRun(log, 'this run has no ' + name + ' gateway. ' +
      './run-tests.sh starts the gateways in the modes ' +
      'STS_TEST_AGENT_GATEWAYS_MODES names (none by default).');
  }
  log.debug('Leaving declines().');
  return none;
}

// The release of the image the stack runs, which is where the version is
// pinned.
function version(name) {
  log.debug('Entering version(). ' + name);
  const compose = fs.readFileSync(path.join(__dirname, '..', '..',
    'docker-compose-agent-gateways.yml'), 'utf8');
  const block = compose.split('\n  ' + name + ':\n')[1] || '';
  log.debug('Leaving version().');
  return (/image: \S+?:(v[0-9.]+)@/.exec(block) || [])[1] || 'unknown';
}

// The gateway's directory, which it mounts at /gateway and only reads.
function directory(name) {
  log.debug('Entering directory().');
  log.debug('Leaving directory().');
  return path.join(process.env.AGENT_GATEWAYS_DIR || '/run/agent-gateways',
                   name);
}

// Puts one file in the gateway's directory in one step, readable by the
// gateway's group (the directory's, tests/agent-gateways/prepare.sh) and by
// nobody else.
function place(name, file, text) {
  log.debug('Entering place(). ' + name + '/' + file);
  const target = path.join(directory(name), file);
  const partial = target + '.new';
  fs.writeFileSync(partial, text, { mode: 0o640 });
  fs.chmodSync(partial, 0o640);
  fs.renameSync(partial, target);
  log.debug('Leaving place().');
}

// Lets a gateway that waits (tests/agent-gateways/wait.sh) start, with these
// variables in its environment. `ready` is written last.
function start(name, environment) {
  log.debug('Entering start(). ' + name);
  place(name, 'environment', Object.keys(environment).map(function (key) {
    const value = String(environment[key]);
    assert.ok(!/['\n]/.test(value), key + ' cannot be quoted');
    return key + '=\'' + value + '\'\n';
  }).join(''));
  // One that already runs for another job starts again for this one.
  place(name, 'ready', kit.stamp() + '\n');
  log.debug('Leaving start().');
}

// A file of tests/agent-gateways/ with every `@NAME@` filled in. One nobody
// gave a value is an error, and so is a value nothing asked for.
function template(file, values) {
  log.debug('Entering template(). ' + file);
  const used = {};
  const text = fs.readFileSync(path.join(TEMPLATES, file), 'utf8')
    .replace(/@([A-Z_]+)@/g, function (all, name) {
      if (values[name] === undefined) {
        throw new Error(file + ' asks for ' + all + ', which has no value');
      }
      used[name] = true;
      return values[name];
    });
  Object.keys(values).forEach(function (name) {
    if (!used[name]) {
      throw new Error(file + ' does not ask for @' + name + '@');
    }
  });
  log.debug('Leaving template().');
  return text;
}

// Runs `probe` until it answers something true, or fails naming `what`.
async function until(what, seconds, probe) {
  log.debug('Entering until(). ' + what);
  const end = Date.now() + seconds * 1000;
  let last = 'nothing was asked';
  while (Date.now() < end) {
    try {
      const got = await probe();
      if (got) {
        log.debug('Leaving until().');
        return got;
      }
      last = 'not yet';
    } catch (e) {
      log.debug('Caught in until(): ' + ((e && e.message) || e));
      last = String((e && e.cause && e.cause.message) || (e && e.message));
    }
    await new Promise(function (resolve) {
      setTimeout(resolve, 500);
    });
  }
  log.debug('Leaving until(). Given up.');
  throw new Error(what + ': not after ' + seconds + ' seconds (' + last +
    ')');
}

/**
 * An MCP client over streamable HTTP, written from the specification.
 *
 * @param {string} url - the endpoint
 * @param {object} headers - sent with every message; read each time
 * @returns {object} `{ open, request, list, call }`
 */
function mcp(url, headers) {
  log.debug('Entering mcp().');
  let session = '';
  let version = '2025-06-18';
  let next = 0;

  async function send(message) {
    log.debug('Entering send(). ' + message.method);
    const response = await fetch(url, { method: 'POST', redirect: 'manual',
      headers: Object.assign({ 'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        'MCP-Protocol-Version': version },
      session ? { 'Mcp-Session-Id': session } : {}, headers),
      body: JSON.stringify(message),
      signal: AbortSignal.timeout(60000) });
    session = response.headers.get('mcp-session-id') || session;
    const text = await response.text();
    let json = {};
    const frames = text.split(/\r?\n/).filter(function (line) {
      return line.indexOf('data:') === 0;
    }).map(function (line) {
      return line.slice(5).trim();
    });
    (frames.length ? frames : [text]).forEach(function (one) {
      try {
        const value = JSON.parse(one);
        if (value && value.id === message.id) {
          json = value;
        }
      } catch (e) {
        log.debug('Caught in send(): ' + ((e && e.message) || e));
        // Not a message; `text` says what it was.
      }
    });
    log.debug('Leaving send(). ' + response.status);
    return { status: response.status, json: json, text: text,
             headers: response.headers };
  }

  function request(method, params) {
    log.debug('Entering request().');
    next += 1;
    log.debug('Leaving request().');
    return send({ jsonrpc: '2.0', id: next, method: method,
                  params: params || {} });
  }

  async function open() {
    log.debug('Entering open().');
    session = '';
    const r = await request('initialize', { protocolVersion: version,
      capabilities: {}, clientInfo: { name: 'agw-worker',
                                      version: '1.0.0' } });
    if (r.json.result) {
      version = r.json.result.protocolVersion || version;
      await send({ jsonrpc: '2.0', method: 'notifications/initialized' });
    }
    log.debug('Leaving open(). ' + r.status);
    return r;
  }

  log.debug('Leaving mcp().');
  return { open: open, request: request,
    list: async function () {
      const r = await request('tools/list');
      return Object.assign(r, { names: ((r.json.result || {}).tools || [])
        .map(function (one) {
          return one.name;
        }).sort() });
    },
    call: async function (name, args) {
      const r = await request('tools/call', { name: name,
                                              arguments: args || {} });
      const result = r.json.result;
      return Object.assign(r, { ok: r.status === HttpStatus.OK &&
        !!result && result.isError !== true });
    } };
}

// Who a token says acts, the last to act first: an agent by its URN, and an
// application by its client id, however the realm writes that.
function actors(claims) {
  log.debug('Entering actors().');
  const found = [];
  for (let act = claims.act; act; act = act.act) {
    found.push(String(act.sub).replace(/^urn:sts:client:/, ''));
  }
  log.debug('Leaving actors(). ' + found.length);
  return found;
}

function isAgent(name) {
  log.debug('Entering isAgent().');
  log.debug('Leaving isAgent().');
  return name.indexOf('urn:uuid:') === 0;
}

function resourceOf(server, tool) {
  log.debug('Entering resourceOf().');
  log.debug('Leaving resourceOf().');
  return tool.resource || server.audience + '/' + tool.name;
}

/**
 * Makes the realm, as `w.realm`.
 *
 * @param {string} root - the service's base URL
 * @param {object} w - the job's state; `w.anchors` is filled as it goes, so
 *   a realm half made leaves no trust anchor
 * @param {object} options - `tag`, a short name for this gateway;
 *   `gatewayFields`, what its client has besides the exchange;
 *   `workerFields`, the same for the worker's; `byAddress`, a tool server's
 *   audience is its address, for a gateway that names it by that; `asks`,
 *   the tool servers ask the realm about each tool themselves, for a gateway
 *   that cannot; `overrides`, settings of the realm the gateway needs;
 *   `addressed`, the person's name is an address, for a gateway that knows
 *   people by one; `threeApplications`, the LiteLLM job alone: the worker
 *   is the web client, the gateway's entry holds the audience, the exchange
 *   and the certificate, and one server has `pay` instead of a second server
 * @returns {Promise<object>} the realm and the ways to use it
 */
async function realm(root, w, options) {
  log.debug('Entering realm(). ' + options.tag);
  const stamp = kit.stamp();
  const id = ('agw-' + options.tag + '-' + stamp).toLowerCase();
  const base = root + '/realm/' + id;
  const host = '-' + options.tag + '-' + stamp + '.example.com';
  const secrets = {};
  const anchors = w.anchors = [];
  w.tools = await toolServers.start();
  const username = 'agw-p-' + stamp + (options.addressed
    ? '@people.example.com' : '');
  const password = 'Agent-' + kit.stamp() + '-9a!B';
  const three = options.threeApplications === true;
  const web = 'agw-web-' + stamp;
  const redirect = 'https://web' + host + '/callback';
  const audience = 'https://gateway' + host;
  // The LiteLLM job's worker is the application the person signs in at.
  const worker = three ? web : 'agw-worker-' + stamp;
  const gateway = 'agw-gateway-' + stamp;
  const pepName = 'agw-pep-' + stamp;
  const servers = [{ name: 'docs', scopes: ['agw.docs'], tools: [
    { name: 'search', operation: 'read' },
    { name: 'publish', operation: 'publish' },
    { name: 'purge', operation: 'purge',
      resource: 'https://closed' + host + '/purge' }] }];
  if (three) {
    servers[0].tools.splice(2, 0, { name: 'pay', operation: 'pay',
                                     once: true });
  } else {
    servers.push({ name: 'calendar', scopes: ['agw.calendar'], tools: [
      { name: 'book', operation: 'book' }] });
  }
  const scopes = [];
  servers.forEach(function (one) {
    one.audience = options.byAddress ? w.tools.url(one.name)
      : 'https://' + one.name + host;
    one.client = 'agw-' + one.name + '-' + stamp;
    one.scopes.forEach(function (scope) {
      scopes.push(scope);
    });
  });

  async function application(identifier, fields) {
    log.debug('Entering application(). ' + identifier);
    secrets[identifier] = 'Secret-' + kit.stamp() + kit.stamp();
    await kit.admin(base, '/applications/create', { identifier: identifier,
      kind: 'oauth2-client', name: identifier, protocols: ['oauth2'],
      fields: Object.assign({ oauthClientId: [identifier],
        oauthConfidential: 'TRUE', oauthAllowedScope: scopes,
        oauthTokenEndpointAuthMethod: 'client_secret_post',
        oauthClientSecret: secrets[identifier] }, fields) });
    log.debug('Leaving application().');
  }

  // A certificate the realm issued, on an application that already exists,
  // in the group that may ask AuthZEN. The LiteLLM gateway is that
  // application: no separate entry holds the certificate.
  async function issueOn(applicationName) {
    log.debug('Entering issueOn(). ' + applicationName);
    const entry = await kit.call('GET', base +
      '/admin-api/applications?application=' +
      encodeURIComponent(applicationName));
    await kit.admin(base, '/groups/add-member', { group: 'authzen-peps',
      member: entry.json.dn || (entry.json.application || {}).dn });
    const password = crypto.randomBytes(18).toString('base64url');
    const made = await kit.admin(base,
      '/applications/issue-tls-client-certificate', {
        application: applicationName, password: password,
        keyAlg: 'ec-p384', label: 'gateway' });
    const issued = { certPem: [made.certificate.certificatePem].concat(
      made.certificate.chainPem || []).join('\n'),
    keyPem: String(crypto.createPrivateKey({ key: made.files.key.text,
      format: 'pem', passphrase: password }).export({ format: 'pem',
                                                      type: 'pkcs8' })) };
    log.debug('Leaving issueOn().');
    return issued;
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

  // The person's own token, addressed to the gateway.
  async function signIn() {
    log.debug('Entering signIn().');
    const granted = await chain.authorizationCode(base, { clientId: web,
      redirectUri: redirect, username: username, password: password,
      scope: scopes.join(' '), extra: { resource: audience } });
    log.debug('Leaving signIn().');
    return taken(await token(web, { grant_type: 'authorization_code',
      code: granted.code, redirect_uri: redirect,
      code_verifier: granted.verifier }), 'the web application\'s code');
  }

  // The worker's token for the gateway, on behalf of the person. `person`
  // is what it was exchanged from, which the gateway must never see. The
  // realm holds a token to the first audience it was exchanged for, so a
  // worker that reaches two tool servers through a gateway carries a token
  // for each: `given` is the person's token the first came from.
  async function workerToken(given) {
    log.debug('Entering workerToken().');
    const person = given || await signIn();
    const value = taken(await token(worker, { grant_type: EXCHANGE,
      subject_token: person, subject_token_type: ACCESS_TOKEN,
      audience: audience, scope: scopes.join(' ') }), 'the worker\'s token');
    log.debug('Leaving workerToken().');
    return { person: person, value: value };
  }

  async function introspect(value) {
    log.debug('Entering introspect().');
    const as = servers[0].client;
    const r = await kit.call('POST', base + '/oauth2/introspect',
      new URLSearchParams({ token: value, client_id: as,
        client_secret: secrets[as] }));
    assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
    log.debug('Leaving introspect().');
    return r.json;
  }

  await kit.admin(root, '/realms/create', { id: id,
    domain: id + '.example.net', name: options.tag + ' gateway (#3028)',
    overrides: Object.assign({ 'global.mode': 'development',
                               'mail.transport': 'off',
                               // A consent given by a person whose name is
                               // an address is not found on their entry.
                               'oauth2.consentRequired': !options.addressed },
                             options.overrides || {}) });
  await registry.ensurePerson(base, username, password);
  const dn = await kit.personDn(base, username);
  await application(web, { oauthRedirectUri: [redirect],
    oauthGrantType: three ? ['authorization_code', EXCHANGE]
      : ['authorization_code'],
    oauthResponseType: ['code'] });
  for (const one of servers) {
    await application(one.client, { oauthAudience: [one.audience] });
  }
  // BOTH FORMS (rcbj, 2026-12-29). As an APPLICATION, the default and what
  // the documentation sets up, the worker's application names the gateway in
  // `oauthDownstreamDelegationActor`, and the gateway's exchange is
  // decided on the worker's delegation and host. As an AGENT, it is
  // registered, has a host, and acts on a delegation of its own below
  // the worker's.
  const asAgent = w.form === FORMS.AGENT;
  // The three-application realm has no separate audience application.
  const receiver = (!three && asAgent) ? 'agw-api-' + stamp : gateway;
  if (!three && asAgent) {
    await application(receiver, { oauthAudience: [audience] });
  }
  const receivers = (three ? [] : [receiver]).concat(servers.map(
    function (one) {
      return one.client;
    }));

  // The enforcement point, by certificate: this service's default. The
  // three-application realm issues the certificate onto the gateway below,
  // once that entry exists, and records no trust anchor of its own.
  let pep;
  if (!three) {
    pep = await credentials.mint({
      subject: 'CN=' + pepName + ',OU=agent gateways,O=iya-sts tests' });
    const trusted = await credentials.trustRecorded(root, pep.anchorPem,
                                                    anchors);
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
      post: through('POST') }, root, '/realm/' + id, pepName, pep.leaf.pem);
    await kit.admin(base, '/groups/add-member',
      { group: 'authzen-peps', member: pepName });
    await kit.admin(base, '/xacml/authzen/set-scope',
      { caller: pepName, applications: [gateway] });
  }
  await kit.admin(base, '/xacml/import-alfa', { name: 'agw-open',
                                                alfa: OPEN });
  await kit.admin(base, '/xacml/set-root', { name: 'agw-open' });

  const registering = [[gateway, (three || !asAgent) ? audience
    : 'https://' + gateway + '.example.com', options.gatewayFields]];
  if (!three) {
    registering.push([worker, 'https://' + worker + '.example.com',
                      options.workerFields]);
  }
  for (const one of registering) {
    await application(one[0], Object.assign({ oauthAudience: [one[1]],
      oauthGrantType: [EXCHANGE], appDelegationSemantics: ['delegation'],
      // The OTHER applications: none lists itself.
      appAllowedToDelegateTo: receivers.filter(function (name) {
        return name !== one[0];
      }) }, one[2] || {}));
  }
  if (three) {
    pep = await issueOn(gateway);
    await kit.admin(base, '/xacml/authzen/set-scope', { caller: gateway,
      applications: [gateway] });
    await kit.admin(base, '/applications/add', { application: web,
      attribute: 'appDelegationSemantics', value: 'delegation' });
    for (const name of [gateway].concat(servers.map(function (one) {
      return one.client;
    }))) {
      await kit.admin(base, '/applications/add', { application: web,
        attribute: 'appAllowedToDelegateTo', value: name });
    }
  }
  const agents = {};
  for (const one of [['worker', worker]].concat(
    asAgent ? [['gateway', gateway]] : [])) {
    agents[one[0]] = await kit.agent(base, username, one[1],
                                     one[0] + ' ' + stamp);
    agents[one[0]].host = (await kit.host(base, dn, one[1])).id;
  }
  if (!asAgent) {
    await kit.admin(base, '/applications/add', { application: worker,
      attribute: 'oauthDownstreamDelegationActor', value: gateway });
  }
  const audiences = [audience].concat(servers.map(function (one) {
    return one.audience;
  }));
  const terms = { scopes: scopes, heldScopes: scopes, audiences: audiences,
    resources: audiences, operations: three ? [SEEING, 'read', 'pay']
      : [SEEING, 'read', 'book'],
    approval: 'none' };

  // The person's delegation to the worker, and, to a gateway that is an
  // agent, the worker's below it. Nobody delegates to an application.
  async function delegate() {
    log.debug('Entering delegate().');
    agents.worker.delegation = (await kit.delegate(base, dn,
      agents.worker.urn, dn, Object.assign({}, terms, asAgent
        ? { depth: 2, delegates: [agents.gateway.urn] } : { depth: 1 }))).id;
    if (asAgent) {
      agents.gateway.delegation = (await kit.delegate(base,
        agents.worker.urn, agents.gateway.urn, dn, Object.assign({}, terms,
          { depth: 1, parent: agents.worker.delegation }))).id;
    }
    log.debug('Leaving delegate().');
  }
  // Takes back what lets the gateway act for the worker, and nothing else.
  async function disown() {
    log.debug('Entering disown().');
    if (asAgent) {
      await kit.admin(base, '/agent-delegations/revoke',
                      { id: agents.gateway.delegation });
    } else {
      await kit.admin(base, '/applications/remove', { application: worker,
        attribute: 'oauthDownstreamDelegationActor', value: gateway });
    }
    log.debug('Leaving disown().');
  }
  // `publish` and `purge` have a class too, so that what refuses them is the
  // delegation. `pay` is consequential, so an exchange that names it waits
  // for the person; the default realm's `book` stays reversible.
  const classes = scopes.map(function (one) {
    return one + '=read';
  }).join(',') + ',' + SEEING + '=read,read=read,' +
    (three ? 'pay=consequential,' : 'book=reversible,') +
    'publish=reversible,purge=reversible';
  await kit.classify(base, classes);
  await delegate();

  // Whether the realm lets the agent a token names see or call one tool.
  function permits(kind, server, tool, claims) {
    log.debug('Entering permits(). ' + kind + ' ' + tool.name);
    const target = new URL(base + '/access/v1/evaluation');
    const data = JSON.stringify({
      subject: { type: 'agent', id: actors(claims).filter(isAgent)[0] },
      action: { name: kind === 'list' ? SEEING : tool.operation },
      resource: { type: 'tool', id: resourceOf(server, tool) },
      context: { application: gateway, sts_agent: {
        session: claims.sessionId, delegation: claims.relationshipId } } });
    log.debug('Leaving permits().');
    return new Promise(function (resolve, reject) {
      const request = https.request({ host: target.hostname,
        port: target.port || 443, path: target.pathname, method: 'POST',
        ca: serviceTrust.trustedCa(), cert: pep.certPem, key: pep.keyPem,
        headers: { 'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(data) } },
      function (response) {
        let text = '';
        response.on('data', function (chunk) {
          text += chunk;
        });
        response.on('end', function () {
          let said = {};
          try {
            said = JSON.parse(text);
          } catch (e) {
            log.debug('Caught in permits(): ' + ((e && e.message) || e));
            // Not an answer, so not a permission.
          }
          resolve(response.statusCode === HttpStatus.OK &&
                  said.decision === true);
        });
      });
      request.on('error', reject);
      request.end(data);
    });
  }

  const metadata = await kit.call('GET', base +
    '/.well-known/openid-configuration');
  assert.strictEqual(metadata.status, HttpStatus.OK,
                     metadata.text.slice(0, 300));

  // What the gateway would get for one tool server, asked for with its own
  // client: the token a job then presents where it is not good.
  async function exchangeAsGateway(value, name) {
    log.debug('Entering exchangeAsGateway(). ' + name);
    const got = taken(await token(gateway, { grant_type: EXCHANGE,
      subject_token: value, subject_token_type: ACCESS_TOKEN,
      audience: servers.filter(function (one) {
        return one.name === name;
      })[0].audience, scope: 'agw.' + name }), 'the gateway\'s exchange');
    log.debug('Leaving exchangeAsGateway().');
    return got;
  }

  w.tools.serve({ servers: servers, issuer: metadata.json.issuer,
    introspect: introspect, decide: options.asks ? permits : null });
  const applications = Object.keys(secrets);
  if (three) {
    assert.deepStrictEqual(applications.slice().sort(),
      [web, servers[0].client, gateway].sort(),
      'the realm is the agent, the gateway and the service: ' +
      applications.join(','));
    applications.forEach(function (one) {
      assert.ok(one.indexOf('-pep-') < 0 && one.indexOf('-api-') < 0 &&
        one.indexOf('-worker-') < 0, one);
    });
  }
  log.debug('Leaving realm(). ' + id);
  w.realm = { id: id, base: base, root: root, dn: dn, username: username,
    password: password, metadata: metadata.json, audience: audience,
    servers: servers, agents: agents, secrets: secrets, scopes: scopes,
    applications: applications,
    clients: { web: web, worker: worker, gateway: gateway }, pep: pep,
    redirect: redirect,
    signIn: signIn, workerToken: workerToken, token: token,
    introspect: introspect, permits: permits, delegate: delegate,
    // Whose delegation, host and session the tool's token is of, and how
    // the token names the gateway.
    acting: asAgent ? agents.gateway : agents.worker,
    named: asAgent ? agents.gateway.urn : gateway,
    disown: disown,
    exchangeAsGateway: exchangeAsGateway,
    seeing: SEEING,
    server: function (name) {
      return servers.filter(function (one) {
        return one.name === name;
      })[0];
    },
    resource: function (name) {
      for (const server of servers) {
        for (const tool of server.tools) {
          if (tool.name === name) {
            return resourceOf(server, tool);
          }
        }
      }
      throw new Error('no tool ' + name);
    } };
  return w.realm;
}

/**
 * Holds that no refresh token was issued in the realm, so that no gateway
 * holds one of the person's.
 *
 * @param {object} world - the realm
 */
async function unrenewable(world) {
  log.debug('Entering unrenewable().');
  const r = await kit.call('GET', world.base +
    '/admin-api/tokens?per=200');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  const kinds = [];
  (r.json.sets || []).forEach(function (set) {
    set.members.forEach(function (one) {
      kinds.push(one.kind);
    });
  });
  assert.ok(kinds.indexOf('access_token') >= 0, 'no token is listed: ' +
    r.text.slice(0, 300));
  assert.strictEqual(kinds.indexOf('refresh_token'), -1,
                     'a refresh token was issued');
  log.debug('Leaving unrenewable().');
}

/**
 * Runs a job: `steps` against `w`, once for each form the gateway may be
 * registered in (`w.form`), and what is cleaned up whatever happens. The
 * realm goes when the job passed and stays when it did not; the tool
 * servers and the trust anchors go either way.
 *
 * @param {string} name - the gateway
 * @param {object} jobLog - the job's logger
 * @param {object} w - the job's state: `tools`, `realm`, `anchors`
 * @param {Function} steps - answers how many checks passed
 */
async function play(name, jobLog, w, steps) {
  log.debug('Entering play(). ' + name);
  for (const form of [FORMS.APPLICATION, FORMS.AGENT]) {
    Object.keys(w).forEach(function (key) {
      delete w[key];
    });
    w.form = form;
    jobLog.info('=== ' + name + ', the gateway registered as an ' + form +
      ' ===');
    await playOnce(name, jobLog, w, steps);
    if (process.exitCode || declines(name)) {
      break;
    }
  }
  log.debug('Leaving play().');
}

async function playOnce(name, jobLog, w, steps) {
  log.debug('Entering playOnce(). ' + name);
  try {
    if (declines(name)) {
      log.debug('Leaving playOnce(). Skipped.');
      return;
    }
    let failed = null;
    let checks = 0;
    try {
      checks = await steps();
      await unrenewable(w.realm);
    } catch (e) {
      log.debug('Caught in playOnce(): ' + ((e && e.message) || e));
      failed = e;
    }
    if (w.tools) {
      await w.tools.close();
    }
    // Rethrows `failed` once the anchors are gone.
    await credentials.settleAnchors(chain.serviceBase(), w.anchors || [],
                                    failed);
    await kit.admin(chain.serviceBase(), '/realms/remove',
                    { id: w.realm.id });
    jobLog.info(checks + ' checks passed. Test completed successfully.');
  } catch (e) {
    jobLog.error((e && e.stack) || String(e));
    process.exitCode = 1;
  }
  log.debug('Leaving playOnce().');
}

/**
 * Holds that a tool was called with a token of its own: issued for that
 * server, for the person, by the agents that acted, on the delegation the
 * gateway acts under and on one session.
 *
 * @param {object} world - what `realm()` answered
 * @param {object} call - one row of the tool server's `ran`
 * @param {object} inbound - the claims of the token the gateway was called
 *   with, or null where it was called with none of this realm's
 */
function carries(world, call, inbound) {
  log.debug('Entering carries().');
  const claims = call.claims;
  const text = JSON.stringify(claims);
  assert.deepStrictEqual([].concat(claims.aud),
                         [world.server(call.server).audience], text);
  // Beneath the worker, the web application the person signed in to
  // (rcbj, 2026-12-30).
  assert.deepStrictEqual(actors(claims), [world.named,
                                          world.agents.worker.urn,
                                          world.clients.web], text);
  assert.strictEqual(claims.relationshipId, world.acting.delegation, text);
  assert.ok(claims.sessionId, 'the tool\'s token names no session: ' + text);
  if (inbound) {
    assert.strictEqual(claims.sub, inbound.sub, text);
    assert.strictEqual(inbound.relationshipId,
                       world.agents.worker.delegation);
  }
  log.debug('Leaving carries().');
}

/**
 * Holds that every call that ran did so in a live execution session of the
 * agent the exchange was decided for (the gateway where it is one, and
 * otherwise the worker), under its delegation and for that tool server,
 * and that a second call to one server stayed in the first one's session.
 *
 * @param {object} world - the realm
 * @param {object[]} ran - the calls that ran
 */
async function sessions(world, ran) {
  log.debug('Entering sessions().');
  const held = {};
  for (const call of ran) {
    const id = call.claims.sessionId;
    assert.strictEqual(held[call.server] || id, id,
                       'the gateway changed its session at ' + call.server);
    held[call.server] = id;
  }
  const listed = await kit.call('GET', world.base +
    '/admin-api/agent-sessions');
  assert.strictEqual(listed.status, HttpStatus.OK, listed.text.slice(0, 300));
  Object.keys(held).forEach(function (server) {
    const row = listed.json.sessions.filter(function (one) {
      return one.id === held[server];
    })[0];
    assert.ok(row && row.live, 'no live session ' + held[server]);
    assert.strictEqual('urn:uuid:' + row.agentId.replace(/^urn:uuid:/, ''),
                       world.acting.urn);
    assert.strictEqual(row.delegationId, world.acting.delegation);
    assert.strictEqual(row.audience, world.server(server).audience);
  });
  log.debug('Leaving sessions().');
  return Object.keys(held).length;
}

/**
 * Holds that nothing a tool server received has any of `secrets` in it.
 *
 * @param {object} tools - the tool servers
 * @param {object} secrets - each value by what it is called
 */
function kept(tools, secrets) {
  log.debug('Entering kept().');
  assert.ok(tools.seen.length > 0, 'the tools were never reached');
  const all = JSON.stringify(tools.seen.map(function (row) {
    return [row.headers, row.body];
  }));
  Object.keys(secrets).forEach(function (name) {
    assert.ok(String(secrets[name]).length > 12, name + ' is not a secret');
    assert.ok(all.indexOf(secrets[name]) < 0, name + ' reached a tool');
  });
  log.debug('Leaving kept().');
}

module.exports = { gatewayUrl: gatewayUrl, play: play, place: place,
  declines: declines,
  start: start, version: version, directory: directory,
  template: template, until: until, FORMS: FORMS,
  mcp: mcp, realm: realm, carries: carries, actors: actors, kept: kept,
  sessions: sessions,
  here: toolServers.here };
