// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: act_chain_mixed.js
//
// ===========================================================================
// THE WHOLE `act` CHAIN, APPLICATIONS, AGENTS AND A MIX OF THE TWO (rcbj,
// 2026-12-30; #443, #471).
//
// A token issued for a person through one or more parties names the current
// actor outermost and, beneath it, every party the request passed through,
// back to and including the client the person signed in to, each entry with
// `iss`. Every request goes through the token endpoint's own code
// (`tokenGrant()`), every token is signed here, and the registers are the
// real ones. Each chain is asserted on the issued token and on its RFC 7662
// introspection answer, which copies `act` as signed.
//
//   a  applications only: web application, then an API gateway, then an
//      ESB: `{esb, apigw, webapp}`, as #443 made it
//   b  one client: the person signs in to the assistant itself, and the
//      gateway, an application, stands in: `{gateway, assistant}`, nobody
//      twice
//   c  the mix: the person signs in to web application W and delegates to
//      the assistant A, which has a client of its own: A's token is
//      `{A, W}`; the gateway as an application `{gateway, A, W}`; the
//      gateway registered as an agent `{gateway agent, A, W}`
//   d  agent to agent: A hands on to specialist B: `{B, A, W}`
//   e  GNAP's derivation and an identity assertion (RFC 10092's access token
//      subject, the actor profile on) make the same chain
//   f  what decides is the outermost actor: the same delegations and
//      relationships as before, and a chain off a token this realm did not
//      verify is not begun
//
// The fixtures are this file's: the people, agents, clients, audiences and
// delegations of `world()`, all named with a random tag.
// ===========================================================================

delete process.env.CONFIG_FILE;
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const EventEmitter = require('events');
const nodeCrypto = require('crypto');
const HttpStatus = require('../common/http_status');
const kit = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({
  name: 'act_chain_mixed',
  level: process.env.LOG_LEVEL || 'info' });

const HOST = 'sts.act-chain.example';
const API = kit.RESOURCE;
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS = 'urn:ietf:params:oauth:token-type:access_token';

function serverOf() {
  log.debug('Entering serverOf().');
  const oauth2 = require('../oauth-oidc/oauth2');
  log.debug('Leaving serverOf().');
  return new oauth2.OAuth2Server(oauth2.OAuth2Server.defaultDeps());
}

function baseOf() {
  log.debug('Entering baseOf().');
  log.debug('Leaving baseOf().');
  return 'https://' + HOST + require('../common/realms').currentPrefix();
}

// A response the call finishes once it is written.
function responseOf() {
  log.debug('Entering responseOf().');
  const res = new EventEmitter();
  Object.assign(res, { statusCode: HttpStatus.OK, headers: {}, body: '',
    locals: {} });
  res.status = function (n) {
    res.statusCode = n;
    return res;
  };
  res.type = function () {
    return res;
  };
  res.set = function (k, v) {
    if (typeof k === 'object') {
      Object.keys(k).forEach(function (one) {
        res.headers[one.toLowerCase()] = k[one];
      });
    } else {
      res.headers[String(k).toLowerCase()] = v;
    }
    return res;
  };
  res.setHeader = res.set;
  res.header = res.set;
  res.get = function (k) {
    return res.headers[String(k).toLowerCase()];
  };
  res.getHeader = res.get;
  res.removeHeader = function (k) {
    delete res.headers[String(k).toLowerCase()];
  };
  res.cookie = function () {
    return res;
  };
  res.send = function (b) {
    res.body = typeof b === 'string' ? b : JSON.stringify(b);
    return res;
  };
  res.end = res.send;
  res.json = function (b) {
    res.body = JSON.stringify(b);
    return res;
  };
  log.debug('Leaving responseOf().');
  return res;
}

function requestOf(path, form) {
  log.debug('Entering requestOf(). ' + path);
  const url = require('../common/realms').currentPrefix() + path;
  const headers = { host: HOST,
    'content-type': 'application/x-www-form-urlencoded' };
  log.debug('Leaving requestOf().');
  return { method: 'POST', path: path, url: url, originalUrl: url,
    query: {}, headers: headers, cookies: {},
    body: new URLSearchParams(form).toString(),
    protocol: 'https', secure: true, ip: '127.0.0.1',
    socket: { remoteAddress: '127.0.0.1' },
    get: function (k) {
      return headers[String(k).toLowerCase()];
    } };
}

function claimsOf(token) {
  log.debug('Entering claimsOf().');
  let out = {};
  try {
    out = JSON.parse(Buffer.from(String(token || '').split('.')[1] || '',
      'base64url').toString('utf8'));
  } catch (e) {
    log.debug('Caught in claimsOf(): ' + ((e && e.message) || e));
    out = {};
  }
  log.debug('Leaving claimsOf().');
  return out;
}

async function token(server, form) {
  log.debug('Entering token(). ' + form.grant_type);
  const res = responseOf();
  const req = requestOf('/oauth2/token', form);
  req.res = res;
  await server.tokenGrant(req, res);
  res.emit('finish');
  let json = {};
  try {
    json = JSON.parse(res.body || '{}');
  } catch (e) {
    log.debug('Caught in token(): ' + ((e && e.message) || e));
    json = {};
  }
  log.debug('Leaving token(). ' + res.statusCode);
  return { status: res.statusCode, json: json,
    code: require('../common/error_codes').codeOf(res) || '',
    claims: claimsOf(json.access_token) };
}

function brief(got) {
  log.debug('Entering brief().');
  log.debug('Leaving brief().');
  return JSON.stringify({ status: got.status, code: got.code,
    error: got.json.error, description: got.json.error_description,
    claims: got.claims });
}

// The `sub` of each entry of an `act`, the outermost first, a client named
// by its client_id whichever way the realm spells it.
function subsOf(act) {
  log.debug('Entering subsOf().');
  const out = [];
  for (let one = act; one && typeof one === 'object'; one = one.act) {
    out.push(String(one.sub).replace(/^urn:sts:client:/, ''));
  }
  log.debug('Leaving subsOf().');
  return out;
}

// Whether every entry of an `act` carries `iss`.
function issOnEvery(act, iss) {
  log.debug('Entering issOnEvery().');
  let depth = 0;
  for (let one = act; one && typeof one === 'object'; one = one.act) {
    if (one.iss !== iss) {
      log.debug('Leaving issOnEvery(). No.');
      return false;
    }
    depth += 1;
  }
  log.debug('Leaving issOnEvery(). ' + depth);
  return depth > 0;
}

// Issued, the chain exactly `chain` with `iss` on every entry, on the token
// and on its introspection answer alike.
function issued(t, server, got, what, chain) {
  log.debug('Entering issued().');
  const answer = got.json.access_token
    ? server.introspectionFor(got.json.access_token) : {};
  const want = JSON.stringify(chain);
  t.check(got.status === HttpStatus.OK && !!got.json.access_token &&
    JSON.stringify(subsOf(got.claims.act)) === want &&
    issOnEvery(got.claims.act, got.claims.iss),
  what, brief(got) + ' expected ' + want);
  t.check(answer.active === true &&
    JSON.stringify(answer.act) === JSON.stringify(got.claims.act),
  what + ', and introspection answers the same act',
  JSON.stringify(answer.act) + ' expected ' + JSON.stringify(got.claims.act));
  log.debug('Leaving issued().');
}

function exchangeBy(server, client, subjectToken, resource) {
  log.debug('Entering exchangeBy(). ' + client);
  log.debug('Leaving exchangeBy().');
  return token(server, { grant_type: EXCHANGE, client_id: client,
    client_secret: 'x', subject_token: subjectToken,
    subject_token_type: ACCESS, scope: 'openid', resource: resource });
}

// Alice, web application W, the assistant A with a client of its own, a
// specialist B it hands on to, the gateway as an application, the same
// gateway's agent for the agent form, and two applications for the chain
// with no agent in it.
function world(k) {
  log.debug('Entering world().');
  const tag = nodeCrypto.randomBytes(3).toString('hex');
  const owner = kit.person(k, 'act-chain-alice-' + tag);
  const gateway = 'act-chain-gateway-' + tag;
  const gatewayAt = 'https://' + gateway + '.example/';
  const specialistAt = 'https://act-chain-specialist-' + tag + '.example/';
  const gatewayAgentAt = 'https://act-chain-gateway-agent-' + tag +
    '.example/';
  kit.must(k.applications.createApplication({ identifier: 'act-chain-api-' +
    tag, kind: 'oauth2-client', name: 'act-chain-api-' + tag, fields: {
      oauthClientId: ['act-chain-api-' + tag], oauthAudience: [API] } }),
  'the service');
  kit.must(k.applications.createApplication({ identifier: gateway,
    kind: 'oauth2-client', name: gateway, fields: {
      oauthClientId: [gateway], oauthAudience: [gatewayAt] } }), 'gateway');
  const w = { tag: tag, owner: owner, gateway: gateway,
    gatewayAt: gatewayAt, specialistAt: specialistAt,
    gatewayAgentAt: gatewayAgentAt,
    web: 'act-chain-web-' + tag, apigw: 'act-chain-apigw-' + tag,
    esb: 'act-chain-esb-' + tag };
  [w.web, w.apigw, w.esb].forEach(function (one) {
    kit.application(k, one);
  });
  ['assistant', 'specialist', 'gatewayAgent'].forEach(function (name) {
    w[name] = kit.agent(k, owner);
    kit.must(k.applications.updateApplication(w[name].client, {
      attribute: 'oauthDownstreamDelegationActor', mode: 'add', value: gateway,
      actor: 'the-admin' }), name + ' names the gateway');
  });
  kit.must(k.applications.updateApplication(w.specialist.client, {
    attribute: 'oauthAudience', mode: 'add', value: specialistAt,
    actor: 'the-admin' }), 'the specialist is addressed');
  kit.must(k.applications.updateApplication(w.gatewayAgent.client, {
    attribute: 'oauthAudience', mode: 'add', value: gatewayAgentAt,
    actor: 'the-admin' }), 'the gateway\'s agent is addressed');
  const audiences = [API, gatewayAt, specialistAt, gatewayAgentAt];
  const terms = { audiences: audiences, resources: audiences };
  w.root = kit.grant(k, owner.dn, w.assistant.urn, Object.assign({
    delegates: [w.specialist.urn, w.gatewayAgent.urn], depth: 2 }, terms));
  const below = function (to) {
    return kit.grant(k, w.assistant.urn, to.urn, Object.assign({
      parent: w.root.id, sponsor: owner.dn, depth: 1,
      heldScopes: ['openid'] }, terms));
  };
  w.handed = below(w.specialist);
  w.viaGatewayAgent = below(w.gatewayAgent);
  log.debug('Leaving world().');
  return w;
}

// Alice's own token, issued to `client`.
function aliceAt(w, client) {
  log.debug('Entering aliceAt(). ' + client);
  log.debug('Leaving aliceAt().');
  return require('../oauth-oidc/oauth2').accessTokenAsync(baseOf(), {
    client_id: client, username: w.owner.name, scope: 'openid',
    audience: API });
}

// a. No agent anywhere: #443's chain, unchanged.
async function applicationsOnly(t, server, w) {
  log.debug('Entering applicationsOnly().');
  const first = await exchangeBy(server, w.apigw, await aliceAt(w, w.web),
                                 API);
  issued(t, server, first, 'a. the API gateway exchanges the web ' +
    'application\'s token: the gateway, then the web application',
  [w.apigw, w.web]);
  const second = await exchangeBy(server, w.esb, first.json.access_token,
                                  API);
  issued(t, server, second, 'a. the ESB exchanges the gateway\'s: ESB, ' +
    'gateway, web application', [w.esb, w.apigw, w.web]);
  log.debug('Leaving applicationsOnly().');
}

// b. One client: Alice signed in to the assistant's own client, whose token
// for her is the one its authorization code grant issues on her delegation
// (`agentPersonGrant()`): the assistant alone, no client beneath it. The
// rule adds nothing to it, and the gateway's token names each party once.
async function oneClient(t, server, w) {
  log.debug('Entering oneClient().');
  const chain = require('../oauth-oidc/agent_act_chain');
  const iss = baseOf().replace(/\/$/, '');
  const act = chain.onRelationship(undefined, w.owner.name, iss,
    w.assistant.client, w.root.id);
  const signIn = claimsOf(await aliceAt(w, w.assistant.client));
  t.check(chain.withPriorParties(act, chain.priorParties(signIn, true, false,
    iss)) === act && JSON.stringify(subsOf(act)) ===
    JSON.stringify([w.assistant.urn]),
  'b. Alice signed in to the assistant itself: its token names the ' +
    'assistant once, and no client of its own beneath it',
  JSON.stringify(act));
  const own = { json: { access_token: await require('../oauth-oidc/oauth2')
    .accessTokenAsync(baseOf(), { client_id: w.assistant.client,
      username: w.owner.name, scope: 'openid', audience: w.gatewayAt,
      relationshipId: w.root.id, act: act }) } };
  const stood = await exchangeBy(server, w.gateway, own.json.access_token,
                                 API);
  issued(t, server, stood, 'b. the gateway, an application, stands in: ' +
    'gateway, assistant, nobody twice', [w.gateway, w.assistant.urn]);
  t.check(stood.claims.relationshipId === w.root.id,
    'b. on Alice\'s delegation', brief(stood));
  log.debug('Leaving oneClient().');
}

// c and d. Alice signed in to W, and delegated to the assistant.
async function mixed(t, server, w) {
  log.debug('Entering mixed().');
  const theAssistants = await exchangeBy(server, w.assistant.client,
    await aliceAt(w, w.web), w.gatewayAt);
  issued(t, server, theAssistants, 'c. the assistant\'s token, from the ' +
    'one Alice signed in to W with: the assistant, then W',
  [w.assistant.urn, w.web]);
  t.check(theAssistants.claims.relationshipId === w.root.id &&
    theAssistants.claims.client_id === w.assistant.client,
  'c. on Alice\'s delegation to the assistant, and W only beneath it',
  brief(theAssistants));
  const asApplication = await exchangeBy(server, w.gateway,
    theAssistants.json.access_token, API);
  issued(t, server, asApplication, 'c. the gateway as an application: ' +
    'gateway, assistant, W', [w.gateway, w.assistant.urn, w.web]);
  t.check(asApplication.claims.relationshipId === w.root.id,
    'c. and still on Alice\'s delegation', brief(asApplication));
  const forItsAgent = await exchangeBy(server, w.assistant.client,
    await aliceAt(w, w.web), w.gatewayAgentAt);
  issued(t, server, forItsAgent, 'c. the assistant\'s token for the ' +
    'gateway\'s agent', [w.assistant.urn, w.web]);
  const asAgent = await exchangeBy(server, w.gatewayAgent.client,
    forItsAgent.json.access_token, API);
  issued(t, server, asAgent, 'c. the gateway registered as an agent: its ' +
    'agent, assistant, W', [w.gatewayAgent.urn, w.assistant.urn, w.web]);
  t.check(asAgent.claims.relationshipId === w.viaGatewayAgent.id,
    'c. on the delegation the assistant handed on to it', brief(asAgent));
  // d. Agent to agent.
  const sent = await exchangeBy(server, w.assistant.client,
    await aliceAt(w, w.web), w.specialistAt);
  issued(t, server, sent, 'd. the assistant\'s token for the specialist',
    [w.assistant.urn, w.web]);
  const theirs = await exchangeBy(server, w.specialist.client,
    sent.json.access_token, w.gatewayAt);
  issued(t, server, theirs, 'd. the specialist goes on from it: ' +
    'specialist, assistant, W', [w.specialist.urn, w.assistant.urn, w.web]);
  t.check(theirs.claims.relationshipId === w.handed.id,
    'd. on the delegation handed on to it', brief(theirs));
  const after = await exchangeBy(server, w.gateway, theirs.json.access_token,
                                 API);
  issued(t, server, after, 'd. and the gateway stands in for the ' +
    'specialist: gateway, specialist, assistant, W',
  [w.gateway, w.specialist.urn, w.assistant.urn, w.web]);
  // A SAML assertion WS-Trust issues on the handed-on delegation, off the
  // assistant's token: its delegates, the least recent first, begin with W.
  const wst = require('../ws-trust/wstrust');
  const sts = new wst.WsTrust(wst.WsTrust.defaultDeps());
  const delegates = sts.samlDelegates(w.owner.dn, [], w.specialist.client,
    'https://' + HOST, { relationshipId: w.handed.id,
      priorFrom: sent.claims });
  t.check(JSON.stringify((delegates || []).map(function (one) {
    return String(one.nameId).replace(/^urn:sts:client:/, '');
  })) === JSON.stringify([w.web, w.assistant.urn, w.specialist.urn]),
  'd. a SAML assertion\'s delegates on the same delegation begin with W',
  JSON.stringify(delegates));
  const without = sts.samlDelegates(w.owner.dn, [], w.specialist.client,
    'https://' + HOST, { relationshipId: w.handed.id });
  t.check(JSON.stringify((without || []).map(function (one) {
    return String(one.nameId);
  })) === JSON.stringify([w.assistant.urn, w.specialist.urn]),
  'd. and with no verified token of this realm\'s presented, W is not ' +
    'invented', JSON.stringify(without));
  log.debug('Leaving mixed().');
}

// e. GNAP's derivation, and an identity assertion with the actor profile on.
async function otherDoors(t, k, w) {
  log.debug('Entering otherDoors().');
  const delegation = require('../gnap/gnap_delegation');
  const iss = 'https://gnap.act-chain.example/gnap';
  const named = { [w.assistant.client]: w.assistant.urn,
                  [w.specialist.client]: w.specialist.urn };
  const first = delegation.actorChainFor(w.assistant.client, null, w.web,
                                         iss, named);
  t.check(first.ok === true && JSON.stringify(subsOf(first.act)) ===
    JSON.stringify([w.assistant.urn, w.web]) && issOnEvery(first.act, iss),
  'e. GNAP: the assistant derives from W\'s token: assistant, W',
  JSON.stringify(first));
  const next = delegation.actorChainFor(w.specialist.client, first.act,
    w.assistant.client, iss, named);
  t.check(next.ok === true && JSON.stringify(subsOf(next.act)) ===
    JSON.stringify([w.specialist.urn, w.assistant.urn, w.web]),
  'e. GNAP: the specialist derives from the assistant\'s: specialist, ' +
    'assistant, W', JSON.stringify(next));
  const config = require('../common/config');
  const IdentityAssertionIssue = require('../oauth-oidc/identity_assertion_issue');
  const before = config.value('oauth2.actorProfile');
  // The draft's one revision (`oauth2.actorProfile`'s enum).
  const revision = '00';
  kit.must(config.setOverride('oauth2.actorProfile', revision), 'profile on');
  try {
    const issuer = baseOf().replace(/\/$/, '');
    const web = claimsOf(await aliceAt(w, w.web));
    const actor = { iss: issuer, sub: w.assistant.urn,
                    sub_profile: 'ai_agent' };
    const made = IdentityAssertionIssue.actorOf({ issuer: issuer,
      actor: { actor: actor } }, { agentId: w.assistant.urn },
    w.assistant.client, web);
    t.check(made.ok === true && JSON.stringify(subsOf(made.claims.act)) ===
      JSON.stringify([w.assistant.urn, w.web]) &&
      issOnEvery(made.claims.act, issuer),
    'e. identity assertion: off W\'s access token, the assistant, then W',
    JSON.stringify(made));
    const own = claimsOf(await aliceAt(w, w.assistant.client));
    const alone = IdentityAssertionIssue.actorOf({ issuer: issuer,
      actor: { actor: actor } }, { agentId: w.assistant.urn },
    w.assistant.client, own);
    t.check(alone.ok === true && JSON.stringify(subsOf(alone.claims.act)) ===
      JSON.stringify([w.assistant.urn]),
    'e. identity assertion: off the assistant\'s own client\'s, the ' +
      'assistant alone', JSON.stringify(alone));
  } finally {
    config.setOverride('oauth2.actorProfile', before);
  }
  log.debug('Leaving otherDoors().');
}

// f. The outermost actor decides, and a token nobody verified begins no
// chain.
async function decidesNothing(t, k, server, w) {
  log.debug('Entering decidesNothing().');
  const chain = require('../oauth-oidc/agent_act_chain');
  const iss = 'https://issuer.act-chain.example';
  const web = { client_id: w.web, sub: w.owner.sub };
  t.check(chain.priorParties(web, false, false, iss) === null,
    'f. a token this realm did not verify begins no chain', '');
  t.check(JSON.stringify(chain.priorParties(web, true, true, iss)) ===
    JSON.stringify({ sub: 'urn:sts:client:' + w.web, iss: iss }),
  'f. a client is named in its one subject form in RFC 9700 mode', '');
  const agentChain = { sub: w.assistant.urn, iss: iss };
  const nested = chain.withPriorParties(agentChain,
    chain.priorParties(web, true, false, iss));
  t.check(agentChain.act === undefined && nested !== agentChain &&
    nested.sub === w.assistant.urn,
  'f. the outermost actor is unchanged, and the chain given is not altered',
  JSON.stringify(nested));
  const own = { client_id: w.assistant.client, sub: w.owner.sub };
  t.check(chain.withPriorParties(agentChain, chain.priorParties(own, true,
    false, iss)) === agentChain,
  'f. the agent\'s own client is the agent, and is not added', '');
  const onward = { sub: w.owner.sub, client_id: w.assistant.client,
    act: { sub: w.assistant.urn, iss: iss, act: { sub: w.web } } };
  t.check(JSON.stringify(chain.priorParties(onward, true, false, iss)) ===
    JSON.stringify({ sub: w.web, iss: iss }),
  'f. what lies beneath the innermost agent is carried, given this issuer',
  '');
  t.check(chain.forPerson(w.owner.sub) &&
    !chain.forPerson(w.assistant.urn) &&
    !chain.forPerson('urn:sts:client:' + w.web),
  'f. it is for a person\'s token, never an agent\'s or a client\'s', '');
  // The decision is the same as without the chain: the specialist is still
  // refused a token from a delegation the assistant did not hand it.
  const bob = kit.person(k, 'act-chain-bob-' + w.tag);
  const bobs = await require('../oauth-oidc/oauth2').accessTokenAsync(
    baseOf(), { client_id: w.web, username: bob.name, scope: 'openid',
      audience: API });
  const notHis = await exchangeBy(server, w.assistant.client, bobs,
                                  w.gatewayAt);
  t.check(notHis.status !== HttpStatus.OK || !notHis.claims.relationshipId,
    'f. a person who delegated nothing to the assistant is still refused ' +
    'a delegation, whatever client they signed in to', brief(notHis));
  log.debug('Leaving decidesNothing().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = kit.registers();
  await kit.inRealm(k, 'act-chain', async function () {
    const server = serverOf();
    const w = world(k);
    for (const part of [applicationsOnly, oneClient, mixed, otherDoors,
      decidesNothing]) {
      try {
        if (part === otherDoors) {
          await part(t, k, w);
        } else if (part === decidesNothing) {
          await part(t, k, server, w);
        } else {
          await part(t, server, w);
        }
      } catch (e) {
        log.debug('Caught in run(): ' + ((e && e.message) || e));
        t.check(false, part.name + ' ran to its end', e && e.stack);
      }
    }
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'act_chain_mixed',
  describe: 'a token issued for a person through applications, agents or ' +
            'a mix of the two names every party back to the client they ' +
            'signed in to, the current actor outermost',
  run: require('./tools/operation_classes').during('read=read', run)
};
