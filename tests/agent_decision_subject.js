// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_decision_subject.js
//
// ===========================================================================
// WHOM A RESOURCE'S QUESTION ABOUT AN AGENT IS ABOUT (#3683).
//
// The decision's subject is the token's top-level `actor` claim where the
// token carries one, and otherwise the current actor, the outermost
// `act.sub` (RFC 8693 section 4.1: the top-level claims and the current
// actor, never a nested `act`). Every token here is minted by the token
// endpoint's own code or signed by the realm, read by the external
// authorization door's reader (`ExtAuthzToken.asker()`), and decided by the
// agent decision AuthZEN asks (`agent_decision.ts`), with the real
// registers and policy.
//
//   A  a gateway registered as an APPLICATION stands in for the assistant:
//      the current actor is the gateway's client and `actor` the assistant,
//      and the question is about the assistant, permitted on its live
//      delegation; refused once Alice revokes that delegation
//   B  the same token through a client that is not the gateway the
//      assistant's application names: refused (STS-AGENT-1054); and one
//      whose current actor is not its own client: refused by the reader
//   C  a gateway also registered as an AGENT: `actor` and `act.sub` are the
//      gateway's agent, and the question is about it, as before
//   D  a nested `act` is never the subject: a token with no `actor` is about
//      its current actor even where a prior actor is an agent
//   E  an actor_token issued on a delegation is refused once the delegation
//      is revoked (STS-AGENT-0395, `invalid_request`)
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
  name: 'agent_decision_subject',
  level: process.env.LOG_LEVEL || 'info' });

const HOST = 'sts.decision-subject.example';
const API = kit.RESOURCE;
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS = 'urn:ietf:params:oauth:token-type:access_token';

function serverOf() {
  log.debug('Entering serverOf().');
  const oauth2 = require('../oauth-oidc/oauth2');
  log.debug('Leaving serverOf().');
  return new oauth2.OAuth2Server(oauth2.OAuth2Server.defaultDeps());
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

function base() {
  log.debug('Entering base().');
  log.debug('Leaving base().');
  return 'https://' + HOST + require('../common/realms').currentPrefix();
}

// A token this realm signs, with the claims given.
async function signed(claims) {
  log.debug('Entering signed().');
  const out = await require('../oauth-oidc/oauth2').accessTokenAsync(base(),
    claims);
  log.debug('Leaving signed().');
  return out;
}

function exchangeBy(server, client, subjectToken, resource, extra) {
  log.debug('Entering exchangeBy(). ' + client);
  log.debug('Leaving exchangeBy().');
  return token(server, Object.assign({ grant_type: EXCHANGE,
    client_id: client, client_secret: 'x', subject_token: subjectToken,
    subject_token_type: ACCESS, scope: 'openid', resource: resource },
  extra || {}));
}

// Alice, an assistant whose application names a gateway registered as an
// application, another application nobody names, and a second gateway
// registered as an agent.
function world(k) {
  log.debug('Entering world().');
  const tag = nodeCrypto.randomBytes(3).toString('hex');
  const owner = kit.person(k, 'subject-alice-' + tag);
  const gateway = 'subject-gateway-' + tag;
  const gatewayAt = 'https://' + gateway + '.example/';
  kit.must(k.applications.createApplication({ identifier: 'subject-api-' +
    tag, kind: 'oauth2-client', name: 'subject-api-' + tag, fields: {
      oauthClientId: ['subject-api-' + tag], oauthAudience: [API] } }),
  'the service');
  kit.must(k.applications.createApplication({ identifier: gateway,
    kind: 'oauth2-client', name: gateway, fields: {
      oauthClientId: [gateway], oauthAudience: [gatewayAt] } }), 'gateway');
  const stranger = 'subject-stranger-' + tag;
  kit.application(k, stranger);
  const plain = 'subject-web-' + tag;
  kit.application(k, plain);
  const assistant = kit.agent(k, owner);
  kit.must(k.applications.updateApplication(assistant.client, {
    attribute: 'oauthAgentGateway', mode: 'add', value: gateway,
    actor: 'the-admin' }), 'the assistant names the gateway');
  const assistantAt = 'https://subject-assistant-' + tag + '.example/';
  kit.must(k.applications.updateApplication(assistant.client, {
    attribute: 'oauthAudience', mode: 'add', value: assistantAt,
    actor: 'the-admin' }), 'the assistant is addressed');
  const audiences = [API, gatewayAt, assistantAt];
  const root = kit.grant(k, owner.dn, assistant.urn, { audiences: audiences,
    resources: audiences });
  const session = kit.session(k, assistant.urn, root.id, API);
  log.debug('Leaving world().');
  return { tag: tag, owner: owner, gateway: gateway, gatewayAt: gatewayAt,
    stranger: stranger, plain: plain, assistant: assistant,
    assistantAt: assistantAt, root: root, session: session };
}

async function aliceToken(w) {
  log.debug('Entering aliceToken().');
  const out = await require('../oauth-oidc/oauth2').accessTokenAsync(base(),
    { client_id: w.plain, username: w.owner.name, scope: 'openid',
      audience: API });
  log.debug('Leaving aliceToken().');
  return out;
}

// What the external authorization door makes of a token's claims, and
// what the agent decision answers about it.
function decided(k, claims) {
  log.debug('Entering decided().');
  const ExtAuthzToken = require('../authzen/ext_authz_token');
  const asker = ExtAuthzToken.asker(claims);
  if (asker.refused) {
    log.debug('Leaving decided(). The reader refused.');
    return { asker: asker, answer: null };
  }
  const answer = kit.ask(k, asker.subject, { named: asker.agent || null });
  log.debug('Leaving decided().');
  return { asker: asker, answer: answer };
}

// A and B.
async function standIn(t, k, server, w) {
  log.debug('Entering standIn().');
  const own = await exchangeBy(server, w.assistant.client,
    await aliceToken(w), w.gatewayAt);
  t.check(own.status === HttpStatus.OK && !!own.json.access_token,
    'fixture: the assistant is issued a token for the gateway', brief(own));
  const stood = await exchangeBy(server, w.gateway, own.json.access_token,
    API);
  const c = stood.claims;
  const current = String((c.act || {}).sub || '');
  t.check(stood.status === HttpStatus.OK &&
    current.replace(/^urn:sts:client:/, '') === w.gateway &&
    c.actor === w.assistant.urn && c.client_id === w.gateway,
  'fixture: the gateway, an application, stands in: its client is the ' +
    'current actor and `actor` names the assistant', brief(stood));
  const live = decided(k, c);
  t.check(!!live.answer && live.asker.subject.id === w.assistant.urn,
    'A. the question about the stand-in\'s token is about the assistant, ' +
    'its top-level actor', JSON.stringify(live.asker.subject));
  t.check(!!live.answer && live.answer.permit === true,
    'A. and is permitted on the assistant\'s live delegation',
    JSON.stringify(live.answer));
  // B. Through a client the assistant's application does not name.
  const elsewhere = Object.assign({}, c, { client_id: w.stranger,
    act: Object.assign({}, c.act, { sub: 'urn:sts:client:' + w.stranger }) });
  const other = decided(k, elsewhere);
  t.check(!!other.answer && other.answer.permit === false &&
    other.answer.code === 'STS-AGENT-1054',
  'B. the same token through a client that is not the named gateway is ' +
    'refused (STS-AGENT-1054)', JSON.stringify(other.answer));
  // B. Whose current actor is not its own client.
  const notItsOwn = Object.assign({}, c, { client_id: w.stranger });
  const unread = decided(k, notItsOwn);
  t.check(!!unread.asker.refused && unread.answer === null,
    'B. one whose current actor is not the client it was issued to is ' +
    'refused before anything is asked', JSON.stringify(unread.asker));
  log.debug('Leaving standIn().');
  return c;
}

// C and D, by the reader alone: the subject it names.
function shapes(t, w) {
  log.debug('Entering shapes().');
  const ExtAuthzToken = require('../authzen/ext_authz_token');
  const gatewayAgent = 'urn:uuid:' + nodeCrypto.randomUUID();
  const agentForm = ExtAuthzToken.asker({ sub: w.owner.sub,
    client_id: w.gateway, relationshipId: w.root.id, actor: gatewayAgent,
    act: { sub: gatewayAgent, act: { sub: w.assistant.urn } } });
  t.check(!agentForm.refused && agentForm.subject.id === gatewayAgent,
    'C. where the gateway is also an agent, `actor` and the current actor ' +
    'are its agent, and the question is about it',
  JSON.stringify(agentForm.subject));
  const nested = ExtAuthzToken.asker({ sub: w.owner.sub,
    client_id: w.gateway, relationshipId: w.root.id,
    act: { sub: 'urn:sts:client:' + w.gateway,
      act: { sub: w.assistant.urn } } });
  t.check(!nested.refused && nested.subject.id === 'urn:sts:client:' +
    w.gateway,
  'D. with no `actor`, the question is about the current actor, never the ' +
    'prior actor a nested act names', JSON.stringify(nested.subject));
  const deeper = ExtAuthzToken.asker({ sub: w.owner.sub,
    client_id: w.gateway, relationshipId: w.root.id,
    actor: 'urn:sts:client:' + w.gateway,
    act: { sub: 'urn:sts:client:' + w.gateway,
      act: { sub: w.assistant.urn, act: { sub: gatewayAgent } } } });
  t.check(!deeper.refused && deeper.subject.id !== w.assistant.urn &&
    deeper.subject.id !== gatewayAgent,
  'D. nor any deeper one', JSON.stringify(deeper.subject));
  log.debug('Leaving shapes().');
}

// A, after the person withdraws the delegation.
function withdrawn(t, k, w, claims) {
  log.debug('Entering withdrawn().');
  kit.must(k.delegations.revoke(w.root.id), 'revoke');
  const gone = decided(k, claims);
  t.check(!!gone.answer && gone.answer.permit === false,
    'A. once Alice revokes the delegation, the same token is refused',
    JSON.stringify(gone.answer));
  log.debug('Leaving withdrawn().');
}

// E. An actor_token on a delegation, presented after it was revoked.
async function actorRevoked(t, k, server) {
  log.debug('Entering actorRevoked().');
  const w = world(k);
  const actorToken = await exchangeBy(server, w.assistant.client,
    await aliceToken(w), w.assistantAt);
  t.check(actorToken.status === HttpStatus.OK &&
    actorToken.claims.relationshipId === w.root.id,
  'fixture: the assistant holds a token on Alice\'s delegation, addressed ' +
    'to itself', brief(actorToken));
  kit.must(k.delegations.revoke(w.root.id), 'revoke');
  const got = await exchangeBy(server, w.assistant.client,
    await aliceToken(w), API, { actor_token: actorToken.json.access_token,
      actor_token_type: ACCESS });
  t.check(got.status === HttpStatus.BAD_REQUEST &&
    got.json.error === 'invalid_request' && got.code === 'STS-AGENT-0395' &&
    !got.json.access_token,
  'E. that token presented as an actor_token after the delegation is ' +
    'revoked is refused (invalid_request, STS-AGENT-0395)', brief(got));
  log.debug('Leaving actorRevoked().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = kit.registers();
  await kit.inRealm(k, 'subject', async function () {
    const server = serverOf();
    const w = world(k);
    try {
      const claims = await standIn(t, k, server, w);
      shapes(t, w);
      withdrawn(t, k, w, claims);
      await actorRevoked(t, k, server);
    } catch (e) {
      log.debug('Caught in run(): ' + ((e && e.message) || e));
      t.check(false, 'every part ran to its end', e && e.stack);
    }
  });
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_decision_subject',
  describe: 'a resource\'s question about an agent is about the token\'s ' +
            'top-level actor, else its current actor, never a nested act, ' +
            'and a gateway application is still checked (#3683)',
  run: require('./tools/operation_classes').during('read=read', run)
};
