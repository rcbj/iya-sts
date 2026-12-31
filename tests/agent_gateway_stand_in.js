// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_gateway_stand_in.js
//
// ===========================================================================
// A GATEWAY STANDS IN FOR AN AGENT ON THE AGENT'S OWN DELEGATION, WHEREVER
// THAT DELEGATION CAME FROM (#3028, rcbj 2026-12-29).
//
// The gateway is an application, never an agent: the agent's application
// names it in `oauthDownstreamDelegationActor`, it holds no delegation and it
// adds no hop. Every request goes through the token endpoint's own code
// (`tokenGrant()`), every token is minted, signed and decoded here, and the
// registers and policies are the real ones.
//
//   A  on a delegation a person made: the token names the gateway outside
//      the agent (as before)
//   B  on a delegation one agent handed on to another: the gateway's token
//      is decided on that delegation and names the whole chain, the gateway
//      outermost; a delegation suspended or revoked anywhere up the chain
//      refuses it, and so does a token about somebody the chain does not
//      begin with
//   C  on the agent's own token with nobody present: decided on the
//      delegation that lets it run so, and naming the gateway alone; a
//      suspended delegation refuses it, and an agent's own token on no
//      delegation is no token to stand in on
//   D  onward: a token issued from the gateway's names the gateway where it
//      stood in, from the realm's own register and never from the chain
//      presented; the register carries it on, through a refresh too, a SAML
//      assertion's delegates name it, and a recorded stand-in on another
//      lineage is not read
//   E  who the token is about: a token whose `sub` is an agent and which
//      carries an `act` is no token to stand in on, and nor is one whose
//      `sub` and `username` are two different people; each is refused
//      under STS-AGENT-1024 or as the chain used as the grant
//
// Alice signs in to an ordinary web application, `plain`, and every chain
// issued for her ends with it, beneath the first agent (rcbj, 2026-12-30;
// `tests/act_chain_mixed.js`).
//
// The fixtures are this file's: the people, agents, clients, audiences and
// delegations of `world()`, all named with a random tag.
// ===========================================================================

delete process.env.CONFIG_FILE;
// The operations the agents here run with nobody asked (`agent_class_rule.ts`).
process.env.STS_AGENTS_OPERATION_CLASSES = 'read=read';

const EventEmitter = require('events');
const nodeCrypto = require('crypto');
const HttpStatus = require('../common/http_status');
const kit = require('./tools/agent_authz_world');

const log = require('bunyan').createLogger({
  name: 'agent_gateway_stand_in',
  level: process.env.LOG_LEVEL || 'info' });

const HOST = 'sts.stand-in.example';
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

// The `sub` of each `act` entry, the outermost first, a client named by its
// client_id whichever way the realm spells it.
function chainOf(claims) {
  log.debug('Entering chainOf().');
  const out = [];
  for (let one = (claims || {}).act; one; one = one.act) {
    out.push(String(one.sub).replace(/^urn:sts:client:/, ''));
  }
  log.debug('Leaving chainOf().');
  return out;
}

// Everybody: a person who answers for every agent, an assistant that hands
// work on to a specialist and to a bridge, a nightly agent that runs with
// nobody present, and a gateway that is an application in front of all of
// them. Every agent's application names the gateway.
function world(k) {
  log.debug('Entering world().');
  const tag = nodeCrypto.randomBytes(3).toString('hex');
  const owner = kit.person(k, 'stand-in-alice-' + tag);
  const gateway = 'stand-in-gateway-' + tag;
  const gatewayAt = 'https://' + gateway + '.example/';
  const bridgeAt = 'https://stand-in-bridge-' + tag + '.example/';
  const specialistAt = 'https://stand-in-specialist-' + tag + '.example/';
  // The service the tools are at, registered ahead of time.
  kit.must(k.applications.createApplication({ identifier: 'stand-in-api-' +
    tag, kind: 'oauth2-client', name: 'stand-in-api-' + tag, fields: {
      oauthClientId: ['stand-in-api-' + tag], oauthAudience: [API] } }),
  'the service');
  kit.must(k.applications.createApplication({ identifier: gateway,
    kind: 'oauth2-client', name: gateway, fields: {
      oauthClientId: [gateway], oauthAudience: [gatewayAt] } }), 'gateway');
  const plain = 'stand-in-web-' + tag;
  kit.application(k, plain);
  const w = { tag: tag, owner: owner, gateway: gateway,
    gatewayAt: gatewayAt, bridgeAt: bridgeAt, specialistAt: specialistAt,
    plain: plain };
  ['assistant', 'specialist', 'bridge', 'nightly'].forEach(function (name) {
    w[name] = kit.agent(k, owner);
    kit.must(k.applications.updateApplication(w[name].client, {
      attribute: 'oauthDownstreamDelegationActor', mode: 'add', value: gateway,
      actor: 'the-admin' }), name + ' names the gateway');
  });
  kit.must(k.applications.updateApplication(w.bridge.client, {
    attribute: 'oauthAudience', mode: 'add', value: bridgeAt,
    actor: 'the-admin' }), 'the bridge is addressed');
  kit.must(k.applications.updateApplication(w.specialist.client, {
    attribute: 'oauthAudience', mode: 'add', value: specialistAt,
    actor: 'the-admin' }), 'the specialist is addressed');
  const audiences = [API, gatewayAt, bridgeAt, specialistAt];
  const terms = { audiences: audiences, resources: audiences };
  w.root = kit.grant(k, owner.dn, w.assistant.urn, Object.assign({
    delegates: [w.specialist.urn, w.bridge.urn], depth: 2 }, terms));
  const below = function (to) {
    return kit.grant(k, w.assistant.urn, to.urn, Object.assign({
      parent: w.root.id, sponsor: owner.dn, depth: 1,
      heldScopes: ['openid'] }, terms));
  };
  w.handed = below(w.specialist);
  w.bridged = below(w.bridge);
  w.alone = kit.grant(k, owner.dn, w.nightly.urn, Object.assign({
    unattended: true }, terms));
  log.debug('Leaving world().');
  return w;
}

// Alice's own token, from an ordinary client, for the assistant.
async function aliceToken(w) {
  log.debug('Entering aliceToken().');
  const oauth2 = require('../oauth-oidc/oauth2');
  const base = 'https://' + HOST + require('../common/realms').currentPrefix();
  const out = await oauth2.accessTokenAsync(base, { client_id: w.plain,
    username: w.owner.name, scope: 'openid', audience: API });
  log.debug('Leaving aliceToken().');
  return out;
}

function exchangeBy(server, client, subjectToken, resource) {
  log.debug('Entering exchangeBy(). ' + client);
  log.debug('Leaving exchangeBy().');
  return token(server, { grant_type: EXCHANGE, client_id: client,
    client_secret: 'x', subject_token: subjectToken,
    subject_token_type: ACCESS, scope: 'openid', resource: resource });
}

function issued(t, got, what, relationshipId, chain) {
  log.debug('Entering issued().');
  t.check(got.status === HttpStatus.OK && !!got.json.access_token &&
    got.claims.relationshipId === relationshipId &&
    JSON.stringify(chainOf(got.claims)) === JSON.stringify(chain),
  what, brief(got) + ' expected ' + JSON.stringify(chain));
  log.debug('Leaving issued().');
}

function refused(t, got, what, code) {
  log.debug('Entering refused().');
  t.check(got.status !== HttpStatus.OK && !got.json.access_token &&
    JSON.stringify(got.json).indexOf('STS-') < 0 &&
    (!code || got.code === code), what, brief(got));
  log.debug('Leaving refused().');
}

// A token this realm signs, with the claims given: the shapes a client
// cannot ask for, so that what the exchange makes of them is shown.
function signed(w, claims) {
  log.debug('Entering signed().');
  log.debug('Leaving signed().');
  return require('../oauth-oidc/oauth2').accessTokenAsync('https://' + HOST +
    require('../common/realms').currentPrefix(), claims);
}

// The tokens of one hand-off, issued afresh: the assistant's for the gateway
// and for the specialist, and the specialist's for the gateway.
async function tokensOf(t, server, w) {
  log.debug('Entering tokensOf().');
  const own = await exchangeBy(server, w.assistant.client,
    await aliceToken(w), w.gatewayAt);
  issued(t, own, 'fixture: the assistant is issued a token for the gateway',
    w.root.id, [w.assistant.urn, w.plain]);
  // The assistant sends the specialist a token addressed to it, which the
  // specialist exchanges for one for the gateway.
  const sent = await exchangeBy(server, w.assistant.client,
    await aliceToken(w), w.specialistAt);
  issued(t, sent, 'fixture: the assistant is issued a token for the ' +
    'specialist', w.root.id, [w.assistant.urn, w.plain]);
  const theirs = await exchangeBy(server, w.specialist.client,
    sent.json.access_token, w.gatewayAt);
  issued(t, theirs, 'fixture: the specialist is issued a token on the ' +
    'delegation the assistant handed on', w.handed.id,
  [w.specialist.urn, w.assistant.urn, w.plain]);
  log.debug('Leaving tokensOf().');
  return { own: own, sent: sent, theirs: theirs };
}

// A and B.
async function handedOn(t, k, server, w) {
  log.debug('Entering handedOn().');
  const tokens = await tokensOf(t, server, w);
  const direct = await exchangeBy(server, w.gateway,
    tokens.own.json.access_token, w.bridgeAt);
  issued(t, direct, 'A. the gateway stands in for the assistant on Alice\'s ' +
    'delegation, outside it', w.root.id, [w.gateway, w.assistant.urn, w.plain]);
  const stood = await exchangeBy(server, w.gateway,
    tokens.theirs.json.access_token, API);
  issued(t, stood, 'B. the gateway stands in for the specialist on the ' +
    'delegation handed on to it, and names the whole chain, outermost first',
  w.handed.id, [w.gateway, w.specialist.urn, w.assistant.urn, w.plain]);
  t.check(stood.claims.sub === tokens.theirs.claims.sub &&
    String(stood.claims.scope || '').split(' ').filter(Boolean)
      .every(function (one) {
      return ['openid'].indexOf(one) >= 0;
    }), 'B. it is about Alice, with no more than the delegation',
  brief(stood));
  const gatewayAgent = server.exchangeClientAgent(w.gateway);
  t.check(gatewayAgent.ok === true && !gatewayAgent.agentId,
    'B. the gateway is no agent', JSON.stringify(gatewayAgent));
  // A token about somebody the chain does not begin with.
  const bob = kit.person(k, 'stand-in-bob-' + w.tag);
  const stranger = await require('../oauth-oidc/oauth2').accessTokenAsync(
    'https://' + HOST + require('../common/realms').currentPrefix(),
    { client_id: w.specialist.client, username: bob.name, scope: 'openid',
      audience: w.gatewayAt, relationshipId: w.handed.id,
      act: { sub: w.specialist.urn } });
  const notHers = await exchangeBy(server, w.gateway, stranger, API);
  t.check(notHers.status !== HttpStatus.OK ||
    notHers.claims.relationshipId !== w.handed.id,
  'B. a token about somebody else is not stood in on that delegation',
  brief(notHers));
  log.debug('Leaving handedOn().');
  return Object.assign({ direct: direct }, tokens);
}

// E. Who the token is about is asked of every name it gives.
async function aboutWhom(t, k, server, w) {
  log.debug('Entering aboutWhom().');
  // An agent's `sub`, Alice's `username`, and an `act` naming the
  // assistant, on the delegation the assistant handed on to the specialist.
  // `sts_agent` says the `sub` is the agent, as an agent's own token does,
  // so the directory is not asked who it is first. It is no stand-in: were
  // it one, it would be refused as one, under STS-AGENT-1024.
  const agentSub = await signed(w, { client_id: w.assistant.client,
    sub: w.specialist.urn, sts_agent: w.specialist.urn,
    username: w.owner.name, scope: 'openid', audience: w.gatewayAt,
    relationshipId: w.handed.id, act: { sub: w.assistant.urn } });
  const notStood = await exchangeBy(server, w.gateway, agentSub, API);
  refused(t, notStood, 'E. a token whose sub is an agent and which carries ' +
    'an act is not stood in on');
  t.check(notStood.code !== 'STS-AGENT-1024',
    'E. and is not even taken for a stand-in', brief(notStood));
  // Bob's `sub` and Alice's `username`, the same otherwise.
  const bob = kit.person(k, 'stand-in-carol-' + w.tag);
  const bobs = claimsOf(await require('../oauth-oidc/oauth2')
    .accessTokenAsync('https://' + HOST +
      require('../common/realms').currentPrefix(), { client_id: w.plain,
      username: bob.name, scope: 'openid', audience: API }));
  t.check(/^urn:uuid:/.test(String(bobs.sub || '')),
    'fixture: a person\'s token names them by a urn:uuid sub', bobs.sub);
  const twoPeople = await signed(w, { client_id: w.assistant.client,
    sub: bobs.sub, username: w.owner.name, scope: 'openid',
    audience: w.gatewayAt, relationshipId: w.root.id,
    act: { sub: w.assistant.urn } });
  refused(t, await exchangeBy(server, w.gateway, twoPeople, API),
    'E. a token whose sub is somebody other than its username is not ' +
    'stood in on', 'STS-AGENT-1024');
  // A client's `sub` beside Alice's `username`: the directory is not asked
  // who a client is by its subject, so the stand-in asks it.
  const clientSub = await signed(w, { client_id: w.assistant.client,
    sub: 'urn:sts:client:' + w.plain, username: w.owner.name,
    scope: 'openid', audience: w.gatewayAt, relationshipId: w.root.id,
    act: { sub: w.assistant.urn } });
  refused(t, await exchangeBy(server, w.gateway, clientSub, API),
    'E. nor one whose sub is a client and whose username is the person',
    'STS-AGENT-1024');
  log.debug('Leaving aboutWhom().');
}

// D, renewed. A stand-in is issued no refresh token: the gateway holds no
// delegation and is no agent's host, so the refresh grant could not decide a
// renewal for it, and it exchanges the agent's token again instead. A token
// issued FROM the stand-in's, the bridge's, is renewed into one whose record
// still names the gateway where it stood in.
async function refreshed(t, k, server, w, tokens) {
  log.debug('Entering refreshed().');
  const stats = require('../common/admin_stats');
  const REFRESH = 'urn:ietf:params:oauth:token-type:refresh_token';
  const asked = await token(server, { grant_type: EXCHANGE,
    client_id: w.gateway, client_secret: 'x',
    subject_token: tokens.own.json.access_token,
    subject_token_type: ACCESS, scope: 'openid', resource: w.bridgeAt,
    requested_token_type: REFRESH });
  issued(t, asked, 'D. a stand-in that asks for a refresh token is issued ' +
    'its access token', w.root.id, [w.gateway, w.assistant.urn, w.plain]);
  t.check(!asked.json.refresh_token,
    'D. and no refresh token beside it', Object.keys(asked.json).join());
  const bridged = await token(server, { grant_type: EXCHANGE,
    client_id: w.bridge.client, client_secret: 'x',
    subject_token: asked.json.access_token, subject_token_type: ACCESS,
    scope: 'openid', resource: API, requested_token_type: REFRESH });
  issued(t, bridged, 'D. the bridge goes on from the stand-in\'s token',
    w.bridged.id, [w.bridge.urn, w.gateway, w.assistant.urn, w.plain]);
  t.check(!!bridged.json.refresh_token,
    'fixture: the bridge is issued a refresh token',
    Object.keys(bridged.json).join());
  const renewed = await token(server, { grant_type: 'refresh_token',
    client_id: w.bridge.client, client_secret: 'x',
    refresh_token: bridged.json.refresh_token });
  issued(t, renewed, 'D. the bridge\'s renewed token names the gateway ' +
    'where it stood in', w.bridged.id,
  [w.bridge.urn, w.gateway, w.assistant.urn, w.plain]);
  const kept = renewed.claims.jti
    ? stats.restsOnOrThrow(renewed.claims.jti).standIns : [];
  t.check(kept.length === 1 && kept[0].relationshipId === w.root.id &&
    String(kept[0].sub).replace(/^urn:sts:client:/, '') === w.gateway,
  'D. and its record still names the gateway that stood in, for a token ' +
    'issued from it', JSON.stringify(kept));
  log.debug('Leaving refreshed().');
}

// B: anywhere up the chain, a suspension refuses; resumed, a new hand-off
// is stood in on again.
async function paused(t, k, server, w) {
  log.debug('Entering paused().');
  for (const at of [w.root, w.handed]) {
    const tokens = await tokensOf(t, server, w);
    kit.must(k.delegations.suspend(at.id), 'suspend');
    const held = await exchangeBy(server, w.gateway,
      tokens.theirs.json.access_token, API);
    kit.must(k.delegations.resume(at.id), 'resume');
    refused(t, held, 'B. no stand-in while ' + (at === w.root
      ? 'Alice\'s delegation above it' : 'the one handed on') +
      ' is suspended');
  }
  const tokens = await tokensOf(t, server, w);
  const again = await exchangeBy(server, w.gateway,
    tokens.theirs.json.access_token, API);
  issued(t, again, 'B. resumed, the stand-in is issued again', w.handed.id,
    [w.gateway, w.specialist.urn, w.assistant.urn, w.plain]);
  log.debug('Leaving paused().');
  return tokens;
}

// D. The bridge goes on from the gateway's token on Alice's delegation.
async function onward(t, k, server, w, tokens) {
  log.debug('Entering onward().');
  const stats = require('../common/admin_stats');
  const recorded = stats.restsOnOrThrow(tokens.direct.claims.jti).standIns;
  t.check(Array.isArray(recorded) && recorded.length === 1 &&
    recorded[0].relationshipId === w.root.id &&
    String(recorded[0].sub).replace(/^urn:sts:client:/, '') === w.gateway,
  'D. the register records the gateway that stood in, on its delegation',
  JSON.stringify(recorded));
  t.check(stats.restsOnOrThrow(tokens.own.claims.jti).standIns.length === 0,
    'D. and nothing on a token no gateway was issued', '');
  const bridge = await exchangeBy(server, w.bridge.client,
    tokens.direct.json.access_token, API);
  issued(t, bridge, 'D. the bridge\'s token names the gateway where it ' +
    'stood in, between the bridge and the assistant', w.bridged.id,
  [w.bridge.urn, w.gateway, w.assistant.urn, w.plain]);
  const carried = stats.restsOnOrThrow(bridge.claims.jti).standIns;
  t.check(carried.length === 1 && carried[0].relationshipId === w.root.id,
    'D. and its record carries the stand-in on', JSON.stringify(carried));
  const chain = require('../oauth-oidc/agent_act_chain');
  const gwSub = String(recorded[0].sub);
  t.check(JSON.stringify(chainOf({ act: chain.onRelationship(undefined,
    w.owner.dn, 'https://issuer.example', w.bridge.client, w.bridged.id,
    [{ sub: gwSub, relationshipId: w.handed.id }]) })) ===
    JSON.stringify([w.bridge.urn, w.assistant.urn]),
  'D. a stand-in recorded on another lineage is not read', '');
  t.check(chain.standInsFor(w.bridged.id, [{ sub: gwSub,
    relationshipId: w.handed.id }], 'later').map(function (one) {
    return one.relationshipId;
  }).join() === w.bridged.id,
  'D. nor carried on, and one standing in now is recorded on its own', '');
  // The assertion the bridge asks WS-Trust for names the same delegates,
  // the least recent first, from what the register recorded.
  const wst = require('../ws-trust/wstrust');
  const sts = new wst.WsTrust(wst.WsTrust.defaultDeps());
  const fromRegister = sts.recordedStandIns(tokens.direct.claims.jti,
                                            w.bridged.id);
  const delegates = sts.samlDelegates(w.owner.dn, [], w.bridge.client,
    'https://' + HOST, { relationshipId: w.bridged.id,
      standIns: fromRegister });
  t.check(JSON.stringify((delegates || []).map(function (one) {
    return String(one.nameId).replace(/^urn:sts:client:/, '');
  })) === JSON.stringify([w.assistant.urn, w.gateway, w.bridge.urn]),
  'D. a SAML assertion the bridge asks for names the gateway among its ' +
    'delegates, where it acted', JSON.stringify([fromRegister, delegates]));
  log.debug('Leaving onward().');
}

// C.
async function nobodyPresent(t, k, server, w) {
  log.debug('Entering nobodyPresent().');
  const own = await token(server, { grant_type: 'client_credentials',
    client_id: w.nightly.client, client_secret: 'x', scope: 'openid',
    resource: w.gatewayAt });
  t.check(own.status === HttpStatus.OK &&
    own.claims.situation === 'agent-for-sponsor' &&
    own.claims.relationshipId === w.alone.id && !own.claims.act,
  'fixture: the nightly agent has its own token, on the delegation that ' +
    'lets it run with nobody present, naming no actor', brief(own));
  const stood = await exchangeBy(server, w.gateway, own.json.access_token,
                                 API);
  issued(t, stood, 'C. the gateway stands in for it on that delegation, ' +
    'and names nobody but itself', w.alone.id, [w.gateway]);
  t.check(stood.claims.sub === w.nightly.urn &&
    JSON.stringify(stood.claims).indexOf(w.owner.name) < 0,
  'C. the token is about the agent, and no person is in it', brief(stood));
  t.check(!('id_token' in own.json) && !('id_token' in stood.json),
    'C. so neither comes with an ID Token (#3705)', brief(stood));
  // The actor of a token with nobody present is its sponsor or nobody, as on
  // the agent's own token; the gateway is neither, and is only in `act`.
  t.check(stood.claims.situation === 'agent-for-sponsor' &&
    (stood.claims.actor || null) === (own.claims.actor || null) &&
    String(stood.claims.actor || '').indexOf(w.gateway) < 0,
  'C. and its actor is what the agent\'s own token says, never the gateway',
  brief(stood));
  // A token with nobody present on a live delegation that does not let the
  // agent run so: Alice's to an agent of her own, made here, the gateway
  // named by its application.
  const daytime = kit.agent(k, w.owner);
  kit.must(k.applications.updateApplication(daytime.client, {
    attribute: 'oauthDownstreamDelegationActor', mode: 'add', value: w.gateway,
    actor: 'the-admin' }), 'it names the gateway');
  const watched = kit.grant(k, w.owner.dn, daytime.urn, {
    audiences: [API, w.gatewayAt], resources: [API, w.gatewayAt] });
  const attended = await signed(w, { client_id: daytime.client,
    sub: daytime.urn, sts_agent: daytime.urn, username: w.owner.name,
    scope: 'openid',
    audience: w.gatewayAt, relationshipId: watched.id,
    situation: 'agent-for-sponsor' });
  refused(t, await exchangeBy(server, w.gateway, attended, API),
    'C. no stand-in with nobody present on a delegation that does not let ' +
    'the agent run so', 'STS-AGENT-1024');
  kit.must(k.delegations.suspend(w.alone.id), 'suspend');
  const paused = await exchangeBy(server, w.gateway, own.json.access_token,
                                  API);
  kit.must(k.delegations.resume(w.alone.id), 'resume');
  refused(t, paused, 'C. no stand-in while that delegation is suspended');
  // An agent nobody let run alone has a token of its own, on no delegation:
  // there is nothing to stand in on, and nothing unlimited to fall back to.
  const loose = kit.agent(k, w.owner);
  kit.must(k.applications.updateApplication(loose.client, {
    attribute: 'oauthDownstreamDelegationActor', mode: 'add', value: w.gateway,
    actor: 'the-admin' }), 'it names the gateway');
  const itself = await token(server, { grant_type: 'client_credentials',
    client_id: loose.client, client_secret: 'x', scope: 'openid',
    resource: w.gatewayAt });
  t.check(itself.status === HttpStatus.OK &&
    !itself.claims.relationshipId, 'fixture: an agent on no delegation has ' +
    'a token of its own', brief(itself));
  const none = await exchangeBy(server, w.gateway,
    itself.json.access_token, API);
  t.check(none.status !== HttpStatus.OK ||
    (!none.claims.relationshipId && !none.claims.sts_agent),
  'C. a token on no delegation is not stood in on', brief(none));
  log.debug('Leaving nobodyPresent().');
}

// B, last: a revoked delegation up the chain refuses for good.
async function revoked(t, k, server, w, tokens) {
  log.debug('Entering revoked().');
  kit.must(k.delegations.revoke(w.root.id), 'revoke');
  const gone = await exchangeBy(server, w.gateway,
    tokens.theirs.json.access_token, API);
  refused(t, gone, 'B. no stand-in once Alice\'s delegation above the one ' +
    'handed on is revoked');
  log.debug('Leaving revoked().');
}

async function run(t) {
  log.debug('Entering run().');
  const k = kit.registers();
  await kit.inRealm(k, 'stand-in', async function () {
    const server = serverOf();
    const w = world(k);
    for (const part of [handedOn, nobodyPresent]) {
      try {
        const tokens = await part(t, k, server, w);
        if (part === handedOn) {
          await onward(t, k, server, w, tokens);
          await refreshed(t, k, server, w, tokens);
          await aboutWhom(t, k, server, w);
          await revoked(t, k, server, w, await paused(t, k, server, w));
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
  name: 'agent_gateway_stand_in',
  describe: 'a gateway stands in for an agent on the agent\'s own ' +
            'delegation, handed on or with nobody present, and is named ' +
            'where it acted in every token issued from it (#3028)',
  run: require('./tools/operation_classes').during('read=read', run)
};
