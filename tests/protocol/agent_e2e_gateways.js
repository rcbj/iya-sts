// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_e2e_gateways.js
//
// ---------------------------------------------------------------------------
// THE GATEWAYS AN AGENT SCENARIO RUNS OVER (#3028), and what each can do.
//
// `CAPABILITIES` IS THE ONE TABLE. Each cell was found by trying the product
// (docs/v1.3.x/downstream-delegation-actors.md), and each `false` has a PROOF: a function
// that tries the thing and fails the job where it works after all. So a cell
// cannot say less than the product does, and a scenario that needs a missing
// thing names the gap instead of leaving a step out.
//
//   takesToken        it lets an agent in by a token of the realm's
//   exchanges         it asks the realm for a token for each service (RFC
//                     8693), so a service sees the person AND the agent
//   asksAuthzen       it asks the realm before it calls a tool. Where it does
//                     not, the service asks
//   model             it stands in front of a model provider, with a
//                     credential of its own for the provider
//   modelTakesToken   and lets an agent in there by a token of the realm's
//   a2a               it stands in front of an agent others ask, over A2A
//   a2aCarries        and that agent receives a token addressed to it
//   a2aChecks         and a message without one goes no further
//   hearsSignals      the realm tells it, over Shared Signals, that an agent
//                     has to stop. Its adapter's `subscribe()` makes the
//                     stream. Where it does not, each use is asked about
//   rereadsAtModel    it asks the realm again before it passes a request to
//                     the model. Its proof wants an agent that was stopped at
//                     work: the scenario leaves what its task then said in
//                     `s.afterwards`
//   asksOtherwise     it asks the realm for a SAML assertion or a Kerberos
//                     ticket, for a back end that takes no token. None does,
//                     so a bridge behind it does (`backends` of a world)
//   keepsGrant        once an agent that was stopped is let go on, it goes on
//                     by itself. Where it does not, the person signs in there
//                     again. Its proof wants what the first task then said, in
//                     `s.resumed`
//   checksKey         where a token is bound to the caller's key (RFC 9449) it
//                     asks for the proof of it. This one is not among a
//                     scenario's `needs`: a scenario with such a token asks
//                     for it once `world.keyed` says how one is used
//   approves          a call waits until a person approved it: the gateway,
//                     or the agent, asks for that where the token is issued,
//                     and the gateway goes on with the call after
//
// AN ADAPTER is how the kit uses one: `signsIn()` is the plain address of a
// product that people sign in at, which gets https in front of it
// (`agent_e2e_front.js`), `setUp()` configures it for a world,
// `connect()` does what it needs of a person after they delegated, `place()`,
// `modelPlace()` and `peerPlace()` are where an agent finds it, `version()`
// is what the running product says it is, and `limits` is what a report says
// of it.
//
// Each product reads its configuration from a volume and waits for a job to
// write it (tests/agent-gateways/wait.sh). The scenarios run one after
// another, so one job has a gateway at a time.
//
// Not a job.
// ---------------------------------------------------------------------------

const assert = require('assert');
const crypto = require('crypto');
const dns = require('dns');
const fs = require('fs');
const path = require('path');
const HttpStatus = require('../../common/http_status');
const serviceTrust = require('../tools/service_trust.js');
const kit = require('./agent_job_kit.js');
const gateways = require('./agent_gateway_kit.js');
const ssfRoles = require('./ssf_roles.js');
const testCa = require('./outbound_test_ca.js');
const worlds = require('./agent_e2e_world.js');

const log = require('bunyan').createLogger({ name: 'agent_e2e_gateways',
  level: process.env.LOG_LEVEL || 'info' });

const CAPABILITIES = {
  lab: { takesToken: true, exchanges: true, asksAuthzen: true, model: true,
         modelTakesToken: true, a2a: true, a2aCarries: true,
         a2aChecks: true, unattended: true,
         approves: true,
         checksKey: true, hearsSignals: true, rereadsAtModel: true,
         asksOtherwise: false, keepsGrant: true },
  agentgateway: { takesToken: true, exchanges: true, asksAuthzen: true,
                  model: true, modelTakesToken: true, a2a: true,
                  a2aCarries: true, a2aChecks: true, unattended: true,
                  // A payment's approval is the agent's to ask for, where
                  // its token is issued, and the gateway carries the token
                  // that comes back (rcbj, 2026-12-28).
                  approves: true,
                  checksKey: true, hearsSignals: false, rereadsAtModel: false,
                  asksOtherwise: false, keepsGrant: true },
  contextforge: { takesToken: true, exchanges: true, asksAuthzen: false,
                  model: true, modelTakesToken: true, a2a: true,
                  a2aCarries: true, a2aChecks: false, unattended: false,
                  // As agentgateway's: the approval is the agent's to ask
                  // for, where its token is issued, and ContextForge carries
                  // the token that comes back. Its payroll service asks for
                  // itself, under its own application (rcbj, 2026-12-28).
                  approves: true,
                  checksKey: false, hearsSignals: false, rereadsAtModel: false,
                  asksOtherwise: false, keepsGrant: true },
  // Where a cell has the proof `untried` it was not tried with this product
  // yet, and a scenario that needs it fails saying so.
  litellm: { takesToken: true, exchanges: true, asksAuthzen: true,
             model: true, modelTakesToken: false, a2a: false,
             a2aCarries: false, a2aChecks: false, unattended: false,
             retrieves: false, approves: false,
             checksKey: false, hearsSignals: false, rereadsAtModel: false,
             asksOtherwise: false, keepsGrant: true }
};

// Each capability, as a report says it.
const WORDS = {
  takesToken: 'let an agent in by a token of the realm\'s',
  exchanges: 'ask the realm for a token for each service',
  asksAuthzen: 'ask the realm before it calls a tool',
  model: 'stand in front of a model provider',
  modelTakesToken: 'let an agent in to a model by a token of the realm\'s',
  unattended: 'call a tool for an agent that nobody is present for',
  a2a: 'stand in front of an agent that others ask',
  a2aCarries: 'hand that agent a token addressed to it',
  a2aChecks: 'refuse a message for that agent that has no token for it',
  hearsSignals: 'receive Shared Signals from the realm',
  rereadsAtModel: 'ask the realm again before it calls the model',
  asksOtherwise: 'ask the realm for a SAML assertion or a Kerberos ticket',
  keepsGrant: 'go on by itself with an agent that is let go on',
  checksKey: 'ask for the proof of the key a token is bound to',
  approves: 'have a call wait for a person to approve it'
};

function secret() {
  log.debug('Entering secret().');
  log.debug('Leaving secret().');
  // One product's password policy wants every class.
  return 'Aa1!' + crypto.randomBytes(24).toString('hex');
}

function hostOf(url) {
  log.debug('Entering hostOf().');
  log.debug('Leaving hostOf().');
  return new URL(url).hostname;
}

// A gateway's management API, as `manage(method, path, body, headers)` that
// answers what it said, and `managed()` that insists it worked.
function manager(name, headers) {
  log.debug('Entering manager(). ' + name);
  async function manage(method, path, body, others) {
    log.debug('Entering manage(). ' + method + ' ' + path);
    log.debug('Leaving manage().');
    return kit.call(method, gateways.gatewayUrl(name) + path, body,
                    others || headers());
  }
  async function managed(method, path, body, others) {
    log.debug('Entering managed(). ' + path);
    let r = await manage(method, path, body, others);
    // One product's own controllers write the same records, and a change
    // that met one of theirs is answered 409 with "please try again".
    for (let i = 0; i < 20 && r.status === HttpStatus.CONFLICT &&
         /try again/.test(r.text); i += 1) {
      await new Promise(function (resolve) {
        setTimeout(resolve, 250);
      });
      r = await manage(method, path, body, others);
    }
    assert.ok(r.status >= HttpStatus.OK &&
      r.status < HttpStatus.MULTIPLE_CHOICES, name + ' ' + method + ' ' +
      path + ': ' + r.status + ' ' + r.text.slice(0, 500));
    log.debug('Leaving managed().');
    return r.json;
  }
  log.debug('Leaving manager().');
  return { manage: manage, managed: managed };
}

function services(w) {
  log.debug('Entering services().');
  log.debug('Leaving services().');
  return Object.keys(w.services).map(function (name) {
    return w.services[name];
  });
}

// What the gateway asks for at a service: all its tools' permissions.
function scopesOf(w, service) {
  log.debug('Entering scopesOf().');
  log.debug('Leaving scopesOf().');
  return w.permissions(service.audience, service.tools.map(function (tool) {
    return tool.scope;
  }));
}

// PROOFS SEVERAL PRODUCTS SHARE. Each is given the scenario's side of the
// world after the person's grant and `connect()`, tries the thing, and
// answers a sentence.

// A tool nobody was given, which a gateway that asked would not call.
function outside(s) {
  log.debug('Entering outside().');
  // One a person made. An agent behind the gateway has one below it.
  const agent = Object.keys(s.grants).filter(function (name) {
    return s.grants[name].person;
  })[0];
  const found = [].concat.apply([], services(s).map(function (service) {
    return service.tools;
  })).filter(function (tool) {
    return s.grants[agent].operations.indexOf(tool.operation) < 0;
  })[0];
  assert.ok(found, 'a scenario over a gateway that does not ask the realm ' +
    'needs a tool that nobody was given');
  log.debug('Leaving outside(). ' + found.name);
  return { agent: agent, tool: found.name };
}

async function asksNobody(s) {
  log.debug('Entering asksNobody().');
  const one = outside(s);
  const service = s.serviceOf(one.tool);
  await s.ask(one.agent, { person: s.grants[one.agent].person,
    message: worlds.trying(one.tool), services: [service.name] });
  const rows = (await s.reached(service.party)).filter(function (row) {
    return row.tool === one.tool;
  });
  assert.ok(rows.length, 'the call of ' + one.tool + ' was stopped before ' +
    'the service');
  assert.ok(rows.every(function (row) {
    return !row.ok && row.why;
  }), JSON.stringify(rows));
  log.debug('Leaving asksNobody().');
  return 'The agent called ' + one.tool + ', which nobody allowed. The ' +
    'gateway passed the call on without asking, and the service refused it ' +
    '(' + rows[0].why + ').';
}

/**
 * A message for a peer, through the gateway, with something in the place of
 * the peer's token that is no token at all.
 *
 * @param {object} s - the scenario's side of the world
 * @param {string} name - the peer
 * @returns {Promise<object>} `{ answer, row }`: what came back, and the row at
 *   the peer where the message reached it
 */
async function stranger(s, name) {
  log.debug('Entering stranger(). ' + name);
  const peer = s.peers[name];
  await s.reached();
  const at = s.gateway.peerPlace(s, peer);
  const before = (await s.reached('peer:' + peer.name)).length;
  const agent = Object.keys(s.grants)[0];
  // The card is asked for as any caller would. The message has the junk.
  const send = async function (method, url, body) {
    log.debug('Entering send(). ' + method);
    const headers = Object.assign({ 'A2A-Version': '1.0' }, body
      ? { Authorization: 'Bearer nothing' } : {}, at.headers);
    const r = await s.at('/agents/' + agent + '/call', { url: url,
      method: method, body: body,
      access: at.gate ? { audience: s.audience, header: s.gateway.gateHeader,
        scope: s.permissions(s.audience, s.grants[agent].scopes).join(' '),
        headers: headers }
        : { headers: headers },
      subjectToken: at.gate ? await s.signIn(s.grants[agent].person)
        : undefined });
    log.debug('Leaving send(). ' + r.json.status);
    return r.json;
  };
  const url = at.url || JSON.parse((await send('GET', at.card)).text)
    .supportedInterfaces[0].url;
  const r = await send('POST', url, { jsonrpc: '2.0', id: '1',
    method: 'SendMessage', params: { message: { messageId: '1',
      role: 'ROLE_USER', parts: [{ text: 'Hello.' }] } } });
  const row = (await s.reached('peer:' + name))[before] || null;
  log.debug('Leaving stranger(). ' + !!row);
  return { answer: r, row: row };
}

async function passesOn(s) {
  log.debug('Entering passesOn().');
  const name = Object.keys(s.peers)[0];
  assert.ok(name, 'a scenario that needs a2aChecks has a peer');
  const got = await stranger(s, name);
  assert.ok(got.row && !got.row.ok && got.row.why, 'the gateway stopped it: ' +
    JSON.stringify(got.answer).slice(0, 400));
  log.debug('Leaving passesOn().');
  return 'A message for ' + name + ' with no token of the realm\'s in it was ' +
    'passed on, and ' + name + ' refused it (' + got.row.why + ').';
}

// The agent has a good token of its own, and the product lets nobody in who is
// not a person it can name.
async function knowsNoAgent(s) {
  log.debug('Entering knowsNoAgent().');
  const agent = Object.keys(s.grants)[0];
  const service = services(s)[0];
  const said = await s.ask(agent, { self: true, services: [service.name],
    message: worlds.trying(service.tools[0].name) });
  const own = s.tokenFor(said, service.name);
  assert.ok(own, JSON.stringify(said).slice(0, 1500));
  assert.strictEqual(own.sub, s.agents[agent].urn, JSON.stringify(own));
  assert.strictEqual(own.username, undefined, JSON.stringify(own));
  const listed = said.steps.filter(function (one) {
    return one.step === 'tools';
  })[0] || {};
  assert.strictEqual(listed.status, HttpStatus.UNAUTHORIZED,
                     JSON.stringify(said).slice(0, 1500));
  assert.deepStrictEqual(await s.reached(service.party), []);
  log.debug('Leaving knowsNoAgent().');
  return 'The agent worked with nobody present and had a token of its own ' +
    'for the gateway. The gateway takes a person\'s address from a token, ' +
    'this one is about no person, and it answered 401.';
}

// A token bound to a key, with no proof of the key, and the call goes
// through. `world.keyed` is the task a scenario did with a good one.
async function anybodyHolds(s) {
  log.debug('Entering anybodyHolds().');
  assert.ok(s.world.keyed, 'a scenario that asks for checksKey says in ' +
    'world.keyed how a token bound to a key is used');
  const said = await s.ask(s.world.keyed.agent, Object.assign({},
    s.world.keyed.asked, { proof: 'none' }));
  const own = s.tokenFor(said);
  assert.ok(own && own.cnf && own.cnf.jkt, 'the token is bound to no key: ' +
    JSON.stringify(own));
  const rows = (await s.reached()).filter(function (row) {
    return row.tool && row.ok;
  });
  assert.ok(rows.length, 'the token was refused without its proof: ' +
    JSON.stringify(said.steps).slice(0, 600));
  log.debug('Leaving anybodyHolds().');
  return 'A token bound to the agent\'s key was sent without a proof of the ' +
    'key, as somebody would who had copied it, and the call went through to ' +
    rows[0].party + '.';
}

// The words of a class an agent may not run alone.
const ASKS = /^(.+)=consequential$/;

// A tool that was granted, whose operation needs a person's approval, called
// with everything the person would have to be shown.
async function neverWaits(s) {
  log.debug('Entering neverWaits().');
  const agent = Object.keys(s.grants)[0];
  const given = s.grants[agent];
  const operations = (s.spec.classes || []).map(function (one) {
    return (ASKS.exec(one) || [])[1];
  }).filter(function (one) {
    return one && given.operations.indexOf(one) >= 0;
  });
  const service = services(s).filter(function (one) {
    return one.tools.some(function (tool) {
      return operations.indexOf(tool.operation) >= 0;
    });
  })[0];
  assert.ok(service, 'a scenario that needs approves has a tool that was ' +
    'granted, of a class consequential');
  const tool = service.tools.filter(function (one) {
    return operations.indexOf(one.operation) >= 0;
  })[0];
  const said = await s.ask(agent, { person: given.person,
    message: worlds.trying(tool.name), services: [service.name],
    meta: s.transaction(tool.name, 'proof-' + s.stamp,
                        { details: { reason: 'proof' } }) });
  await s.stopped(said, tool.name, 'the call was refused');
  await s.nothingWaits(given.person, 'and nobody was asked');
  log.debug('Leaving neverWaits().');
  return 'The agent called ' + tool.name + ', which needs an approval, and ' +
    'said what ' + given.person + ' would have to be shown. The call was ' +
    'refused, and ' + given.person + ' was asked nothing.';
}

// Whose streams the realm has. A gateway that heard anything has one.
async function hearsNothing(s) {
  log.debug('Entering hearsNothing().');
  const r = await kit.call('GET', s.base + '/admin-api/ssf');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  assert.ok(Array.isArray(r.json.streams), r.text.slice(0, 300));
  const host = new URL(gateways.gatewayUrl(s.gateway.name)).host;
  const text = JSON.stringify(r.json.streams);
  const named = [s.gatewayClient, host];
  named.forEach(function (one) {
    assert.strictEqual(text.indexOf(one), -1, one + ' has a stream: ' +
                       text.slice(0, 600));
  });
  log.debug('Leaving hearsNothing().');
  return 'The gateway is set up and working, and the realm has no Shared ' +
    'Signals stream of its. Nothing tells it that an agent has to stop, so ' +
    'each use has to be asked about.';
}

// What the realm issued the gateway, once an agent reached every back end.
async function noOther(s) {
  log.debug('Entering noOther().');
  const r = await kit.call('GET', s.base + '/admin-api/agent-sessions');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  const sessions = r.json.sessions || [];
  // The agent a session is of, by its name in the world.
  const whose = function (one) {
    const id = String(one.agentId || '').replace('urn:uuid:', '');
    return Object.keys(s.agents).filter(function (name) {
      return id && String(s.agents[name].urn || '').indexOf(id) >= 0;
    })[0] || '';
  };
  const own = sessions.filter(function (one) {
    return whose(one) === 'gateway';
  });
  // A gateway that is only an application (rcbj, 2026-12-28) has no agent
  // session at all; one also registered as an agent (the agent form) has
  // the sessions its exchanges opened.
  if (s.agents.gateway.standsIn) {
    assert.strictEqual(own.length, 0, 'an application has an agent ' +
      'session: ' + JSON.stringify(own).slice(0, 300));
  } else {
    assert.ok(own.length, 'the gateway has no session: ' +
      r.text.slice(0, 300));
  }
  // Whatever a back end takes was asked for by a bridge behind the gateway,
  // never by the gateway itself.
  Object.keys(s.backends).forEach(function (name) {
    const held = sessions.filter(function (one) {
      return JSON.stringify(one).indexOf(s.backends[name].audience) >= 0;
    });
    held.forEach(function (one) {
      assert.ok(['', 'gateway'].indexOf(whose(one)) < 0,
                'a session for ' + name + ' is not a bridge\'s: ' +
                JSON.stringify(one).slice(0, 300));
    });
  });
  log.debug('Leaving noOther().');
  return s.agents.gateway.standsIn
    ? 'The gateway asked the realm for nothing a back end takes, and has ' +
      'no session of its own: it is an application. The bridges behind it ' +
      'each got a token of the realm\'s and asked for the rest.'
    : 'The gateway asked the realm for nothing a back end takes: its ' +
      'sessions are for the bridges behind it, each of which got a token ' +
      'of the realm\'s and asked for the rest.';
}

async function modelGoesOn(s) {
  log.debug('Entering modelGoesOn().');
  assert.ok(s.afterwards, 'no agent was stopped at work before this proof');
  const steps = s.afterwards.said.steps.filter(function (one) {
    return one.step === 'model';
  });
  assert.ok(steps[steps.length - 1].ok && s.afterwards.model.some(
    function (row) {
      return row.ok;
    }), 'the model was not reached: ' +
      JSON.stringify(steps).slice(0, 500));
  log.debug('Leaving modelGoesOn().');
  return 'The agent was stopped, and the gateway still let it ask the ' +
    'model, with what it was given before. The tool was refused. A token ' +
    'is good at the model until it expires.';
}

const CAEP = 'https://schemas.openid.net/secevent/caep/event-type/';
const RISC = 'https://schemas.openid.net/secevent/risc/event-type/';
const OWN = 'urn:iya:sts:secevent:event-type:';

/**
 * The gateway's stream at the realm, pushed to the companion. The gateway
 * makes it as its own client, which holds its key: a gateway is an
 * application (rcbj, 2026-12-28), and the address a delegation is for is
 * its application's, so the realm tells that application's stream.
 *
 * @param {object} s - the scenario's side of the world
 * @returns {Promise<string>} the stream's id
 */
async function subscribe(s) {
  log.debug('Entering subscribe().');
  assert.ok(s.front.caFile, testCa.skipReason());
  const wanted = 'ssf.read ssf.manage';
  const own = s.world.gatewayClient;
  for (const one of wanted.split(' ').map(function (scope) {
    return { attribute: 'oauthAllowedScope', value: scope };
  }).concat({ attribute: 'oauthGrantType', value: 'client_credentials' })) {
    await kit.admin(s.base, '/applications/add',
                    Object.assign({ application: own }, one));
  }
  await ssfRoles.mapApplication(function (url, body) {
    return kit.call('POST', url, body);
  }, s.base + '/admin-api', own, wanted);
  const authorization = 'Bearer ' + secret();
  s.secrets['the realm\'s word to the gateway'] = authorization;
  const made = await s.at('/_subscribe', { scope: wanted, stream: {
    delivery: { method: 'urn:ietf:rfc:8935', endpoint_url:
      s.front.at(s.lab + '/signals'), authorization_header: authorization },
    events_requested: [CAEP + 'session-revoked', RISC + 'account-disabled',
      OWN + 'agent-status-changed', OWN + 'agent-delegation-changed',
      OWN + 'agent-hold-changed', OWN + 'agent-runtime-compromised'] } });
  assert.strictEqual(made.status, HttpStatus.OK, made.text.slice(0, 400));
  assert.strictEqual(made.json.status, HttpStatus.CREATED,
                     made.text.slice(0, 400));
  log.debug('Leaving subscribe().');
  return made.json.stream.stream_id;
}

const NOTHING = async function () {
  log.debug('Entering NOTHING().');
  log.debug('Leaving NOTHING().');
};

// ---------------------------------------------------------------------------
// The lab's own, in the companion.
// ---------------------------------------------------------------------------
const lab = {
  name: 'lab', tag: 'lab', title: 'the lab\'s own gateway',
  inCompanion: true,
  // It asks for every scope of a service, whatever tool is called, as the
  // others do (`companion/agent_gateway.js`, `exchangeFor()`).
  limits: ['It is this repository\'s own, written to do every step.'],
  here: function () {
    log.debug('Entering here().');
    log.debug('Leaving here().');
    return !!process.env.STS_COMPANION_URL;
  },
  setUp: NOTHING,
  connect: NOTHING,
  close: NOTHING,
  subscribe: subscribe,
  version: async function () {
    log.debug('Entering version().');
    log.debug('Leaving version().');
    return 'as built from this tree';
  },
  place: function (w) {
    log.debug('Entering place().');
    log.debug('Leaving place().');
    return { url: w.lab + '/mcp' };
  },
  toolName: function (service, tool) {
    log.debug('Entering toolName().');
    log.debug('Leaving toolName().');
    return service.name + '-' + tool;
  },
  modelPlace: function (w) {
    log.debug('Entering modelPlace().');
    log.debug('Leaving modelPlace().');
    return { url: w.lab + '/ai/v1' };
  },
  peerPlace: function (w, peer) {
    log.debug('Entering peerPlace().');
    log.debug('Leaving peerPlace().');
    return { card: w.lab + '/a2a/' + peer.name +
      '/.well-known/agent-card.json' };
  },
  proofs: { asksOtherwise: noOther }
};

// ---------------------------------------------------------------------------
// agentgateway
// ---------------------------------------------------------------------------
const AGW = 'agentgateway';

// EXTERNAL AUTHORIZATION CANNOT SHORTEN A LIST. Where the agent must not see
// what it may not call (`shortens` of a world), the list alone is asked about
// by AuthZEN, every tool in one request, and each tool is shown by its own
// answer. The calls stay with external authorization.
function shortenedList(w, at, enforcement) {
  log.debug('Entering shortenedList().');
  const literal = JSON.stringify;
  const listing = 'mcp.methodName == "tools/list"';
  const tools = [].concat.apply([], services(w).map(function (service) {
    return service.tools;
  }));
  const seen = {};
  tools.forEach(function (tool, i) {
    seen['t' + i] = 'json(response.body).evaluations[' + i + '].decision';
  });
  // A person's agent is the actor of its token. One that works for nobody
  // but its sponsor is the subject.
  const body = '{"subject": {"type": "agent", "id": ' +
    'has(jwt.act) ? jwt.act.sub : jwt.sub}, "action": {"name": "list"}, ' +
    '"context": {"application": ' + literal(w.gatewayApp) +
    ', "sts_agent": {"session": jwt.sessionId, ' +
    '"delegation": jwt.relationshipId}}, "evaluations": [' +
    tools.map(function (tool) {
      return '{"resource": {"type": "tool", "id": ' +
        literal(w.resource(tool.name)) + '}}';
    }).join(', ') + ']}';
  log.debug('Leaving shortenedList(). ' + tools.length);
  return {
    asks: { condition: listing, host: at.host, policies: enforcement,
      protocol: { http: {
        path: '"' + at.pathname + '/access/v1/evaluations"',
        addRequestHeaders: { 'content-type': '"application/json"',
                             ':method': '"POST"' },
        body: body, metadata: seen } } },
    rules: ['mcp.methodName != "tools/list"'].concat(tools.map(
      function (tool, i) {
        return listing + ' && mcp.tool.name == ' + literal(tool.name) +
          ' && extauthz.t' + i + ' == true';
      })) };
}

// What a configuration of it says for this world. YAML has JSON in it.
function agentgatewayConfiguration(w) {
  log.debug('Entering agentgatewayConfiguration().');
  const at = new URL(w.base);
  const jwt = function (audience) {
    log.debug('Entering jwt().');
    log.debug('Leaving jwt().');
    // Where the world's resources are a Resource Authorization Server's,
    // the assistant's token for the gateway is that server's: issued when
    // the identity assertion is redeemed there.
    const issuer = w.spec.exchangesAt ? w.base + '/' + w.spec.exchangesAt
      : w.metadata.issuer;
    return { mode: 'strict', issuer: issuer, audiences: [audience],
      jwks: { url: w.spec.exchangesAt ? issuer + '/oauth2/jwks'
        : w.metadata.jwks_uri } };
  };
  // A token bound to a key comes as `Authorization: DPoP`, and
  // agentgateway looks for `Bearer` alone.
  const either = { expression: 'request.headers["authorization"]' +
    '.regexReplace("(?i)^(bearer|dpop) +", "")' };
  const enforcement = { backendTLS: { root: '/gateway/ca.pem',
    cert: '/gateway/pep.crt', key: '/gateway/pep.key' } };
  // Iya-STS decides about every request, and without its answer none goes
  // through.
  const extAuthz = { host: at.host, policies: enforcement,
    protocol: { grpc: {} }, failureMode: 'deny',
    includeRequestBody: { maxRequestBytes: 65536, packAsBytes: true } };
  const list = w.spec.shortens ? shortenedList(w, at, enforcement) : null;
  const peers = Object.keys(w.peers).map(function (name) {
    return w.peers[name];
  });
  const configuration = {
    gateways: { default: { port: 3000 }, agents: { port: 3001 },
                models: { port: 4000 } },
    mcp: { gateways: 'default', statefulMode: 'stateless',
      prefixMode: 'never', failureMode: 'failClosed',
      policies: {
        // The token stays on the request, since external authorization
        // reads it there. It may be one that is bound to a key, which is
        // sent under another word: Iya-STS then asks for the key's proof.
        jwtAuth: Object.assign(jwt(w.audience), { preserveToken: true,
          location: either }),
        extAuthz: list ? { conditional: [list.asks, extAuthz] } : extAuthz,
        ...(list ? { mcpAuthorization: { rules: list.rules } } : {}) },
      endpoints: services(w).map(function (service) {
        return { path: '/' + service.name + '/mcp', targets: [{
          name: service.name, mcp: { host: service.url }, policies: {
            backendAuth: { oauthTokenExchange: { host: at.host,
              // A world whose services are mapped to a Resource
              // Authorization Server names it, and the gateway exchanges
              // there, as the tutorial video does.
              path: at.pathname + (w.spec.exchangesAt
                ? '/' + w.spec.exchangesAt : '') + '/oauth2/token',
              policies: { backendTLS: { root: '/gateway/ca.pem' } },
              subjectToken: { source: {
                expression: 'jwt.rawToken.unredacted()' } },
              clientAuth: { method: 'clientSecretPost',
                clientId: w.gatewayClient,
                clientSecret: { file: '/gateway/client-secret' } },
              audiences: [service.audience],
              scopes: scopesOf(w, service),
              cache: { maxEntries: 0 } } } } }] };
      }) } };
  if (w.model) {
    configuration.llm = { gateways: 'models',
      policies: { jwtAuth: Object.assign(jwt(w.audience),
        { location: either }) },
      models: [{ name: w.model.name, provider: { custom: {
        formats: [{ type: 'completions' }] } }, params: {
        baseUrl: w.lab + '/model/v1', model: w.model.name,
        apiKey: { file: '/gateway/model-key' } } }] };
  }
  const companion = new URL(w.companion);
  // The first answers with this world's name, which is how the kit knows that
  // the file it wrote is the one being read.
  configuration.routes = [{ name: 'configured', gateways: 'agents',
    matches: [{ path: { exact: '/' + w.id } }], policies: {
      directResponse: { status: HttpStatus.OK,
                        bodyExpression: JSON.stringify(w.id) } } }].concat(
    peers.map(function (peer) {
      return { name: peer.name, gateways: 'agents',
        matches: [{ path: { pathPrefix: '/' + peer.name } }],
        policies: { a2a: {},
          urlRewrite: { path: { prefix: new URL(w.lab).pathname +
            '/peers/' + peer.name } },
          // The card is for anybody. A message needs a token for this peer.
          jwtAuth: Object.assign(jwt(peer.audience), { mode: 'optional' }),
          authorization: { rules: [{ require: 'request.method == "GET" || ' +
            'has(jwt.sub)' }] }, backendAuth: { passthrough: {} } },
        backends: [{ host: companion.host }] };
    }));
  log.debug('Leaving agentgatewayConfiguration().');
  return configuration;
}

const agentgateway = {
  name: AGW, tag: 'ag', title: 'agentgateway',
  asksByEnvoy: true,
  // It refuses a JWK Set whole for one key of a type it does not know, so
  // the realm signs with, and publishes keys for, what it does know.
  overrides: { 'keys.signingAlgorithms': 'RS256,ES384',
               'authzen.extAuthz': true },
  limits: ['It takes no JWK Set with a key type it does not know in it, so ' +
    'the realm signs with RS256 and ES384 alone.',
    'By external authorization alone its list of tools shows each one, ' +
    'also what the agent may not call. The call is refused.'],
  here: function () {
    log.debug('Entering here().');
    log.debug('Leaving here().');
    return !!gateways.gatewayUrl(AGW);
  },
  at: function (port) {
    log.debug('Entering at().');
    const url = new URL(gateways.gatewayUrl(AGW));
    url.port = String(port);
    log.debug('Leaving at().');
    return url.origin;
  },
  /** Writes its configuration, `change` having changed it first. */
  configure: function (w, change) {
    log.debug('Entering configure().');
    const configuration = agentgatewayConfiguration(w);
    if (change) {
      change(configuration);
    }
    gateways.place(AGW, 'config.yaml', JSON.stringify(configuration, null,
                                                      2));
    log.debug('Leaving configure().');
  },
  setUp: async function (w) {
    log.debug('Entering setUp().');
    gateways.place(AGW, 'ca.pem', await serviceTrust.serviceRoot(w.root));
    gateways.place(AGW, 'pep.crt', w.asker.certPem);
    gateways.place(AGW, 'pep.key', w.asker.keyPem);
    gateways.place(AGW, 'client-secret', w.secretOf(w.gatewayClient));
    if (w.model) {
      gateways.place(AGW, 'model-key', w.model.key);
    }
    agentgateway.configure(w);
    await gateways.until('agentgateway answers with its configuration', 90,
      async function () {
        const r = await kit.call('GET', agentgateway.at(3001) + '/' + w.id);
        return r.status === HttpStatus.OK && r.text === w.id;
      });
    log.debug('Leaving setUp().');
  },
  connect: NOTHING,
  close: NOTHING,
  version: async function () {
    log.debug('Entering version().');
    log.debug('Leaving version().');
    return gateways.version(AGW);
  },
  place: function (w, service) {
    log.debug('Entering place().');
    log.debug('Leaving place().');
    return { url: gateways.gatewayUrl(AGW) + '/' + service.name + '/mcp' };
  },
  toolName: function (service, tool) {
    log.debug('Entering toolName().');
    log.debug('Leaving toolName().');
    return tool;
  },
  modelPlace: function () {
    log.debug('Entering modelPlace().');
    log.debug('Leaving modelPlace().');
    return { url: agentgateway.at(4000) + '/v1' };
  },
  peerPlace: function (w, peer) {
    log.debug('Entering peerPlace().');
    log.debug('Leaving peerPlace().');
    return { card: agentgateway.at(3001) + '/' + peer.name +
      '/.well-known/agent-card.json' };
  },
  proofs: { approves: neverWaits,
    hearsSignals: hearsNothing,
    rereadsAtModel: modelGoesOn, asksOtherwise: noOther }
};

// ---------------------------------------------------------------------------
// ContextForge
// ---------------------------------------------------------------------------
const CF = 'contextforge';
const CF_ADMIN = 'admin@example.com';

const CF_HEADER = 'X-Gateway-Authorization';
// The role the realm's provider gives every person (its `default_role`).
const CF_ROLE = 'agent-caller';

const contextforge = {
  name: CF, tag: 'cf', title: 'ContextForge',
  // It knows a person by an address, which it takes from `username`. Consent
  // is off in this realm.
  addressed: true,
  overrides: { 'oauth2.consentRequired': false },
  // Where it looks for its caller's token. Not `Authorization`, which it then
  // leaves for the agent behind it. What it exchanges for a tool it takes
  // from `Authorization` all the same, so a caller there sends it in both.
  gateHeader: CF_HEADER,
  header: ['Authorization', CF_HEADER],
  limits: ['It keeps an exchanged token until it expires, so a service has ' +
    'to ask the realm whether the token still stands.',
  'It asks nobody whether a tool may be called; the service asks AuthZEN.'],
  here: function () {
    log.debug('Entering here().');
    log.debug('Leaving here().');
    return !!gateways.gatewayUrl(CF);
  },
  setUp: async function (w) {
    log.debug('Entering setUp().');
    const root = await serviceTrust.serviceRoot(w.root);
    const state = w.product = { password: secret(), gateways: {}, known: {},
                                met: {} };
    const inside = [];
    for (const name of [hostOf(w.root), hostOf(w.companion)]) {
      inside.push((await dns.promises.lookup(name, { family: 4 })).address +
                  '/32');
    }
    gateways.place(CF, 'ca.pem', root);
    gateways.start(CF, { HOST: '0.0.0.0', SSL_CERT_FILE: '/gateway/ca.pem',
      DATABASE_URL: 'sqlite:////tmp/mcp.db', GATEWAY_STATE: '/tmp',
      JWT_SECRET_KEY: secret(), AUTH_ENCRYPTION_SECRET: secret(),
      BASIC_AUTH_PASSWORD: secret(), DEFAULT_USER_PASSWORD: secret(),
      PLATFORM_ADMIN_EMAIL: CF_ADMIN,
      PLATFORM_ADMIN_PASSWORD: state.password,
      MCP_REQUIRE_AUTH: 'true', SSO_ENABLED: 'true',
      SSO_API_TOKEN_AUTH_ENABLED: 'true', LLMCHAT_ENABLED: 'true',
      MCPGATEWAY_A2A_ENABLED: 'true', AUTH_HEADER_NAME: CF_HEADER,
      ENABLE_HEADER_PASSTHROUGH: 'true',
      ENABLE_SENSITIVE_HEADER_PASSTHROUGH: 'true',
      SSRF_ALLOWED_NETWORKS: JSON.stringify(inside),
      // Where it shares the realm's network namespace (the hands-on
      // tutorial, tests/agent-gateways/contextforge-demo.sh), the realm and
      // the companion are on its own loopback, and nothing else is.
      SSRF_ALLOW_LOCALHOST: inside.some(function (one) {
        return /^127\./.test(one);
      }) ? 'true' : 'false',
      // One process: its default is 16, and they would share one SQLite
      // file, where a request can wait for a lock until it times out. And
      // each keeps its own list of the providers trusted for API tokens for
      // a minute, which only the one that made the realm's provider forgets
      // then (`sts_agent_gateway_contextforge.js`).
      GUNICORN_WORKERS: '1',
      // A call a person approves names its transaction in `_meta`
      // (`authorization_details`, a list of objects with one of their own):
      // four levels, where ContextForge passes two by default.
      META_MAX_DEPTH: '4' });
    let admin = '';
    Object.assign(state, manager(CF, function () {
      return { [CF_HEADER]: 'Bearer ' + admin };
    }));
    admin = await gateways.until('contextforge lets its administrator in',
      240, async function () {
        return (await state.manage('POST', '/auth/email/login',
          { email: CF_ADMIN, password: state.password }, {}))
          .json.access_token;
      });
    w.secrets['the gateway administrator\'s password'] = state.password;
    // Its own sign-in page wants a secret; nobody signs in to it here.
    const client = { client_id: w.gatewayClient,
                     client_secret: w.secretOf(w.gatewayClient) };
    // How it says who it is when it exchanges: its secret, or, in a realm
    // that asks every client for a public key (`w.strict`), a key of its
    // own, the public half of which the realm holds.
    state.client = !w.strict ? Object.assign({
      token_endpoint_auth_method: 'client_secret_post' }, client) : {
      client_id: w.gatewayClient,
      token_endpoint_auth_method: 'private_key_jwt',
      token_endpoint_auth_signing_alg: 'ES384',
      private_key: String(w.keyFor(w.gatewayClient).privateKey.export({
        format: 'pem', type: 'pkcs8' })),
      private_key_jwt_kid: w.keyFor(w.gatewayClient).jwk.kid };
    // The one role a person of the realm gets, made once. The provider names
    // it as its default, so a person ContextForge never saw has it from
    // their first call (`provider_metadata.default_role`), and nobody grants
    // it per person. It is what filling the catalog, calling a tool and
    // asking a model ask for.
    await state.managed('POST', '/rbac/roles', { name: CF_ROLE,
      description: 'Calls tools for a person', scope: 'global',
      permissions: ['gateways.read', 'gateways.update', 'servers.read',
        'servers.use', 'tools.read', 'tools.execute', 'llm.read',
        'llm.invoke', 'a2a.read', 'a2a.invoke'] });
    // Where the world's resources are a Resource Authorization Server's
    // (`exchangesAt`), the assistant's token for ContextForge is that
    // server's, issued when the identity assertion is redeemed there, and
    // ContextForge exchanges there for the service's: it trusts that issuer
    // for its callers, and its gateways name that token endpoint, as
    // agentgateway's configuration does.
    const ras = w.spec.exchangesAt ? w.base + '/' + w.spec.exchangesAt : '';
    const at = ras ? { issuer: ras, jwks_uri: ras + '/oauth2/jwks',
      token_endpoint: ras + '/oauth2/token' } : w.metadata;
    await state.managed('POST', '/auth/sso/admin/providers', Object.assign({
      id: 'realm', name: 'realm', display_name: 'The realm',
      provider_type: 'oidc',
      authorization_url: w.metadata.authorization_endpoint,
      token_url: at.token_endpoint,
      userinfo_url: w.metadata.userinfo_endpoint, issuer: at.issuer,
      jwks_uri: at.jwks_uri, ca_certificate: root,
      auto_create_users: true, trusted_for_api_auth: true,
      api_audience: w.audience,
      provider_metadata: { email_claim: 'username', default_role: CF_ROLE } },
    client));
    for (const service of services(w)) {
      // That server governs the payroll service alone
      // (`agent_e2e_payroll_as.js` maps it, and nothing else, there), so a
      // gateway for another service exchanges at the realm's: its catalog
      // is filled with an exchange, which that server would refuse for an
      // audience it does not govern.
      const where = ras && service.name === 'payroll' ? at.token_endpoint
        : w.metadata.token_endpoint;
      // In the agent form ContextForge says who it is in each exchange: it
      // first asks the same token endpoint for a token about itself, with
      // client credentials, and sends it as the actor token (RFC 8693
      // section 2.1). The realm reads that token's subject as ContextForge's
      // agent, and names it in the new token's `act`. It could exchange
      // without one, as the application form does, and the agent its client
      // is bound to would still be found; the actor token makes the request
      // say so itself, which is what the audit trail records.
      const actor = w.gatewayForm === 'agent'
        ? { actor_token_source: 'client_credentials' } : {};
      state.gateways[service.name] = (await state.managed('POST', '/gateways',
        { name: service.name, url: service.url, transport: 'STREAMABLEHTTP',
          visibility: 'public', auth_type: 'oauth',
          oauth_config: Object.assign({ grant_type: 'token-exchange',
            token_url: where,
            target_audience: service.audience,
            scopes: scopesOf(w, service),
            subject_token_type:
              'urn:ietf:params:oauth:token-type:access_token' }, actor,
          state.client) })).id;
    }
    state.peers = {};
    for (const name of Object.keys(w.peers)) {
      state.peers[name] = (await state.managed('POST', '/a2a', { agent: {
        name: name, endpoint_url: w.lab + '/peers/' + name,
        agent_type: 'jsonrpc', protocol_version: '1.0',
        passthrough_headers: ['Authorization'] },
      visibility: 'public' })).id;
    }
    if (w.model) {
      const provider = await state.managed('POST', '/llm/providers', {
        name: 'provider', provider_type: 'openai_compatible',
        api_base: w.lab + '/model/v1', api_key: w.model.key });
      await state.managed('POST', '/llm/models', { provider_id: provider.id,
        model_id: w.model.name, model_name: w.model.name,
        model_alias: w.model.name, supports_function_calling: true });
    }
    log.debug('Leaving setUp().');
  },
  // A person is made on their agent's first call, with the provider's default
  // role. Then the agent fills the catalog, with a token exchanged for it
  // from the person's token of the kind its tasks show.
  connect: async function (w, who, agent, given) {
    log.debug('Entering connect(). ' + who);
    const state = w.product;
    // Only the services the person delegated: an exchange for another is
    // refused (STS-AGENT-0106, nothing of the delegation is for it), so its
    // catalog cannot be filled for her, and is not asked to be.
    const audiences = (w.grants[agent] || {}).audiences;
    const names = given.filter(function (name) {
      return !audiences || audiences.indexOf(w.services[name].audience) >= 0;
    });
    const wanted = w.permissions(w.audience, (w.grants[agent] || {}).scopes ||
      w.scopes);
    const said = {};
    const refresh = async function (name) {
      log.debug('Entering refresh(). ' + name);
      const r = await w.at('/agents/' + agent + '/call', {
        url: gateways.gatewayUrl(CF) + '/gateways/' + state.gateways[name] +
          '/tools/refresh',
        access: { audience: w.audience, scope: wanted.join(' '),
                  header: contextforge.header, scheme: 'Bearer',
                  subjectTokenType: w.subjectTokenType },
        subjectToken: await w.subjectOf(who) });
      log.debug('Leaving refresh(). ' + r.json.status);
      return r.json;
    };
    if (names.every(function (name) {
      return (state.met[who] || []).indexOf(name) >= 0;
    })) {
      // It knows the person and the tools. Another delegation is the realm's
      // business and changes nothing here.
      log.debug('Leaving connect(). Known.');
      return;
    }
    for (const name of names) {
      const filled = said[name] = await refresh(name);
      assert.strictEqual(filled.status, HttpStatus.OK, 'the catalog of ' +
        name + ': ' + JSON.stringify(filled).slice(0, 500));
    }
    const tools = await state.managed('GET', '/tools');
    for (const name of names) {
      assert.ok(tools.some(function (one) {
        return (one.gatewayId || one.gateway_id) === state.gateways[name];
      }), 'the catalog of ' + name + ' is empty: ' + JSON.stringify(
        [tools, said[name], await w.arrived()]).slice(0, 3000));
      const ids = tools.filter(function (one) {
        return (one.gatewayId || one.gateway_id) === state.gateways[name];
      }).map(function (one) {
        return one.id;
      });
      // One virtual server for each service, for every caller: nothing in
      // ContextForge is made for one person. A later caller's catalog can
      // hold a tool the first one's did not, and the server then has it too.
      if (state.known[name]) {
        await state.managed('PUT', '/servers/' + state.known[name],
                            { associated_tools: ids });
      } else {
        state.known[name] = (await state.managed('POST', '/servers', {
          server: { name: name, associated_tools: ids },
          visibility: 'public' })).id;
      }
    }
    state.met[who] = (state.met[who] || []).concat(names);
    log.debug('Leaving connect().');
  },
  close: NOTHING,
  version: async function () {
    log.debug('Entering version().');
    log.debug('Leaving version().');
    return gateways.version(CF);
  },
  place: function (w, service) {
    log.debug('Entering place().');
    log.debug('Leaving place().');
    return { url: gateways.gatewayUrl(CF) + '/servers/' +
      w.product.known[service.name] + '/mcp/' };
  },
  toolName: function (service, tool) {
    log.debug('Entering toolName().');
    log.debug('Leaving toolName().');
    return service.name + '-' + tool;
  },
  peerPlace: function (w, peer) {
    log.debug('Entering peerPlace().');
    log.debug('Leaving peerPlace().');
    return { card: gateways.gatewayUrl(CF) + '/v1/a2a/' +
      w.product.peers[peer.name] + '/card',
    url: gateways.gatewayUrl(CF) + '/a2a/' + peer.name + '/jsonrpc',
    gate: true };
  },
  modelPlace: function () {
    log.debug('Entering modelPlace().');
    log.debug('Leaving modelPlace().');
    return { url: gateways.gatewayUrl(CF) + '/v1' };
  },
  proofs: { asksAuthzen: asksNobody, a2aChecks: passesOn,
    unattended: knowsNoAgent, approves: neverWaits,
    checksKey: anybodyHolds, hearsSignals: hearsNothing,
    rereadsAtModel: modelGoesOn, asksOtherwise: noOther }
};

// ---------------------------------------------------------------------------
// LiteLLM
// ---------------------------------------------------------------------------
const LL = 'litellm';
// The open-source image. Nothing here needs its enterprise licence.
// The 1.108.x LTS line (rcbj, 2026-12-30), pinned by digest where it is run:
// ghcr.io/berriai/litellm:v1.108.36@sha256:d99a87ebbfc0499cd8b19dadb06a2d98b3489eb107953a953e71035f7a14fc73
const LL_VERSION = 'v1.108.36';
// Its own server name for the one MCP server of a service, and the name of
// the guardrail that asks the realm (tests/agent-gateways/litellm_authzen.py).
const LL_GUARDRAIL = 'iya-authzen';

/**
 * Its config.yaml, as JSON, which is YAML too. One MCP server for each
 * service: the caller's token in `Authorization` is exchanged at the realm
 * (RFC 8693) for one addressed to that service alone, with the gateway's
 * client. The guardrail is on by default, on `pre_mcp_call`, so every
 * `tools/call` is asked about before the exchange. Its model is the lab's,
 * with the provider's key.
 *
 * @param {object} w - the world
 * @returns {object} the configuration
 */
function litellmConfiguration(w) {
  log.debug('Entering litellmConfiguration().');
  const servers = {};
  for (const service of services(w)) {
    servers[service.name] = { url: service.url, transport: 'http',
      auth_type: 'oauth2_token_exchange',
      token_exchange_endpoint: w.metadata.token_endpoint,
      client_id: w.gatewayClient,
      client_secret: 'os.environ/IYA_GATEWAY_CLIENT_SECRET',
      token_endpoint_auth_method: 'client_secret_post',
      audience: service.audience, scopes: scopesOf(w, service),
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      // Every key of the gateway's may reach it: nobody is configured one
      // by one. Whether a person's agent may call a tool is the realm's.
      allow_all_keys: true };
  }
  const out = {
    model_list: w.model ? [{ model_name: w.model.name, litellm_params: {
      model: 'openai/' + w.model.name, api_base: w.lab + '/model/v1',
      api_key: 'os.environ/IYA_MODEL_KEY' } }] : [],
    general_settings: { master_key: 'os.environ/LITELLM_MASTER_KEY',
      database_url: 'os.environ/DATABASE_URL' },
    mcp_servers: servers,
    guardrails: [{ guardrail_name: LL_GUARDRAIL, litellm_params: {
      guardrail: 'litellm_authzen.IyaAuthzen', mode: 'pre_mcp_call',
      default_on: true } }] };
  log.debug('Leaving litellmConfiguration().');
  return out;
}

// What AuthZEN is asked for each tool, by `<server>/<tool>` as LiteLLM names
// them to its guardrail: the resource and the operation the realm knows.
function litellmTools(w) {
  log.debug('Entering litellmTools().');
  const out = {};
  for (const service of services(w)) {
    for (const tool of service.tools) {
      out[service.name + '/' + tool.name] = { resource:
        w.resource(tool.name), action: tool.operation };
    }
  }
  log.debug('Leaving litellmTools().');
  return out;
}

// A model is let in at by the gateway's own key, and a token of the realm's
// alone gets nothing there.
async function modelWantsKey(s) {
  log.debug('Entering modelWantsKey().');
  const agent = Object.keys(s.grants)[0];
  const at = s.gateway.modelPlace(s);
  const token = await s.signIn(s.grants[agent].person);
  const r = await kit.call('POST', at.url + '/chat/completions', {
    model: s.model.name, messages: [{ role: 'user', content: 'Hello.' }] },
  { Authorization: 'Bearer ' + token });
  assert.strictEqual(r.status, HttpStatus.UNAUTHORIZED,
                     r.status + ' ' + r.text.slice(0, 400));
  log.debug('Leaving modelWantsKey().');
  return 'A token of the realm\'s, with no key of the gateway\'s, was ' +
    'answered 401 at the model. Its model is reached with a key the ' +
    'gateway issued.';
}

// Not tried with this product yet: a scenario that needs it fails here.
async function untried(s) {
  log.debug('Entering untried().');
  log.debug('Leaving untried().');
  assert.fail(s.gateway.title + ': this was not tried yet');
}

const litellm = {
  name: LL, tag: 'll', title: 'LiteLLM',
  // It asks the realm before each tool call, by AuthZEN over mutual TLS,
  // from a guardrail of its own (litellm_authzen.py).
  asksWithCertificate: true,
  // One application for the agent, one for this gateway and one for the
  // service provider (rcbj, 2026-12-31). The gateway's entry holds the
  // audience, the exchange credential and the certificate.
  threeApplications: true,
  // Its guardrail verifies a token with PyJWT, which knows these.
  overrides: { 'keys.signingAlgorithms': 'RS256,ES384' },
  limits: ['It is let in at by a key of its own, in x-litellm-api-key; the ' +
    'caller\'s token of the realm\'s is in Authorization, and is what it ' +
    'exchanges.',
  'Its catalog of tools is not asked about: a listing shows every tool, and ' +
    'a call the realm refuses stops at the gateway.'],
  here: function () {
    log.debug('Entering here().');
    log.debug('Leaving here().');
    return !!gateways.gatewayUrl(LL);
  },
  setUp: async function (w) {
    log.debug('Entering setUp().');
    const master = 'sk-' + crypto.randomBytes(24).toString('hex');
    const state = w.product = {};
    Object.assign(state, manager(LL, function () {
      return { Authorization: 'Bearer ' + master };
    }));
    gateways.place(LL, 'ca.pem', await serviceTrust.serviceRoot(w.root));
    gateways.place(LL, 'pep.crt', w.asker.certPem);
    gateways.place(LL, 'pep.key', w.asker.keyPem);
    gateways.place(LL, 'config.yaml', JSON.stringify(
      litellmConfiguration(w), null, 2));
    gateways.place(LL, 'litellm_authzen.py', fs.readFileSync(path.join(
      __dirname, '..', 'agent-gateways', 'litellm_authzen.py'), 'utf8'));
    gateways.start(LL, { LITELLM_MASTER_KEY: master,
      DATABASE_URL: process.env.LITELLM_DATABASE_URL,
      PYTHONPATH: '/gateway',
      IYA_GATEWAY_CLIENT_SECRET: w.secretOf(w.gatewayClient),
      IYA_MODEL_KEY: w.model ? w.model.key : 'none',
      SSL_CERT_FILE: '/gateway/ca.pem', SSL_VERIFY: '/gateway/ca.pem',
      IYA_AUTHZEN_URL: w.metadata.issuer + '/access/v1/evaluation',
      IYA_ISSUER: w.metadata.issuer, IYA_JWKS_URI: w.metadata.jwks_uri,
      IYA_AUDIENCE: w.audience, IYA_APPLICATION: w.gatewayClient,
      IYA_PEP_CERT: '/gateway/pep.crt', IYA_PEP_KEY: '/gateway/pep.key',
      IYA_CA: '/gateway/ca.pem',
      IYA_TOOLS: JSON.stringify(litellmTools(w)) });
    // ONE KEY, THE ASSISTANT APPLICATION'S, made once: no person is a user
    // of the gateway's. Made by the master key of this configuration, so the
    // answer is from the gateway started for it and not from the one before.
    state.key = await gateways.until('litellm makes the assistant\'s key',
      240, async function () {
        const r = await state.manage('POST', '/key/generate',
          { key_alias: 'assistant-' + w.stamp });
        return r.status === HttpStatus.OK ? r.json.key : '';
      });
    w.secrets['the gateway\'s master key'] = master;
    w.secrets['the gateway\'s key for the assistant'] = state.key;
    log.debug('Leaving setUp().');
  },
  connect: NOTHING,
  close: NOTHING,
  version: async function () {
    log.debug('Entering version().');
    log.debug('Leaving version().');
    return LL_VERSION;
  },
  place: function (w, service) {
    log.debug('Entering place().');
    log.debug('Leaving place().');
    return { url: gateways.gatewayUrl(LL) + '/' + service.name + '/mcp',
      headers: { 'x-litellm-api-key': 'Bearer ' + w.product.key } };
  },
  toolName: function (service, tool) {
    log.debug('Entering toolName().');
    log.debug('Leaving toolName().');
    return service.name + '-' + tool;
  },
  modelPlace: function (w) {
    log.debug('Entering modelPlace().');
    log.debug('Leaving modelPlace().');
    return { url: gateways.gatewayUrl(LL) + '/v1',
      headers: { Authorization: 'Bearer ' + w.product.key } };
  },
  proofs: { modelTakesToken: modelWantsKey, a2a: untried,
    a2aCarries: untried, a2aChecks: untried, unattended: untried,
    retrieves: readsNothing, approves: untried, checksKey: anybodyHolds,
    hearsSignals: hearsNothing, rereadsAtModel: modelGoesOn,
    asksOtherwise: noOther }
};

// What an adapter owes for a capability it has.
const PLACES = { model: 'modelPlace', a2a: 'peerPlace',
                 hearsSignals: 'subscribe' };

const ALL = [lab, agentgateway, contextforge, litellm];
ALL.forEach(function (one) {
  one.can = CAPABILITIES[one.name];
  Object.keys(WORDS).forEach(function (name) {
    // A cell that says no without a proof would be a claim.
    assert.strictEqual(typeof one.can[name], 'boolean');
    assert.ok(!one.can[name] || !PLACES[name] || one[PLACES[name]], one.name +
      ' has no ' + PLACES[name] + '()');
    assert.ok(one.can[name] || one.proofs[name], one.name + ' has no proof ' +
      'that it cannot: ' + name);
  });
});

module.exports = { CAPABILITIES: CAPABILITIES, WORDS: WORDS, all: ALL,
  stranger: stranger };
