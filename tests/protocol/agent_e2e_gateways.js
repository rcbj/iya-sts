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
// (docs/v1.3.x/agent-gateways.md), and each `false` has a PROOF: a function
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
const http = require('http');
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
                  approves: false,
                  checksKey: false, hearsSignals: false, rereadsAtModel: false,
                  asksOtherwise: false, keepsGrant: true },
  bifrost: { takesToken: false, exchanges: false, asksAuthzen: false,
             model: true, modelTakesToken: false, a2a: true,
             a2aCarries: true, a2aChecks: false, unattended: false,
             approves: false,
             checksKey: false, hearsSignals: false, rereadsAtModel: false,
             asksOtherwise: false, keepsGrant: false },
  obot: { takesToken: false, exchanges: false, asksAuthzen: false,
          model: true, modelTakesToken: false, a2a: false,
          a2aCarries: false, a2aChecks: false, unattended: false,
          approves: false,
          checksKey: false, hearsSignals: false, rereadsAtModel: false,
          asksOtherwise: false, keepsGrant: false }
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

// The person's own token, which the realm addressed to this gateway.
async function doorShut(s) {
  log.debug('Entering doorShut().');
  const who = Object.keys(s.people)[0];
  const token = await s.signIn(who, s.audience);
  const service = services(s)[0];
  const mcp = gateways.mcp(s.gateway.place(s, service).url,
                           { Authorization: 'Bearer ' + token });
  const opened = await mcp.open();
  const listed = opened.status === HttpStatus.OK ? await mcp.list()
    : { names: [] };
  assert.deepStrictEqual(listed.names, [], 'the realm\'s token opened it');
  log.debug('Leaving doorShut().');
  return 'A token the realm issued for this gateway was shown no tool. The ' +
    'gateway knows only a key it made itself.';
}

async function neverExchanged(s) {
  log.debug('Entering neverExchanged().');
  const r = await kit.call('GET', s.base + '/admin-api/agent-sessions');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  const named = (r.json.sessions || []).map(function (one) {
    return 'urn:uuid:' + one.agentId.replace(/^urn:uuid:/, '');
  });
  assert.ok(named.indexOf(s.agents.gateway.urn) >= 0, 'the gateway has no ' +
    'session: ' + r.text.slice(0, 300));
  Object.keys(s.agents).filter(function (name) {
    return name !== 'gateway' && s.agents[name].urn;
  }).forEach(function (name) {
    assert.strictEqual(named.indexOf(s.agents[name].urn), -1, name +
      ' has a session');
  });
  log.debug('Leaving neverExchanged().');
  return 'The realm has a session for the gateway and none for the agent ' +
    'behind it, so a service\'s token cannot name that agent.';
}

async function modelDoorShut(s) {
  log.debug('Entering modelDoorShut().');
  const at = s.gateway.modelPlace(s);
  const token = await s.signIn(Object.keys(s.people)[0], s.audience);
  const r = await kit.call('POST', at.url + '/chat/completions', {
    model: at.name || s.model.name,
    messages: [{ role: 'user', content: 'Hello' }] },
  { Authorization: 'Bearer ' + token });
  assert.ok(r.status === HttpStatus.UNAUTHORIZED ||
    r.status === HttpStatus.FORBIDDEN, 'the realm\'s token was answered ' +
    r.status + ' ' + r.text.slice(0, 300));
  log.debug('Leaving modelDoorShut().');
  return 'A token the realm issued for this gateway was refused where the ' +
    'model is (' + r.status + '). The gateway knows only a key it made ' +
    'itself.';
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

// The agent works with nobody present, and the service is called for whoever
// signed in to the gateway.
async function calledForSomebody(s) {
  log.debug('Entering calledForSomebody().');
  const agent = Object.keys(s.grants)[0];
  const who = s.grants[agent].person;
  const tool = s.serviceOf(outside(s).tool).tools.filter(function (one) {
    return s.grants[agent].operations.indexOf(one.operation) >= 0;
  })[0];
  const party = s.serviceOf(tool.name).party;
  await s.ask(agent, { self: true, message: worlds.trying(tool.name),
                       services: [party.replace('service:', '')] });
  const row = (await s.reached(party)).filter(function (one) {
    return one.tool === tool.name && one.ok;
  })[0];
  assert.ok(row, 'the call of ' + tool.name + ' did not get through');
  assert.strictEqual(row.claims.sub, s.people[who].sub,
                     JSON.stringify(row.claims));
  assert.notStrictEqual(row.claims.situation, 'agent-for-sponsor');
  log.debug('Leaving calledForSomebody().');
  return 'The agent worked with nobody present. The gateway called ' +
    tool.name + ' with the token ' + who + ' had signed in for, so the ' +
    'service saw ' + who + ' and not the agent.';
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

// Nothing in the product takes the message.
async function noPeer(s) {
  log.debug('Entering noPeer().');
  const base = gateways.gatewayUrl(s.gateway.name);
  const answers = [];
  for (const path of ['/.well-known/agent-card.json',
    '/a2a/any/.well-known/agent-card.json']) {
    const r = await kit.call('GET', base + path, undefined,
      s.gateway.place(s, services(s)[0]).headers);
    assert.ok(!(r.json || {}).supportedInterfaces, path + ' is a card: ' +
      r.text.slice(0, 300));
    answers.push(path + ' ' + r.status);
  }
  log.debug('Leaving noPeer().');
  return 'Its documentation names no agent-to-agent endpoint, and where one ' +
    'would be there is no agent card (' + answers.join(', ') + ').';
}

// Whose streams the realm has. A gateway that heard anything has one.
async function hearsNothing(s) {
  log.debug('Entering hearsNothing().');
  const r = await kit.call('GET', s.base + '/admin-api/ssf');
  assert.strictEqual(r.status, HttpStatus.OK, r.text.slice(0, 300));
  assert.ok(Array.isArray(r.json.streams), r.text.slice(0, 300));
  const host = new URL(gateways.gatewayUrl(s.gateway.name)).host;
  const text = JSON.stringify(r.json.streams);
  // The gateway's second application only where the scenario has one.
  const named = [s.gatewayClient, s.gatewayApi, host].filter(Boolean);
  named.forEach(function (one) {
    assert.strictEqual(text.indexOf(one), -1, one + ' has a stream: ' +
                       text.slice(0, 600));
  });
  log.debug('Leaving hearsNothing().');
  return 'The gateway is set up and working, and the realm has no Shared ' +
    'Signals stream of its. Nothing tells it that an agent has to stop, so ' +
    'each use has to be asked about.';
}

// What a task said that began after the agent was let go on.
function askedAgain(s) {
  log.debug('Entering askedAgain().');
  assert.ok(s.resumed, 'no agent was let go on before this proof');
  const call = s.resumed.said.steps.filter(function (one) {
    return one.step === 'call';
  })[0];
  assert.ok(call && !call.ok && /auth/i.test(call.error),
    'the gateway asked for no sign-in: ' +
    JSON.stringify(s.resumed.said.steps).slice(0, 900));
  assert.ok(s.resumed.rows.every(function (row) {
    return !row.ok;
  }), JSON.stringify(s.resumed.rows).slice(0, 600));
  log.debug('Leaving askedAgain().');
}

async function droppedGrant(s) {
  log.debug('Entering droppedGrant().');
  askedAgain(s);
  log.debug('Leaving droppedGrant().');
  return 'The agent was let go on, and the gateway had dropped what it held ' +
    'for the person. It asked for a new sign-in, and the agent could work ' +
    'once the person had signed in there again.';
}

// Bifrost keeps what the realm no longer takes, and counts it as good: its
// own tool for signing in says that there is nothing to do.
async function keptDead(s) {
  log.debug('Entering keptDead().');
  askedAgain(s);
  const held = await bifrost.held(s);
  assert.ok(held.length && held.every(function (row) {
    return row.status === 'active';
  }), 'the gateway knows that it was refused: ' +
    JSON.stringify(held).slice(0, 900));
  log.debug('Leaving keptDead().');
  return 'The agent was let go on, and the gateway went on with the token ' +
    'the realm had ended, which it still lists as active. It offers the ' +
    'person no sign-in by itself. Its administrator has to start one, and ' +
    'the agent could work once the person had signed in there again.';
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
    gateways.place(AGW, 'pep.crt', w.pep.certPem);
    gateways.place(AGW, 'pep.key', w.pep.keyPem);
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
      SSRF_ALLOWED_NETWORKS: JSON.stringify(inside) });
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
    const client = { client_id: w.gatewayClient,
                     client_secret: w.secretOf(w.gatewayClient) };
    await state.managed('POST', '/auth/sso/admin/providers', Object.assign({
      id: 'realm', name: 'realm', display_name: 'The realm',
      provider_type: 'oidc',
      authorization_url: w.metadata.authorization_endpoint,
      token_url: w.metadata.token_endpoint,
      userinfo_url: w.metadata.userinfo_endpoint, issuer: w.metadata.issuer,
      jwks_uri: w.metadata.jwks_uri, ca_certificate: root,
      auto_create_users: true, trusted_for_api_auth: true,
      api_audience: w.audience,
      provider_metadata: { email_claim: 'username' } }, client));
    for (const service of services(w)) {
      state.gateways[service.name] = (await state.managed('POST', '/gateways',
        { name: service.name, url: service.url, transport: 'STREAMABLEHTTP',
          visibility: 'public', auth_type: 'oauth',
          oauth_config: Object.assign({ grant_type: 'token-exchange',
            token_url: w.metadata.token_endpoint,
            token_endpoint_auth_method: 'client_secret_post',
            target_audience: service.audience,
            scopes: scopesOf(w, service),
            subject_token_type:
              'urn:ietf:params:oauth:token-type:access_token' }, client)
        })).id;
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
  // A person is made on their agent's first call, with nothing granted. The
  // role is what filling the catalog, calling a tool and asking a model ask
  // for. Then the agent fills the catalog, with a token exchanged for it.
  connect: async function (w, who, agent, names) {
    log.debug('Entering connect(). ' + who);
    const state = w.product;
    const person = w.people[who];
    const wanted = w.permissions(w.audience, (w.grants[agent] || {}).scopes ||
      w.scopes);
    const said = {};
    const refresh = async function (name) {
      log.debug('Entering refresh(). ' + name);
      const r = await w.at('/agents/' + agent + '/call', {
        url: gateways.gatewayUrl(CF) + '/gateways/' + state.gateways[name] +
          '/tools/refresh',
        access: { audience: w.audience, scope: wanted.join(' '),
                  header: contextforge.header },
        subjectToken: await w.signIn(who) });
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
    const first = await refresh(names[0]);
    assert.strictEqual(first.status, HttpStatus.FORBIDDEN, 'a person ' +
      'ContextForge never saw filled its catalog: ' + JSON.stringify(first));
    if (!state.role) {
      state.role = (await state.managed('POST', '/rbac/roles', {
        name: 'agent-caller', description: 'Calls tools for a person',
        scope: 'global', permissions: ['gateways.read', 'gateways.update',
          'servers.read', 'servers.use', 'tools.read', 'tools.execute',
          'llm.read', 'llm.invoke', 'a2a.read', 'a2a.invoke'] })).id;
    }
    await state.managed('POST', '/rbac/users/' +
      encodeURIComponent(person.username) + '/roles',
    { role_id: state.role, scope: 'global' });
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
      state.known[name] = (await state.managed('POST', '/servers', { server: {
        name: name + ' for ' + who, associated_tools: tools.filter(
          function (one) {
            return (one.gatewayId || one.gateway_id) ===
              state.gateways[name];
          }).map(function (one) {
          return one.id;
        }) }, visibility: 'public' })).id;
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
// Bifrost
// ---------------------------------------------------------------------------
const BF = 'bifrost';

const bifrost = {
  name: BF, tag: 'bf', title: 'Bifrost',
  limits: ['It lets an agent in by a key of its own, so the realm never ' +
    'sees the agent: the delegation is to the gateway, and the person signs ' +
    'in for it.',
  'It asks nobody whether a tool may be called; the service asks AuthZEN.',
  'Where it stands in front of a model it offers the model every tool its ' +
    'key may call, whether or not the agent did.'],
  signsIn: function () {
    log.debug('Entering signsIn().');
    log.debug('Leaving signsIn().');
    return gateways.gatewayUrl(BF);
  },
  clientFields: function (w) {
    log.debug('Entering clientFields().');
    log.debug('Leaving clientFields().');
    return { oauthRedirectUri: [w.front.at(gateways.gatewayUrl(BF)) +
      '/api/oauth/callback'],
    oauthGrantType: ['authorization_code'], oauthResponseType: ['code'] };
  },
  here: function () {
    log.debug('Entering here().');
    log.debug('Leaving here().');
    return !!gateways.gatewayUrl(BF);
  },
  configuration: function (w) {
    log.debug('Entering configuration().');
    const url = gateways.gatewayUrl(BF);
    // Where a person's browser finds it.
    const outside = w.front.at(url);
    const list = services(w);
    const out = {
      encryption_key: 'env.BIFROST_ENCRYPTION_KEY',
      client: { enforce_auth_on_inference: true,
        mcp_server_auth_mode: 'headers', mcp_external_client_url: outside,
        mcp_oauth_private_allowlist: [hostOf(w.companion), hostOf(w.root)],
        a2a_external_client_url: url,
        a2a_private_allowlist: [hostOf(w.companion)],
        allowed_origins: [url, outside] },
      governance: { auth_config: { is_enabled: true,
        admin_username: 'env.BIFROST_ADMIN_USERNAME',
        admin_password: 'env.BIFROST_ADMIN_PASSWORD' },
      virtual_keys: [{ id: 'agent', name: 'agent',
        value: 'env.BIFROST_VIRTUAL_KEY', is_active: true,
        provider_configs: w.model ? [{ provider: 'lab',
          allowed_models: ['*'], key_ids: ['*'], weight: 1 }] : [],
        mcp_configs: list.map(function (service) {
          return { mcp_client_name: service.name, tools_to_execute: ['*'] };
        }) }] },
      mcp: { client_configs: list.map(function (service) {
        return { client_id: service.name, name: service.name,
          connection_type: 'http', connection_string: service.url,
          auth_type: 'per_user_oauth', per_user_discovery: true,
          oauth_config: { client_id: w.gatewayClient,
            client_secret: 'env.BIFROST_CLIENT_SECRET',
            scopes: scopesOf(w, service) },
          tools_to_execute: ['*'] };
      }) } };
    if (Object.keys(w.peers).length) {
      out.agents = Object.keys(w.peers).map(function (name) {
        return { name: name, agent_card_url: w.lab + '/peers/' + name +
          '/.well-known/agent-card.json', enabled: true,
        allow_by_default: true };
      });
    }
    if (w.model) {
      out.providers = { lab: { keys: [{ name: 'lab', weight: 1,
        value: 'env.BIFROST_MODEL_KEY', models: ['*'] }],
      network_config: { base_url: w.lab + '/model',
                        allow_private_network: true },
      custom_provider_config: { base_provider_type: 'openai',
        allowed_requests: { chat_completion: true, list_models: true } } } };
    }
    log.debug('Leaving configuration().');
    return out;
  },
  setUp: async function (w) {
    log.debug('Entering setUp().');
    const state = w.product = { password: secret(), checked: [],
                                key: 'sk-bf-' + secret().slice(4) };
    w.secrets['the gateway\'s key for the agent'] = state.key;
    w.secrets['the gateway administrator\'s password'] = state.password;
    gateways.place(BF, 'ca.pem', await serviceTrust.serviceRoot(w.root));
    gateways.place(BF, 'config.json', JSON.stringify(
      bifrost.configuration(w), null, 2));
    gateways.start(BF, { GATEWAY_CONFIG: '/app/data/config.json',
      GATEWAY_STATE: '/app/data', SSL_CERT_FILE: '/gateway/ca.pem',
      BIFROST_ENCRYPTION_KEY: secret(), BIFROST_ADMIN_USERNAME: 'admin',
      BIFROST_ADMIN_PASSWORD: state.password,
      BIFROST_VIRTUAL_KEY: state.key,
      BIFROST_MODEL_KEY: w.model ? w.model.key : 'none',
      BIFROST_CLIENT_SECRET: w.secretOf(w.gatewayClient) });
    Object.assign(state, manager(BF, function () {
      return { Authorization: 'Basic ' + Buffer.from('admin:' +
        state.password).toString('base64') };
    }));
    await gateways.until('bifrost answers with its configuration', 180,
      async function () {
        const r = await state.manage('GET', '/api/mcp/clients');
        return r.status === HttpStatus.OK &&
          r.json.count === services(w).length;
      });
    log.debug('Leaving setUp().');
  },
  // What it holds for the agent's key, one row for each service.
  held: async function (w) {
    log.debug('Entering held().');
    const r = await w.product.managed('GET', '/api/mcp/sessions?limit=100');
    log.debug('Leaving held().');
    return r.sessions.filter(function (row) {
      return row.kind === 'token' && row.auth_mode === 'vk';
    });
  },
  // Its administrator signs in once for each service, which it checks and
  // then drops. Then the person does, from the link it gives their agent. A
  // service it holds a token for gets no such link, whatever the token is
  // worth: its administrator starts that sign-in, and the person follows it.
  connect: async function (w, who, agent, names) {
    log.debug('Entering connect(). ' + who);
    const state = w.product;
    const back = w.front.at(gateways.gatewayUrl(BF));
    for (const name of names.filter(function (one) {
      return state.checked.indexOf(one) < 0;
    })) {
      const begun = await state.managed('POST', '/api/mcp/client/' + name +
        '/initiate-verification', {});
      await w.people[who].visit(begun.authorize_url, back);
      await gateways.until('the sign-in for ' + name + ' arrived', 30,
        async function () {
          return (await state.managed('GET', begun.status_url)).status ===
            'authorized';
        });
      await state.managed('POST', begun.complete_url, {});
      state.checked.push(name);
    }
    const mcp = gateways.mcp(gateways.gatewayUrl(BF) + '/mcp',
                             { 'x-bf-vk': state.key });
    await mcp.open();
    const held = await bifrost.held(w);
    for (const name of names) {
      const row = held.filter(function (one) {
        return one.mcp_client && one.mcp_client.client_id === name;
      })[0];
      // Either way it is a page of the gateway's own, which goes on to the
      // realm from its `start`.
      let flow = '';
      if (row) {
        flow = (await state.managed('POST', '/api/mcp/sessions/' + row.id +
          '/reauth', {})).session_id;
      } else {
        const r = await mcp.call(name + '-connect');
        flow = (/[?&]flow=([A-Za-z0-9_-]+)/.exec(r.text) || [])[1];
        assert.ok(flow, 'no sign-in link: ' + r.text.slice(0, 600));
      }
      const begun = await state.managed('GET', '/api/oauth/per-user/flows/' +
        flow + '/start');
      await w.people[who].visit(begun.authorize_url, back);
    }
    log.debug('Leaving connect().');
  },
  close: NOTHING,
  version: async function () {
    log.debug('Entering version().');
    log.debug('Leaving version().');
    return gateways.version(BF);
  },
  place: function (w) {
    log.debug('Entering place().');
    log.debug('Leaving place().');
    return { url: gateways.gatewayUrl(BF) + '/mcp',
             headers: { 'x-bf-vk': w.product.key } };
  },
  toolName: function (service, tool) {
    log.debug('Entering toolName().');
    log.debug('Leaving toolName().');
    return service.name + '-' + tool;
  },
  // It takes its own key out of a request and passes every other header on, so
  // the peer's token is in `Authorization` and its key is not.
  peerPlace: function (w, peer) {
    log.debug('Entering peerPlace().');
    const at = gateways.gatewayUrl(BF) + '/agents/a2a/' + peer.name;
    log.debug('Leaving peerPlace().');
    return { card: at + '/.well-known/agent-card.json',
      headers: { 'x-bf-vk': w.product.key } };
  },
  modelPlace: function (w) {
    log.debug('Entering modelPlace().');
    log.debug('Leaving modelPlace().');
    return { url: gateways.gatewayUrl(BF) + '/v1', name: 'lab/' +
      w.model.name, headers: { 'x-bf-vk': w.product.key } };
  },
  proofs: { approves: neverWaits, unattended: calledForSomebody,
    takesToken: doorShut,
    exchanges: neverExchanged,
    asksAuthzen: asksNobody, modelTakesToken: modelDoorShut,
    a2aChecks: passesOn, checksKey: doorShut,
    hearsSignals: hearsNothing, rereadsAtModel: modelGoesOn,
    asksOtherwise: noOther, keepsGrant: keptDead }
};

// ---------------------------------------------------------------------------
// Obot
// ---------------------------------------------------------------------------
const OBOT = 'obot';

/**
 * A container runtime with no containers in it, in the few answers Obot asks
 * for as it starts: it will not start without one, and needs it only for the
 * tool servers it runs itself. Anything else is refused and kept.
 *
 * @returns {Promise<object>} `{ port, asked, close }`
 */
async function noContainers() {
  log.debug('Entering noContainers().');
  const asked = [];
  const listener = http.createServer(function (req, res) {
    const path = req.url.replace(/^\/v[0-9.]+/, '').replace(/\?.*$/, '');
    const json = { 'Content-Type': 'application/json' };
    if (path === '/_ping') {
      res.writeHead(HttpStatus.OK, { 'Api-Version': '1.47' });
      res.end();
    } else if (path === '/containers/json' && req.method === 'GET') {
      res.writeHead(HttpStatus.OK, json);
      res.end('[]');
    } else if (path === '/events' && req.method === 'GET') {
      // A stream on which nothing ever happens.
      res.writeHead(HttpStatus.OK, json);
      res.flushHeaders();
    } else {
      if (req.method !== 'GET') {
        asked.push(req.method + ' ' + path);
      }
      res.writeHead(HttpStatus.NOT_FOUND, json);
      res.end('{"message":"there are no containers here"}');
    }
  });
  await new Promise(function (resolve, reject) {
    listener.once('error', reject);
    listener.listen(0, '0.0.0.0', resolve);
  });
  log.debug('Leaving noContainers().');
  return { port: listener.address().port, asked: asked,
    close: function () {
      listener.closeAllConnections();
      listener.close();
    } };
}

const obot = {
  name: OBOT, tag: 'ob', title: 'Obot',
  limits: ['It lets an agent in by a key of its own, so the realm never ' +
    'sees the agent: the delegation is to the gateway, and the person signs ' +
    'in for it.',
  'It asks nobody whether a tool may be called; the service asks AuthZEN.'],
  signsIn: function () {
    log.debug('Entering signsIn().');
    log.debug('Leaving signsIn().');
    return gateways.gatewayUrl(OBOT);
  },
  clientFields: function (w) {
    log.debug('Entering clientFields().');
    log.debug('Leaving clientFields().');
    // It asks for `offline_access` beside whatever a tool server needs, and
    // product mode refuses a scope that the application does not list. It gets
    // no refresh token by that: the application has no such grant.
    return { oauthAllowedScope: w.allowed.concat('offline_access'),
      oauthRedirectUri: [w.front.at(gateways.gatewayUrl(OBOT)) +
        '/oauth/mcp/callback'],
      oauthGrantType: ['authorization_code'], oauthResponseType: ['code'] };
  },
  here: function () {
    log.debug('Entering here().');
    log.debug('Leaving here().');
    return !!gateways.gatewayUrl(OBOT);
  },
  setUp: async function (w) {
    log.debug('Entering setUp().');
    const state = w.product = { token: secret().slice(4), entries: {},
      components: {}, runtime: await noContainers() };
    w.secrets['the gateway administrator\'s token'] = state.token;
    gateways.place(OBOT, 'ca.pem', await serviceTrust.serviceRoot(w.root));
    gateways.start(OBOT, { SSL_CERT_FILE: '/gateway/ca.pem',
      GATEWAY_STATE: '/data',
      OBOT_SERVER_HOSTNAME: w.front.at(gateways.gatewayUrl(OBOT)),
      OBOT_SERVER_ENABLE_AUTHENTICATION: 'true',
      OBOT_BOOTSTRAP_TOKEN: state.token, OBOT_SERVER_AIRGAP: 'true',
      OBOT_SERVER_DISALLOW_PRIVATE_IPMCP: 'false',
      OBOT_DEFAULT_SKILL_REPO_URL: '',
      DOCKER_HOST: 'tcp://' + gateways.here() + ':' + state.runtime.port });
    Object.assign(state, manager(OBOT, function () {
      return { Authorization: 'Bearer ' + state.token };
    }));
    await gateways.until('obot answers its administrator', 300,
      async function () {
        return (await state.manage('GET', '/api/mcp-catalogs/default'))
          .status === HttpStatus.OK;
      });
    const agent = await state.managed('POST', '/api/agents',
                                      { displayName: 'agent' });
    state.agent = agent.id;
    state.key = (await state.managed('POST', '/api/agents/' + agent.id +
      '/api-keys', { name: 'agent', mcpServerIds: ['*'],
        canAccessLLMProxy: true })).key;
    w.secrets['the gateway\'s key for the agent'] = state.key;
    await state.managed('POST', '/api/llm-gateway/admin/providers', {
      provider: 'lab', network_config: { base_url: w.lab + '/model',
                                         allow_private_network: true },
      custom_provider_config: { base_provider_type: 'openai',
        allowed_requests: { chat_completion: true, list_models: true } } });
    await state.managed('POST', '/api/llm-gateway/admin/providers/lab/keys',
      { name: 'lab', value: w.model.key, models: ['*'], weight: 1 });
    await state.managed('POST', '/api/model-access-policies', {
      displayName: 'agents', subjects: [{ type: 'agent', id: agent.id }],
      models: [{ id: '*' }] });
    for (const service of services(w)) {
      state.entries[service.name] = (await state.managed('POST',
        '/api/mcp-catalogs/default/entries', { name: service.name,
          description: 'The ' + service.name + ' tools.', runtime: 'remote',
          remoteConfig: { fixedURL: service.url,
                          staticOAuthRequired: true } })).id;
      // A 409 on the entry can come after the credentials were stored, so
      // what decides is whether they are there, and not one answer.
      const at = '/api/mcp-catalogs/default/entries/' +
        state.entries[service.name] + '/oauth-credentials';
      await gateways.until('obot holds its client for ' + service.name, 30,
        async function () {
          const r = await state.manage('POST', at, {
            clientID: w.gatewayClient,
            clientSecret: w.secretOf(w.gatewayClient) });
          if (r.status >= HttpStatus.MULTIPLE_CHOICES) {
            await state.manage('DELETE', at);
          }
          return r.status < HttpStatus.MULTIPLE_CHOICES;
        });
    }
    const wanted = { displayName: 'tools',
      components: services(w).map(function (service) {
        return { name: service.name, mcpCatalogID: 'default',
          mcpServerCatalogEntryID: state.entries[service.name],
          toolPrefix: service.name + '_' };
      }),
      profiles: [{ name: 'agents', subjects: [{ type: 'agent',
                                                id: agent.id }],
      vmcpPermissions: { allowAllComponents: true } }] };
    // Its controllers note on the entry, a moment later, that the client is
    // there. Until then it refuses the entry with these words.
    const made = await gateways.until('obot takes the entries', 60,
      async function () {
        const r = await state.manage('POST', '/api/vmcps', wanted);
        assert.ok(r.status < HttpStatus.MULTIPLE_CHOICES ||
          /requires administrator OAuth configuration/.test(r.text),
        r.status + ' ' + r.text.slice(0, 300));
        return r.status < HttpStatus.MULTIPLE_CHOICES ? r.json : null;
      });
    made.components.forEach(function (one) {
      state.components[one.name] = '/api/vmcps/' + made.id +
        '/components/' + one.id + '/preconfigured-oauth';
    });
    state.url = gateways.gatewayUrl(OBOT) + '/mcp-connect/' + made.id;
    log.debug('Leaving setUp().');
  },
  // The person signs in at the realm for each service, in the browser that
  // holds the session at the gateway.
  connect: async function (w, who, agent, names) {
    log.debug('Entering connect(). ' + who);
    const state = w.product;
    const person = w.people[who];
    const back = w.front.at(gateways.gatewayUrl(OBOT));
    await person.at(back + '/api/version');
    const inside = await person.script('return fetch(' +
      '"/api/bootstrap/login", { method: "POST", headers: ' +
      '{ Authorization: "Bearer " + arguments[0] } }).then(function (r) ' +
      '{ return r.status; });', state.token);
    assert.strictEqual(inside, HttpStatus.OK, 'a session at the gateway');
    for (const name of names) {
      const begun = await state.managed('POST', state.components[name], {});
      await person.visit(begun.authURL, back);
      await gateways.until('obot holds what the realm issued for ' + name,
        30, async function () {
          return (await state.managed('GET', state.components[name]))
            .state === 'authorized';
        });
    }
    log.debug('Leaving connect().');
  },
  close: async function (w) {
    log.debug('Entering close().');
    if (w.product && w.product.runtime) {
      w.product.runtime.close();
      assert.deepStrictEqual(w.product.runtime.asked, [],
                             'Obot asked for a container');
    }
    log.debug('Leaving close().');
  },
  version: async function () {
    log.debug('Entering version().');
    log.debug('Leaving version().');
    return gateways.version(OBOT);
  },
  place: function (w) {
    log.debug('Entering place().');
    log.debug('Leaving place().');
    return { url: w.product.url,
             headers: { Authorization: 'Bearer ' + w.product.key } };
  },
  toolName: function (service, tool) {
    log.debug('Entering toolName().');
    log.debug('Leaving toolName().');
    return service.name + '_' + tool;
  },
  modelPlace: function (w) {
    log.debug('Entering modelPlace().');
    log.debug('Leaving modelPlace().');
    return { url: gateways.gatewayUrl(OBOT) + '/api/llm-proxy/v1',
      name: 'lab/' + w.model.name,
      headers: { Authorization: 'Bearer ' + w.product.key } };
  },
  proofs: { approves: neverWaits, unattended: calledForSomebody,
    takesToken: doorShut,
    exchanges: neverExchanged,
    asksAuthzen: asksNobody, modelTakesToken: modelDoorShut,
    a2a: noPeer, a2aCarries: noPeer, a2aChecks: noPeer,
    checksKey: doorShut, hearsSignals: hearsNothing,
    rereadsAtModel: modelGoesOn, asksOtherwise: noOther,
    keepsGrant: droppedGrant }
};

// What an adapter owes for a capability it has.
const PLACES = { model: 'modelPlace', a2a: 'peerPlace',
                 hearsSignals: 'subscribe' };

const ALL = [lab, agentgateway, contextforge, bifrost, obot];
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
