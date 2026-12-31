// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_lab_parties.js
//
// ===========================================================================
// THE PARTIES OF A WHOLE SCENARIO IN THE COMPANION'S AGENT LAB (#3028):
// services with records, a model provider, an agent that works with both, an
// agent others ask, another organization's issuer, and what reached each.
// The realm is `agent_lab.js`'s stand-in, and so are its limits.
//
// 1. A task: the agent asks the model, calls the service and answers. The
//    service got a token of its own, the model none, and no answer of the
//    lab has a token in it.
// 2. What a service refuses: no token, another's token, a token the realm
//    says is over, a realm it cannot ask, a tool it lacks, a decision that
//    is no. It does nothing then.
// 3. Records: a filter, a person's own, and one that is added.
// 4. The model provider takes its own key alone, answers in one piece or as
//    a stream, and names a tool by the name the gateway gave it.
// 5. MCP in both of its ways, with what each refuses.
// 6. A2A: the card, a task handed on, another version, somebody else's task,
//    and the gateway in front, which takes a token for that agent alone.
// 7. A task that waits goes on once, with the token it already had.
// 8. An agent dials nobody it was not told it may.
// 9. An issuer signs as itself, and its private key is never answered.
// 10. A person signs in there, for one client, once; what the agent then
//     redeems names both; and a request leaves by the outbound gateway.
// 11. A token bound to a key goes in with a fresh proof of that key for that
//     request, and in no other way.
// 12. What the realm tells the gateway stops a token issued before, at each of
//    its doors and without a question; what is not the realm's stops nobody.
// 11. A tool with a back end is done there, through the bus, with a ticket the
//    realm gave for the token the call came with, and with nothing else.
// 13. Where the realm's keys cannot be read, no door calls a token bad.
// ===========================================================================

delete process.env.CONFIG_FILE;

const crypto = require('crypto');
const fs = require('fs');
const HttpStatus = require('../common/http_status');
const base = require('./agent_lab');
const { AgentAssistant } = require('../companion/agent_assistant.js');
const { McpClient } = require('../companion/agent_mcp.js');
const { AgentKey, ProofCheck, thumbprint } =
  require('../companion/agent_key.js');

const log = require('bunyan').createLogger({ name: 'agent_lab_parties',
  level: process.env.LOG_LEVEL || 'info' });

const GATEWAY = 'https://gateway.example';
const KEY = 'sk-provider-' + crypto.randomBytes(8).toString('hex');
const MODERN = '2026-07-28';
const PEER = 'https://helper.example';

const SERVICES = [{ name: 'files', client: 'files', tools: [
  { name: 'find', scope: 'lab.read', operation: 'read', collection: 'all' },
  { name: 'mine', scope: 'lab.read', operation: 'read', collection: 'all',
    owned: true },
  { name: 'add', scope: 'lab.read', operation: 'add', collection: 'all',
    effect: 'append' }],
records: { all: [{ id: '1', owner: 'alice', text: 'a red one' },
  { id: '2', owner: 'bob', text: 'a blue one' }] } }];
const RULES = [{ when: 'find it', calls: [{ tool: 'find',
  arguments: { id: '1' } }], say: 'Found: {results}' },
{ when: 'ask the helper', calls: [{ tool: 'helper',
  arguments: { message: 'please find it' } }], say: 'It said: {results}' }];

function setup(w, more) {
  log.debug('Entering setup().');
  log.debug('Leaving setup().');
  return w.setup(Object.assign({ tools: [], services: SERVICES,
    model: { key: KEY, name: 'small', rules: RULES },
    issuers: [{ name: 'other', issuer: 'https://other.example' }] }, more));
}

function rpc(w, token, message, headers) {
  log.debug('Entering rpc().');
  log.debug('Leaving rpc().');
  return w.at('/services/files/mcp/', Object.assign({ jsonrpc: '2.0', id: 1 },
    message), Object.assign(token ? { authorization: 'Bearer ' + token } : {},
    headers));
}

function call(w, token, name, args) {
  log.debug('Entering call(). ' + name);
  log.debug('Leaving call().');
  return rpc(w, token, { method: 'tools/call',
                         params: { name: name, arguments: args || {} } });
}

async function arrived(w, asked) {
  log.debug('Entering arrived().');
  const r = await w.at('/_arrived', asked || {});
  log.debug('Leaving arrived().');
  return r.json.arrived;
}

function task(w, more) {
  log.debug('Entering task().');
  const lab = w.origin + '/agent-lab';
  log.debug('Leaving task().');
  return Object.assign({ message: 'please find it', subjectToken: 'person',
    tools: [{ name: 'files', url: lab + '/services/files/mcp/',
      access: { audience: lab + '/services/files/mcp/',
                scope: 'lab.read' } }],
    model: { url: lab + '/ai/v1', name: 'small',
             access: { audience: GATEWAY, scope: 'lab.read' } } }, more);
}

async function aTask(t, w) {
  log.debug('Entering aTask().');
  const r = await w.at('/agents/worker/task', task(w));
  t.check(r.json.status === 'done' &&
    r.json.answer.indexOf('a red one') > 0 &&
    r.json.answer.indexOf('a blue one') < 0,
  '1a. the agent asks the model, calls the service and answers', r.text);
  const seen = await arrived(w, { secrets: { person: 'person', key: KEY } });
  const service = seen.rows.filter(function (row) {
    return row.party === 'service:files' && row.asked === 'tools/call';
  })[0];
  const model = seen.rows.filter(function (row) {
    return row.party === 'model';
  });
  t.check(service.ok && service.claims.aud ===
      w.origin + '/agent-lab/services/files/mcp/' &&
    service.tool === 'find' && service.holds.length === 0,
  '1b. the service got a token of its own', JSON.stringify(service));
  t.check(model.length === 2 && model.every(function (row) {
    return row.ok && row.holds.join() === 'key';
  }), '1c. the model provider got the gateway\'s key and nothing of the ' +
    'person\'s', JSON.stringify(model));
  t.check(r.text.indexOf('eyJ') < 0 &&
    JSON.stringify(seen).indexOf('eyJ') < 0 &&
    JSON.stringify(seen).indexOf(KEY) < 0,
  '1d. and no answer has a credential in it', r.text);
  log.debug('Leaving aTask().');
}

async function refusals(t, w) {
  log.debug('Entering refusals().');
  const own = w.origin + '/agent-lab/services/files/mcp/';
  const good = w.realm.agent(own);
  const said = {};
  const why = async function (name, token, tool) {
    const from = (await arrived(w)).last;
    const r = await call(w, token, tool || 'add', { id: 'x' });
    const row = (await arrived(w, { after: from })).rows[0];
    said[name] = [r.status, row.why, row.ok].join(' ');
  };
  await why('none', '');
  await why('another', w.realm.agent(GATEWAY));
  w.realm.live = false;
  await why('over', good);
  w.realm.live = true;
  await w.at('/_fault', { party: 'service:files', fault: 'cut-off' });
  await why('cut off', good);
  await w.at('/_fault', { party: 'service:files', fault: '' });
  await why('no tool', good, 'nothing');
  await why('no scope', w.realm.agent(own, { scope: 'lab.other' }));
  t.equal(JSON.stringify(said), JSON.stringify({
    none: '401 no-token false', another: '401 another-audience false',
    over: '401 not-active false', 'cut off': '401 not-established false',
    'no tool': '200 no-such-tool false', 'no scope':
      '200 another-scope false' }),
  '2a. a service refuses what it should, and says why to the test alone');
  const all = await call(w, good, 'find');
  t.check(all.json.result.structuredContent.records.length === 2,
    '2b. and none of them added anything', all.text);
  const bare = await rpc(w, '', { method: 'tools/list' });
  const where = /resource_metadata="([^"]+)"/.exec(
    bare.headers.get('www-authenticate')) || [];
  const about = await (await fetch(where[1])).json();
  t.check(about.resource === own &&
    about.authorization_servers[0] === w.realm.base,
  '2c. a refusal says where the service\'s authorization server is',
  JSON.stringify(about));
  await setup(w, { services: [Object.assign({ asks: true }, SERVICES[0])] });
  w.realm.answer = function (question) {
    return { decision: question.action.name === 'list' };
  };
  const from = (await arrived(w)).last;
  const listed = await rpc(w, good, { method: 'tools/list' });
  const no = await call(w, good, 'find');
  const rows = (await arrived(w, { after: from })).rows;
  t.check(listed.json.result.tools.length === 3 && no.json.error &&
    rows[1].why === 'not-permitted',
  '2d. one that asks the realm shows and refuses what it says', no.text);
  const none = await call(w, good, 'nothing');
  t.equal(JSON.stringify(none.json.error), JSON.stringify(no.json.error),
          '2e. in the same words as a tool there is not');
  // The one no a person can change is said as the tool's error, for a gateway
  // that asks nobody to hand on.
  w.realm.answer = function () {
    return { decision: false, context: { obligations: [{ type: 'custom',
      properties: { xacml_obligation:
        'urn:sts:xacml:obligation:agent-approval' } }] } };
  };
  const seen = (await arrived(w)).last;
  const due = await call(w, good, 'add', { id: '9' });
  const body = JSON.parse(due.json.result.content[0].text);
  t.check(due.json.result.isError === true &&
    body.error === 'approval_required' &&
    JSON.stringify(body.approval.actions) === JSON.stringify([
      w.realm.questions[w.realm.questions.length - 1].asked.action.name]) &&
    body.approval.identifier === own &&
    (await arrived(w, { after: seen })).rows[0].why === 'approval-needed',
  '2f. where a person has to approve, it says so, and does nothing',
  due.text);
  w.realm.reset();
  const names = [];
  for (const more of [{}, { application: 'files-app' }]) {
    await setup(w, { services: [Object.assign({ asks: true }, SERVICES[0],
                                              more)] });
    w.realm.questions.length = 0;
    await rpc(w, good, { method: 'tools/list' });
    names.push(w.realm.questions[0].asked.context.application);
  }
  t.check(names[0] && names[0] !== 'files-app' && names[1] === 'files-app',
          '2g. it asks as its own application where it is given one, and as ' +
          'the gateway\'s otherwise', names.join(' '));
  w.realm.reset();
  await w.at('/_fault', { party: 'service:files', fault: 'down' });
  const gone = await call(w, good, 'find').catch(function (e) {
    log.debug('Caught in refusals(): ' + ((e && e.message) || e));
    return { status: 0 };
  });
  await w.at('/_fault', { party: 'service:files', fault: '' });
  t.equal(gone.status, 0, '2e. one that is down answers nothing');
  await setup(w);
  log.debug('Leaving refusals().');
}

// One request with a token of the agent's own.
async function once(t, w) {
  log.debug('Entering once().');
  const lab = w.origin + '/agent-lab';
  const r = await w.at('/agents/worker/call', { subjectToken: 'person',
    url: lab + '/services/files/mcp/', body: { jsonrpc: '2.0', id: 1,
      method: 'tools/list' }, access: { audience: lab +
      '/services/files/mcp/', scope: 'lab.read' } });
  t.check(r.json.ok && r.json.status === HttpStatus.OK &&
    JSON.parse(r.json.text).result.tools.length === 3 &&
    r.json.claims.act.sub, '1d. an agent makes one call with a token of ' +
    'its own', r.text);
  log.debug('Leaving once().');
}

// The lab's own gateway in front of a service.
async function through(t, w) {
  log.debug('Entering through().');
  const token = w.realm.agent(GATEWAY);
  const listed = await w.mcp(token, 'tools/list');
  const done = await w.mcp(token, 'tools/call', { name: 'files-find',
                                                  arguments: { id: '2' } });
  t.check(listed.json.result.tools.map(function (one) {
    return one.name;
  }).join() === 'files-find,files-mine,files-add' &&
    done.json.result.structuredContent.records[0].id === '2',
  '3b. the lab\'s gateway offers a service\'s tools and calls them',
  listed.text + done.text);
  const landed = await w.at('/landed');
  t.equal(landed.status, HttpStatus.OK, '3c. and a sign-in has an end');
  log.debug('Leaving through().');
}

async function records(t, w) {
  log.debug('Entering records().');
  const good = w.realm.agent(w.origin + '/agent-lab/services/files/mcp/');
  const ids = async function (name, args) {
    const r = await call(w, good, name, args);
    return r.json.result.structuredContent.records.map(function (one) {
      return one.id;
    }).join();
  };
  const said = [await ids('find', { id: '2' }), await ids('mine'),
    await ids('mine', { id: '2' })];
  await call(w, good, 'add', { id: '3', text: 'new' });
  said.push(await ids('find', { id: '3' }));
  t.equal(said.join(' | '), '2 | 1 |  | 3',
    '3. a filter, a person\'s own records only, and one that is added');
  log.debug('Leaving records().');
}

async function model(t, w) {
  log.debug('Entering model().');
  const ask = function (key, body) {
    return w.at('/model/v1/chat/completions', Object.assign({
      model: 'small', messages: [{ role: 'user', content: 'find it' }],
      tools: [{ type: 'function', function: { name: 'lab-files_find' } }] },
    body), { authorization: 'Bearer ' + key });
  };
  const wrong = await ask(w.realm.agent(GATEWAY));
  t.equal(wrong.status, HttpStatus.UNAUTHORIZED,
    '4a. the provider takes its own key and no token');
  const got = (await ask(KEY)).json.choices[0];
  t.check(got.finish_reason === 'tool_calls' &&
    got.message.tool_calls[0].function.name === 'lab-files_find',
  '4b. it names a tool as the gateway does', JSON.stringify(got));
  const none = (await ask(KEY, { tools: [] })).json.choices[0].message;
  t.check(!none.tool_calls && /not offered/.test(none.content),
    '4c. and calls none it was not offered', none.content);
  const stream = await ask(KEY, { stream: true });
  t.check(/^data: \{/.test(stream.text) &&
    /data: \[DONE\]\n\n$/.test(stream.text), '4d. it can answer as a stream',
  stream.text.slice(0, 200));
  const models = await fetch(w.origin + '/agent-lab/model/v1/models',
    { headers: { authorization: 'Bearer ' + KEY } });
  t.equal((await models.json()).data[0].id, 'small', '4e. and lists itself');
  log.debug('Leaving model().');
}

async function protocol(t, w) {
  log.debug('Entering protocol().');
  const good = w.realm.agent(w.origin + '/agent-lab/services/files/mcp/');
  const old = await rpc(w, good, { method: 'initialize',
    params: { protocolVersion: '2025-11-25' } });
  t.equal(old.json.result.protocolVersion, '2025-11-25',
    '5a. the handshake of 2025-11-25');
  const now = function (method, version, more, params) {
    return rpc(w, good, { method: method, params: Object.assign({ _meta: {
      'io.modelcontextprotocol/protocolVersion': version } }, params) },
    Object.assign({ 'mcp-protocol-version': version, 'mcp-method': method },
      more));
  };
  const found = await now('server/discover', MODERN);
  const listed = await now('tools/list', MODERN);
  t.check(found.json.result.supportedVersions[0] === MODERN &&
    listed.json.result.resultType === 'complete' &&
    listed.json.result.cacheScope === 'private' &&
    listed.json.result.tools.length === 3,
  '5b. 2026-07-28 with no handshake', listed.text);
  const codes = [await now('tools/list', '1900-01-01'),
    await now('tools/list', MODERN, { 'mcp-method': 'ping' }),
    await now('tools/call', MODERN, { 'mcp-name': 'find' },
      { name: 'add' }), await now('ping', MODERN)].map(function (r) {
    return r.status + ' ' + r.json.error.code;
  }).join();
  t.equal(codes, '400 -32022,400 -32020,400 -32020,404 -32601',
    '5c. and what it refuses: a version, headers that differ, a method');
  log.debug('Leaving protocol().');
}

async function peers(t, w) {
  log.debug('Entering peers().');
  const lab = w.origin + '/agent-lab';
  const work = task(w);
  delete work.message;
  delete work.subjectToken;
  const bad = await w.at('/_peers', { peers: [{ name: 'x', task: {} }] });
  t.equal(bad.status, HttpStatus.BAD_REQUEST, '6a. a peer is somebody\'s');
  w.realm.secrets['helper-api'] = 'word';
  await w.at('/_peers', { peers: [{ name: 'helper', agent: 'helper',
    audience: PEER, task: work,
    api: { client: 'helper-api', secret: 'word' } }] });
  const card = lab + '/a2a/helper/.well-known/agent-card.json';
  const asked = await w.at('/agents/worker/task', task(w, { tools: [],
    message: 'ask the helper', peers: [{ name: 'helper', card: card,
      access: { audience: PEER, scope: 'lab.read' } }] }));
  t.check(asked.json.status === 'done' &&
    /^It said: Found: .*a red one/.test(asked.json.answer),
  '6b. a task is handed on, done and answered', asked.text);
  t.check(w.realm.introspected.indexOf('helper-api') >= 0,
    '6b. and it is the peer\'s own API that asks about the token for it',
    w.realm.introspected.join());
  const done = (await w.at('/_arrived', {})).json.tasks[0];
  const send = async function (path, token, more, message) {
    return w.at(path, Object.assign({ jsonrpc: '2.0', id: 1,
      method: 'GetTask', params: { id: done.id } }, message),
    Object.assign({ authorization: 'Bearer ' + token,
                    'a2a-version': '1.0' }, more));
  };
  const own = w.realm.agent(PEER);
  const said = [
    (await send('/peers/helper', w.realm.agent(GATEWAY))).status,
    (await send('/a2a/helper', w.realm.agent(GATEWAY))).status,
    (await send('/a2a/helper', own, { 'a2a-version': '0.3' })).json.error
      .code,
    (await send('/peers/helper', w.realm.agent(PEER,
      { sub: 'bob' }))).json.error.code,
    (await send('/peers/helper', own, {}, { method: 'SendMessage',
      params: {} })).json.error.code].join();
  t.equal(said, '401,401,-32009,-32001,-32602', '6c. another\'s token, ' +
    'another version, somebody else\'s task and an empty message are ' +
    'refused');
  log.debug('Leaving peers().');
}

async function waiting(t, w) {
  log.debug('Entering waiting().');
  const held = await w.at('/agents/worker/task', task(w, { pauseAfter: 0 }));
  t.equal(held.json.status, 'waiting', '7a. a task waits where it was told');
  const other = await w.at('/agents/helper/task', { run: held.json.run });
  t.equal(other.status, HttpStatus.BAD_REQUEST,
    '7b. another agent does not go on with it');
  const next = await w.at('/agents/worker/task',
    task(w, { pauseAt: 'call' }));
  const again = [];
  w.realm.forms.length = 0;
  for (const one of [['worker', next.json.run, GATEWAY],
    ['helper', next.json.run, GATEWAY], ['worker', 'other', GATEWAY],
    ['worker', next.json.run, 'https://other.example']]) {
    const r = await w.at('/agents/' + one[0] + '/call', { run: one[1],
      url: w.origin + '/agent-lab/ai/v1/chat/completions',
      access: { audience: one[2] }, body: { model: 'small',
        messages: [{ role: 'user', content: 'hi' }] } });
    again.push(r.json.status + r.json.error);
  }
  t.equal(again.join() + w.realm.forms.length,
          '200,0no-such-token,0no-such-token,0no-such-token0',
          '7d. meanwhile it can use the token it has, and no other');
  w.realm.live = false;
  const on = await w.at('/agents/worker/task', { run: next.json.run });
  w.realm.live = true;
  const twice = await w.at('/agents/worker/task', { run: next.json.run });
  const last = (on.json.steps || []).slice(-1)[0] || {};
  t.check(on.json.status === 'failed' && on.json.answer === '' &&
    on.json.steps.filter(function (one) {
      return one.step === 'call' && !one.ok;
    }).length === 1 && last.step === 'model' && !last.ok &&
    on.json.steps.filter(function (one) {
      return one.step === 'token';
    }).length === 2 && twice.status === HttpStatus.BAD_REQUEST,
  '7c. going on, it carries the token it had, which the service and the ' +
    'model\'s gateway refuse; and it goes on once', on.text);
  w.realm.answer = function () {
    return { status: HttpStatus.INTERNAL_SERVER_ERROR };
  };
  const unasked = await w.at('/agents/worker/task', task(w, { tools: [{
    name: 'files', url: w.origin + '/agent-lab/mcp',
    access: { audience: GATEWAY, scope: 'lab.read' } }] }));
  w.realm.reset();
  t.check(unasked.json.status === 'failed' &&
    /could not be asked/.test(unasked.json.answer) &&
    !unasked.json.steps.some(function (one) {
      return one.step === 'model';
    }), '7f. where the realm does not answer, the person is told that it ' +
    'could not be asked, and the model is not', unasked.text);
  log.debug('Leaving waiting().');
}

// The agent alone: its model asks for two calls, and the first of them waits
// for a person.
async function approving(t) {
  log.debug('Entering approving().');
  const agent = Object.create(AgentAssistant.prototype);
  const made = [];
  let approved = false;
  agent.runs = new Map();
  agent.think = async function (run) {
    log.debug('Entering think().');
    log.debug('Leaving think().');
    return run.turns ? { content: 'both done' } : { tool_calls: [
      { id: 'one' }, { id: 'two' }] };
  };
  agent.act = async function (run, call) {
    log.debug('Entering act(). ' + call.id);
    made.push(call.id);
    run.steps.push({ step: 'call', reason: approved ? ''
      : 'approval-pending' });
    log.debug('Leaving act().');
    return approved ? 'done' : 'refused';
  };
  const run = { id: 'r', agent: { name: 'worker' }, asked: {}, steps: [],
                calls: [], turns: 0, answer: '', messages: [] };
  const held = await agent.go(run);
  t.check(held.status === 'waiting' && made.join() === 'one' &&
    agent.runs.get('r') === run && run.messages.length === 1,
  '7d. a call a person has to approve stops the task there, and the model ' +
    'is told nothing yet', JSON.stringify(held));
  approved = true;
  const on = await agent.go(run);
  t.check(on.status === 'done' && on.answer === 'both done' &&
    made.join() === 'one,one,two' && run.messages.filter(function (one) {
    return one.role === 'tool';
  }).length === 2, '7e. going on makes that call again, then the next, ' +
    'and asks the model once more', made.join());
  log.debug('Leaving approving().');
}

// The agent's own end of MCP 2026-07-28: a call answered "input required" is
// sent again as it was, with the state, and the next one without it.
async function again(t) {
  log.debug('Entering again().');
  const agent = Object.create(AgentAssistant.prototype);
  const sent = [];
  const client = new McpClient(async function (url, options) {
    const message = JSON.parse(options.body);
    sent.push({ headers: options.headers, params: message.params });
    return { status: HttpStatus.OK, headers: {}, text: JSON.stringify({
      jsonrpc: '2.0', id: message.id, result: sent.length === 1
        ? { resultType: 'input_required', requestState: 'kept' }
        : { resultType: 'complete', content: 'paid' } }) };
  }, 'http://gateway/mcp', { Authorization: 'Bearer x' }, '2026-07-28');
  const opened = await client.open();
  t.check(!!opened.result && !sent.length, '7g. there is no handshake in ' +
    'MCP 2026-07-28');
  const run = { steps: [], offered: [{ name: 'pay', place: 'tools',
                                       client: client }] };
  const asked = { function: { name: 'pay', arguments: '{"to":"Acme"}' } };
  await agent.act(run, asked);
  const said = await agent.act(run, asked);
  await agent.act(run, asked);
  t.check(run.steps[0].reason === 'approval-pending' && !run.steps[0].ok &&
    run.steps[1].ok && said === 'paid', '7g. "input required" is not the ' +
    'tool\'s answer', JSON.stringify(run.steps));
  t.check(sent.map(function (one) {
    return String(one.params.requestState);
  }).join() === 'undefined,kept,undefined' && sent.every(function (one) {
    return one.params.arguments.to === 'Acme' &&
      one.params._meta['io.modelcontextprotocol/protocolVersion'] ===
        '2026-07-28' && one.headers['MCP-Protocol-Version'] ===
        '2026-07-28' && one.headers['Mcp-Method'] === 'tools/call' &&
      one.headers['Mcp-Name'] === 'pay';
  }), '7g. the same call is sent again with its state, and each says its ' +
    'version', JSON.stringify(sent));
  log.debug('Leaving again().');
}

async function dialling(t, w) {
  log.debug('Entering dialling().');
  const r = await w.at('/agents/worker/task', task(w, { model: {
    url: 'http://127.0.0.1:9/v1', name: 'x', access: {} } }));
  t.check(r.status === HttpStatus.BAD_REQUEST && /dials only/.test(
    r.json.reason), '8. an agent dials only where it was told it may',
  r.text);
  log.debug('Leaving dialling().');
}

async function issuers(t, w) {
  log.debug('Entering issuers().');
  const set = await setup(w);
  const jwks = await (await fetch(w.origin +
    '/agent-lab/issuers/other/jwks')).json();
  w.realm.forms.length = 0;
  await w.at('/agents/worker/task', task(w, { subjectToken: undefined,
    assertion: { issuer: 'other', typ: 'oauth-wag+jwt',
                 claims: { sub: 'bot' } } }));
  const parts = w.realm.forms[0].get('assertion').split('.');
  const claims = JSON.parse(Buffer.from(parts[1], 'base64url'));
  // An outside issuer signs with ES384 (#3334).
  const ok = crypto.verify('sha384', Buffer.from(parts[0] + '.' + parts[1]),
    { key: crypto.createPublicKey({ key: jwks.keys[0], format: 'jwk' }),
      dsaEncoding: 'ieee-p1363' }, Buffer.from(parts[2], 'base64url'));
  t.check(ok && claims.iss === 'https://other.example' &&
    claims.sub === 'bot' && !jwks.keys[0].d &&
    JSON.stringify(set.json.issuers.other) === JSON.stringify(jwks),
  '9. an issuer signs as itself, and only its public key is answered',
  JSON.stringify(claims));
  log.debug('Leaving issuers().');
}

// A sign-in at the outside issuer, as its page and its token endpoint do it.
async function signedIn(w, more) {
  log.debug('Entering signedIn().');
  const at = w.origin + '/agent-lab/issuers/other';
  const verifier = crypto.randomBytes(32).toString('base64url');
  const asked = Object.assign({ response_type: 'code', client_id: 'worker',
    redirect_uri: w.origin + '/agent-lab/landed', state: 'st',
    code_challenge: crypto.createHash('sha256').update(verifier)
      .digest('base64url'), code_challenge_method: 'S256' }, more);
  const get = function (extra) {
    log.debug('Entering get().');
    log.debug('Leaving get().');
    return fetch(at + '/authorize?' + new URLSearchParams(Object.assign({},
      asked, extra)), { redirect: 'manual' });
  };
  const page = await get({});
  const text = await page.text();
  const went = await get({ person: 'alice-there' });
  const code = went.status === HttpStatus.FOUND ? new URL(
    went.headers.get('location')).searchParams.get('code') : '';
  const redeem = async function (extra) {
    log.debug('Entering redeem().');
    const r = await fetch(at + '/token', { method: 'POST',
      body: new URLSearchParams(Object.assign({ client_id: 'worker',
        grant_type: 'authorization_code', code: code,
        code_verifier: verifier }, extra)) });
    log.debug('Leaving redeem(). ' + r.status);
    return { status: r.status, json: await r.json() };
  };
  log.debug('Leaving signedIn().');
  return { page: page.status, text: text, went: went.status, redeem: redeem };
}

async function outside(t, w) {
  log.debug('Entering outside().');
  await setup(w, { issuers: [{ name: 'other',
    issuer: 'https://other.example', people: ['alice-there'] }] });
  const one = await signedIn(w);
  const got = await one.redeem();
  t.check(one.page === HttpStatus.OK && /Allow, as alice-there/.test(
    one.text) && got.json.id_token, '10a. a person signs in at the issuer',
  one.text);
  const wrong = [await one.redeem(),
    await (await signedIn(w)).redeem({ client_id: 'helper' }),
    await (await signedIn(w)).redeem({ code_verifier: 'x' })];
  const elsewhere = await signedIn(w, {
    redirect_uri: 'https://elsewhere.example/' });
  t.check(wrong.every(function (r) {
    return r.status === HttpStatus.BAD_REQUEST && !r.json.id_token;
  }) && elsewhere.page === HttpStatus.BAD_REQUEST &&
    elsewhere.went === HttpStatus.BAD_REQUEST,
  '10b. a code is good once, for its client and its verifier, and nobody ' +
    'is sent elsewhere', JSON.stringify([wrong, elsewhere]));
  const lab = w.origin + '/agent-lab';
  const routes = await w.at('/_outbound', { routes: [{ name: 'files',
    url: lab + '/services/files/mcp/' }] });
  const refused = await w.at('/_outbound', { routes: [{ name: 'files',
    url: 'http://127.0.0.1:9/' }] });
  t.check(routes.json.ok && refused.status === HttpStatus.BAD_REQUEST,
    '10c. an outbound route goes only where an agent may dial',
    refused.text);
  w.realm.forms.length = 0;
  const asked = function (identity) {
    log.debug('Entering asked().');
    log.debug('Leaving asked().');
    return task(w, { subjectToken: undefined, identity: Object.assign({
      issuer: 'other', token: got.json.id_token }, identity),
    tools: [{ name: 'files', url: lab + '/outbound/files',
      access: { audience: lab + '/services/files/mcp/',
                scope: 'lab.read' } }] });
  };
  const said = await w.at('/agents/worker/task', asked());
  const form = w.realm.forms[0];
  const claims = said.json.steps[0].claims;
  t.check(said.json.status === 'done' && form.get('grant_type') ===
      'urn:ietf:params:oauth:grant-type:jwt-bearer' &&
    claims.sub === 'alice-there' && claims.client_id === 'worker' &&
    claims.aud === w.realm.base && claims.iss === 'https://other.example',
  '10d. the agent redeems an assertion about that person, for itself',
  said.text);
  const rows = (await arrived(w)).rows.filter(function (row) {
    return row.party === 'outbound:files';
  });
  t.check(rows.length === 4 && rows.every(function (row) {
    return row.ok;
  }), '10e. and its requests leave by the outbound gateway',
  JSON.stringify(rows));
  for (const identity of [{ token: 'x' }, { client: 'helper' },
    { issuer: 'nobody' }]) {
    w.realm.forms.length = 0;
    const no = await w.at('/agents/worker/task', asked(identity));
    t.check(no.json.status !== 'done' && !w.realm.forms.length,
      '10f. with ' + JSON.stringify(identity) + ' there is no assertion',
      no.text);
  }
  log.debug('Leaving outside().');
}

async function bound(t, w) {
  log.debug('Entering bound().');
  await setup(w);
  const lab = w.origin + '/agent-lab';
  // As a realm binds a token to the key that was proven to it.
  w.realm.issue = function (form, proof) {
    const claims = { aud: form.get('resource'), scope: form.get('scope'),
      act: { sub: 'urn:uuid:w' }, relationshipId: 'd-1', sessionId: 's-1' };
    if (proof) {
      claims.cnf = { jkt: thumbprint(JSON.parse(Buffer.from(
        proof.split('.')[0], 'base64url')).jwk) };
    }
    return { claims: claims };
  };
  const asked = function (more) {
    log.debug('Entering asked().');
    log.debug('Leaving asked().');
    return Object.assign(task(w, { holds: true, subjectToken: undefined,
      assertion: { issuer: 'other', claims: {} },
      model: { url: lab + '/model/v1', name: 'small',
               access: { headers: { Authorization: 'Bearer ' + KEY } } },
      tools: [{ name: 'files', url: lab + '/mcp',
        access: { audience: GATEWAY, scope: 'lab.read' } }] }), more);
  };
  const good = await w.at('/agents/worker/task', asked());
  t.check(good.json.answer && good.json.answer.indexOf('a red one') > 0,
    '11a. a token bound to a key goes in with its proof', good.text);
  for (const proof of ['none', 'other', 'same']) {
    const no = await w.at('/agents/worker/task', asked({ proof: proof }));
    t.check(!/a red one/.test(no.text), '11b. and not with the proof ' +
      proof, no.text);
  }
  const plain = asked();
  plain.tools[0].access.scheme = 'Bearer';
  const bearer = await w.at('/agents/worker/task', plain);
  t.check(!/a red one/.test(bearer.text),
    '11c. nor as a plain bearer, proof or no proof', bearer.text);
  const direct = asked();
  direct.tools[0] = { name: 'files', url: lab + '/services/files/mcp/',
    access: { audience: lab + '/services/files/mcp/', scope: 'lab.read' } };
  const service = await w.at('/agents/worker/task', direct);
  t.check(/a red one/.test(service.text),
    '11d. a service it calls directly checks the proof itself', service.text);
  for (const proof of ['none', 'other', 'same']) {
    const no = await w.at('/agents/worker/task', Object.assign({}, direct,
      { proof: proof }));
    t.check(!/a red one/.test(no.text), '11d. and there it is not let in ' +
      'with the proof ' + proof, no.text);
  }
  w.realm.reset();

  const key = new AgentKey();
  const jkt = thumbprint(key.jwk);
  const url = 'https://gateway.example/mcp';
  const check = new ProofCheck();
  const shown = function (proof) {
    log.debug('Entering shown().');
    log.debug('Leaving shown().');
    return { proof: proof, method: 'POST', url: url };
  };
  const once = key.proof('POST', url, 'tok');
  t.equal(check.refusal('tok', jkt, shown(once)), '', '11e. a good proof');
  t.equal([once, key.proof('GET', url, 'tok'), key.proof('POST', url + '/x',
    'tok'), key.proof('POST', url, 'another'), key.proof('POST', url),
  new AgentKey().proof('POST', url, 'tok'), once.slice(0, -4) + 'AAAA', '',
  'a.b.c'].map(function (proof) {
    return check.refusal('tok', jkt, shown(proof));
  }).join(' '), 'proof-used proof-of-another-request ' +
    'proof-of-another-request proof-of-another-request ' +
    'proof-of-another-request another-key bad-proof no-proof bad-proof',
  '11f. and each that is not');
  const real = Date.now;
  Date.now = function () {
    return real() + 61 * 1000 * 2;
  };
  let late = '';
  try {
    late = check.refusal('tok', jkt, shown(once));
  } finally {
    Date.now = real;
  }
  t.equal(late, 'bad-proof', '11g. an old one is not good again when its id ' +
    'is forgotten');

  // A token a person approved takes the place of the one before it, and the
  // proof has to name the new one.
  const sent = [];
  const assistant = Object.create(AgentAssistant.prototype);
  assistant.dial = async function (to, options) {
    log.debug('Entering dial().');
    sent.push(options.headers);
    log.debug('Leaving dial().');
    return {};
  };
  const run = { asked: {}, key: key };
  const client = { headers: { Authorization: 'DPoP tok' }, access: {},
                   send: assistant.proving(run, 'tok') };
  assistant.present(run, { client: client }, 'approved');
  await client.send(url, { method: 'POST', headers: client.headers });
  t.equal(sent[0].Authorization + ' ' + check.refusal('approved', jkt,
    shown(sent[0].DPoP)), 'DPoP approved ', '11h. an approved token goes in ' +
    'with a proof of its own');
  log.debug('Leaving bound().');
}

// A Security Event Token of the realm's, posted as a transmitter posts it.
const EVENTS = 'urn:iya:sts:secevent:event-type:';
const STREAM = 'https://gateway.example/stream';

function push(w, event, more) {
  log.debug('Entering push(). ' + event.type);
  const asked = Object.assign({ authorization: 'Bearer stream',
    typ: 'secevent+jwt', aud: STREAM }, more);
  const now = Math.floor(Date.now() / 1000);
  const text = w.realm.sign({ aud: asked.aud, iss: asked.iss || w.realm.base,
    sub: undefined, exp: undefined, sub_id: event.subject || {
      format: 'complex', agent: { format: 'uri', uri: base.WORKER },
      session: event.session
        ? { format: 'opaque', id: event.session } : undefined },
    events: { [event.type]: Object.assign({ event_timestamp: now },
                                          event.said) } },
  asked.key, asked.typ);
  log.debug('Leaving push().');
  return w.at('/signals', text, { authorization: asked.authorization,
    'content-type': 'application/secevent+jwt' });
}

// A token for the gateway and one for its peer, issued together: which of them
// an event stops is told by when they were issued.
function both(w, more) {
  log.debug('Entering both().');
  log.debug('Leaving both().');
  return [w.realm.agent(GATEWAY, more), w.realm.agent(PEER, more)];
}

async function doors(w, tokens) {
  log.debug('Entering doors().');
  const send = async function (path, body, bearer) {
    log.debug('Entering send(). ' + path);
    const r = await w.at(path, body, { authorization: 'Bearer ' + bearer,
                                       'a2a-version': '1.0' });
    log.debug('Leaving send(). ' + r.status);
    return r.status;
  };
  const out = [
    await send('/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list' },
               tokens[0]),
    await send('/ai/v1/chat/completions', { model: 'small',
      messages: [{ role: 'user', content: 'hi' }] }, tokens[0]),
    await send('/a2a/helper', { jsonrpc: '2.0', id: '1',
      method: 'SendMessage', params: { message: { messageId: '1',
        role: 'ROLE_USER', parts: [{ text: 'hi' }] } } },
    tokens[1])].join();
  log.debug('Leaving doors(). ' + out);
  return out;
}

async function signals(t, w) {
  log.debug('Entering signals().');
  await setup(w);
  await w.at('/_peers', { peers: [{ name: 'helper', audience: PEER,
    agent: 'helper', task: { model: { url: w.origin +
      '/agent-lab/ai/v1', name: 'small',
    access: { audience: GATEWAY, scope: 'lab.read' } } } }] });
  const bad = await w.at('/_signals', { audience: STREAM });
  const listen = function () {
    log.debug('Entering listen().');
    log.debug('Leaving listen().');
    return w.at('/_signals', { audience: STREAM,
                               authorization: 'Bearer stream' });
  };
  t.check(bad.status === HttpStatus.BAD_REQUEST &&
    (await listen()).json.ok === true, '12a. a stream has an audience and ' +
    'a word', bad.text);
  const status = { type: EVENTS + 'agent-status-changed',
                   said: { current_status: 'suspended' } };
  const stranger = crypto.generateKeyPairSync('ec',
    { namedCurve: 'P-256' }).privateKey;
  const tokens = both(w);
  const token = tokens[0];
  const refused = [];
  for (const more of [{ authorization: 'Bearer other' }, { typ: 'JWT' },
    { key: stranger }, { iss: 'https://other.example' },
    { aud: 'https://other.example' }]) {
    const r = await push(w, status, more);
    refused.push(r.status + ' ' + r.json.err);
  }
  t.equal(refused.join(), ['401 authentication_failed',
    '400 invalid_request', '400 invalid_key', '400 invalid_issuer',
    '400 invalid_audience'].join(), '12b. what is not the realm\'s word on ' +
    'this stream is refused');
  t.equal(await doors(w, tokens), '200,200,200', '12c. and stops nobody');
  const each = {};
  const cases = {
    suspended: status,
    'let go on': { type: EVENTS + 'agent-status-changed',
                   said: { current_status: 'active' } },
    compromised: { type: EVENTS + 'agent-runtime-compromised' },
    'its delegation': { type: EVENTS + 'agent-delegation-changed',
      said: { delegation_id: 'd-1', change: 'revoked' } },
    'another delegation': { type: EVENTS + 'agent-delegation-changed',
      said: { delegation_id: 'd-9', change: 'revoked' } },
    'its session': { session: 's-1', type: 'https://schemas.openid.net/' +
      'secevent/caep/event-type/session-revoked' },
    'another session': { session: 's-9', type: 'https://schemas.openid.net/' +
      'secevent/caep/event-type/session-revoked' },
    'a hold': { type: EVENTS + 'agent-hold-changed',
      said: { change: 'placed' }, subject: { format: 'complex',
        user: { format: 'iss_sub', iss: w.realm.base, sub: 'alice' },
        agent_host: { format: 'opaque', id: 'h-1' } } } };
  for (const name of Object.keys(cases)) {
    await listen();
    const taken = await push(w, cases[name]);
    w.realm.questions.length = 0;
    w.realm.introspected.length = 0;
    each[name] = [taken.status, await doors(w, tokens),
      w.realm.questions.length + w.realm.introspected.length > 0].join(' ');
  }
  const stops = '202 401,401,401 false';
  const goes = '202 200,200,200 true';
  t.equal(JSON.stringify(each), JSON.stringify({ suspended: stops,
    'let go on': goes, compromised: stops, 'its delegation': stops,
    'another delegation': goes, 'its session': stops,
    'another session': goes, 'a hold': stops }),
  '12d. each event stops whom it is about at the three doors, and nobody is ' +
    'asked');
  const order = [];
  await listen();
  for (const [change, age] of [['suspended', 0], ['resumed', 0],
    ['suspended', 60], ['suspended', 0], ['resumed', 60]]) {
    await push(w, { type: EVENTS + 'agent-delegation-changed',
      said: { delegation_id: 'd-1', change: change, event_timestamp:
        Math.floor(Date.now() / 1000) - age } });
    order.push((await w.mcp(token, 'tools/list')).status);
  }
  t.equal(order.join(), '401,200,200,401,401', '12e. one let go on is taken ' +
    'again, and an event that comes late does not undo a newer one');
  await listen();
  await push(w, status);
  const later = w.realm.agent(GATEWAY, { iat: Math.floor(Date.now() / 1000) +
    2 });
  const again = await w.mcp(later, 'tools/list');
  t.equal(again.status, HttpStatus.OK, '12e. a token issued since is taken');
  await listen();
  w.realm.live = false;
  const shut = (await doors(w, tokens)).split(',').slice(1).join();
  await w.at('/_fault', { party: 'gateway', fault: 'signature-only' });
  const open = [await doors(w, tokens)];
  await push(w, status);
  const old = { exp: Math.floor(Date.now() / 1000) - 120 };
  open.push(await doors(w, tokens),
            await doors(w, both(w, old)));
  await w.at('/_fault', { party: 'gateway', fault: '' });
  open.push(await doors(w, tokens));
  w.realm.live = true;
  t.equal(shut, '401,401', '12f. told nothing, the model and the agent ' +
    'behind the gateway are shut by asking');
  t.equal(open.join(' '), '200,200,200 200,200,200 401,401,401 401,401,401',
          '12g. a gateway that checks a signature alone lets the agent on, ' +
          'told or not, until its token expires');
  const own = w.realm.agent(w.origin + '/agent-lab/services/files/mcp/');
  const called = [];
  w.realm.live = false;
  for (const fault of ['', 'signature-only', '']) {
    await w.at('/_fault', { party: 'service:files', fault: fault });
    called.push(!!(await call(w, own, 'find')).json.result);
  }
  w.realm.live = true;
  t.equal(called.join(), 'false,true,false', '12h. and so does a service ' +
    'that never asks');
  log.debug('Leaving signals().');
}

// A GSS Kerberos token in shape alone: its third field is the ticket.
function apReq(ticket) {
  log.debug('Entering apReq().');
  const der = function (tag, body) {
    return Buffer.concat([Buffer.from([tag, body.length]), body]);
  };
  log.debug('Leaving apReq().');
  return der(0x60, Buffer.concat([Buffer.from('06092a864886f712010202' +
    '0100', 'hex'), der(0x6e, der(0x30, Buffer.concat([
    der(0xa0, Buffer.from('020105', 'hex')),
    der(0xa3, Buffer.from(ticket)), der(0xa4, Buffer.from('proof'))])))]));
}

async function legacy(t, w) {
  log.debug('Entering legacy().');
  const own = w.origin + '/agent-lab/services/files/mcp/';
  const principal = 'HTTP/old.example.com@EXAMPLE.NET';
  const backend = { name: 'old', kind: 'kerberos', principal: principal,
    audience: 'https://old.example', keytab: Buffer.from('keys')
      .toString('base64'), records: { all: [{ id: '7', text: 'an old one' }] }
  };
  const services = [{ name: 'files', client: 'files', tools: [
    { name: 'find', scope: 'lab.read', operation: 'read', collection: 'all',
      backend: 'old' }] }];
  const bad = await setup(w, { services: services });
  const half = await setup(w, { services: services,
    backends: [Object.assign({}, backend, { keytab: '' })] });
  t.equal([bad.status, half.status].join(), '400,400', '13a. a back end ' +
    'there is not, and one of Kerberos with no key');
  await setup(w, { services: services, backends: [backend] });
  w.gss.files.length = 0;
  w.realm.issue = function (form) {
    w.realm.asked = form;
    return { raw: apReq('sealed').toString('base64url') };
  };
  const good = w.realm.agent(own);
  const from = (await arrived(w)).last;
  const done = await call(w, good, 'find');
  const rows = (await arrived(w, { after: from,
    secrets: { token: good } })).rows;
  const seen = rows.filter(function (row) {
    return row.party === 'backend:old';
  })[0] || {};
  const bus = rows.filter(function (row) {
    return row.party === 'bus';
  })[0] || {};
  const read = await fs.promises.readFile(w.gss.files[0], 'utf8');
  t.check(done.json.result.structuredContent.records[0].id === '7' &&
    seen.ok && seen.claims.sub === 'alice@EXAMPLE.NET' && bus.ok &&
    !seen.holds.length && !bus.holds.length && read === 'keys' &&
    Buffer.from(seen.ticket, 'base64').toString() === 'sealed' &&
    w.realm.asked.get('subject_token') === good &&
    w.realm.asked.get('resource') === 'https://old.example' &&
    /GSS_Kerberosv5_AP_REQ$/.test(w.realm.asked.get('requested_token_type')),
  '13b. the bridge asks for a ticket, and the back end sees who it is of',
  done.text + JSON.stringify(rows));
  const said = {};
  const why = async function (name) {
    log.debug('Entering why(). ' + name);
    const at = (await arrived(w)).last;
    const r = await call(w, good, 'find');
    const last = (await arrived(w, { after: at, party: 'backend:old' }))
      .rows[0];
    said[name] = [r.json.error.data.reason, (last || {}).why].join(' ');
    log.debug('Leaving why().');
  };
  w.gss.target = 'HTTP@other.example.com';
  await why('for another');
  w.gss.target = undefined;
  w.gss.refuses = true;
  await why('refused');
  w.gss.refuses = false;
  for (const party of ['bus', 'backend:old']) {
    await w.at('/_fault', { party: party, fault: 'down' });
    await why(party);
    await w.at('/_fault', { party: party, fault: '' });
  }
  w.realm.issue = function () {
    return { error: 'invalid_target' };
  };
  await why('not issued');
  t.equal(JSON.stringify(said), JSON.stringify({
    'for another': 'back-end-refused another-principal',
    refused: 'back-end-refused ticket-refused', bus: 'back-end-gone ',
    'backend:old': 'back-end-gone down', 'not issued': 'no-credential ' }),
  '13c. and what goes wrong is no answer');
  w.realm.reset();
  const straight = await w.at('/backends/old', '<x/>',
                              { authorization: 'Bearer ' + good });
  t.equal(straight.status + straight.headers.get('www-authenticate'),
          '401Negotiate', '13d. it takes no token');
  log.debug('Leaving legacy().');
}

// The realm's keys cannot be read: no door calls the token bad.
async function unread(t, w) {
  log.debug('Entering unread().');
  const helper = { name: 'helper', audience: PEER, agent: 'helper',
    task: { model: { url: w.origin + '/agent-lab/ai/v1', name: 'small',
      access: { audience: GATEWAY, scope: 'lab.read' } } } };
  const own = w.realm.agent(w.origin + '/agent-lab/services/files/mcp/');
  const ready = async function () {
    log.debug('Entering ready().');
    await setup(w);
    await w.at('/_peers', { peers: [helper] });
    await w.at('/_signals', { audience: STREAM,
                              authorization: 'Bearer stream' });
    log.debug('Leaving ready().');
  };
  const each = async function () {
    log.debug('Entering each().');
    const service = await rpc(w, own, { method: 'tools/list' });
    const peer = await w.at('/peers/helper', { jsonrpc: '2.0', id: 1,
      method: 'GetTask', params: { id: 'x' } }, { authorization: 'Bearer ' +
        w.realm.agent(PEER), 'a2a-version': '1.0' });
    const told = await push(w, { type: EVENTS + 'agent-status-changed',
      session: 'nobody\'s', said: { current_status: 'suspended' } });
    log.debug('Leaving each().');
    return [await doors(w, both(w)), service.status, peer.status,
            told.status].join();
  };
  await ready();
  t.equal(await each(), '200,200,200,200,200,202',
    '13a. with the realm\'s keys, each door takes what it is sent');
  w.realm.keysDown = true;
  await ready();
  t.equal(await each(), '200,503,503,503,503,503',
    '13b. without them, each says that it cannot now');
  const listed = await w.mcp(w.realm.agent(GATEWAY), 'tools/list');
  t.equal(((listed.json.error || {}).data || {}).reason, 'not-asked',
    '13b. and the MCP door says it in its answer');
  w.realm.keysDown = false;
  await ready();
  log.debug('Leaving unread().');
}

async function run(t) {
  log.debug('Entering run().');
  const w = await base.world();
  try {
    await setup(w);
    for (const part of [aTask, once, refusals, records, through, model,
      protocol, peers, waiting, approving, again, dialling, issuers, outside,
      bound, signals, legacy, unread]) {
      t.log.info('=== ' + part.name + ' ===');
      await part(t, w);
    }
  } finally {
    w.server.close();
    w.realm.server.close();
  }
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_lab_parties',
  describe: 'the parties of a whole scenario in the companion\'s agent lab ' +
    '(#3028): services, a model provider, agents and what reached each',
  run: run
};
