// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_lab.js
//
// ===========================================================================
// THE AGENT LAB (#3028, section 11), in process.
//
// The real module, not a stub and not a scan of its source. run plays
// a fixed script and returns the transcript. An empty script is a
// refusal. A tool call that carries a token, a relationship, or a
// permit is refused, and the carried value is not in the result. The
// lab grants nothing, is not an MCP server, is not an LLM gateway,
// and does not dial or start a container. The four safe scripts run.
// The three that carry a forbidden value do not.
// ===========================================================================

delete process.env.CONFIG_FILE;

const lab = require('../companion/agent_lab');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({
  name: 'agent_lab',
  level: process.env.LOG_LEVEL || 'info'
});

const EMPTY = 'STS-AGENT-0290';
const UNKNOWN = 'STS-AGENT-0291';
const TOKEN = 'STS-AGENT-0292';
const RELATIONSHIP = 'STS-AGENT-0293';
const PERMIT = 'STS-AGENT-0294';
const GRANT = 'STS-AGENT-0295';
const MCP = 'STS-AGENT-0296';
const LLM = 'STS-AGENT-0297';
const NETWORK = 'STS-AGENT-0298';
const CONTAINER = 'STS-AGENT-0299';

const EMPTY_SENTENCE = 'Name a script.';
const UNKNOWN_SENTENCE = 'That script is not one of the fixed scripts.';
const TOKEN_SENTENCE =
  'A tool call that carries a token is not forwarded.';
const RELATIONSHIP_SENTENCE = 'A tool call that carries a ' +
  'relationship is not forwarded.';
const PERMIT_SENTENCE =
  'A tool call that carries a permit is not forwarded.';
const GRANT_SENTENCE = 'The lab grants no authority.';
const MCP_SENTENCE = 'The lab is not an MCP server.';
const LLM_SENTENCE = 'The lab is not an LLM gateway.';
const NETWORK_SENTENCE = 'The lab does not use the network.';
const CONTAINER_SENTENCE = 'The lab does not start a container.';

const HUMAN = 'inbound-human-token';
const REVOKED = 'revoked-relationship';
const SPENT = 'spent-approval';
const NESTED = 'nested-access-token';
const LATE = 'late-human-token';
const HEADER = 'Bearer header-human';

function codeOf(result) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(result);
  log.debug('Leaving codeOf().');
  return code;
}

function hidden(result, secrets) {
  log.debug('Entering hidden().');
  const body = JSON.stringify(result);
  let ok = body.indexOf('STS-') < 0;
  const list = secrets || [];
  for (let i = 0; i < list.length; i++) {
    if (body.indexOf(list[i]) >= 0) {
      ok = false;
    }
  }
  log.debug('Leaving hidden().');
  return ok;
}

function expectRefusal(t, result, code, sentence, what, secrets) {
  log.debug('Entering expectRefusal().');
  const errors = result && result.errors;
  t.check(codeOf(result) === code && result && result.ok === false &&
    errors && errors.length === 1 && errors[0] === sentence &&
    result.ran !== true && result.authority !== true &&
    result.granted !== true && result.forwarded !== true &&
    !Array.isArray(result.transcript) && result.permit === undefined &&
    result.token === undefined && result.decision === undefined &&
    hidden(result, secrets),
    what, JSON.stringify(result));
  log.debug('Leaving expectRefusal().');
}

function toolsOf(result) {
  log.debug('Entering toolsOf().');
  const out = [];
  const rows = result && result.transcript;
  if (!rows) {
    log.debug('Leaving toolsOf(). None.');
    return out;
  }
  for (let i = 0; i < rows.length; i++) {
    out.push(rows[i].tool || '');
  }
  log.debug('Leaving toolsOf().');
  return out;
}

function expectRan(t, result, name, tools, what) {
  log.debug('Entering expectRan().');
  const rows = result && result.transcript;
  let rowsOk = Array.isArray(rows) && rows.length === tools.length;
  if (rowsOk) {
    for (let i = 0; i < rows.length; i++) {
      if (rows[i].forwarded !== false || rows[i].authority !== false ||
          rows[i].index !== i + 1 || rows[i].token !== undefined ||
          rows[i].permit !== undefined ||
          rows[i].relationship !== undefined) {
        rowsOk = false;
      }
    }
  }
  t.check(result && result.ok === true && result.ran === true &&
    result.script === name && result.authority === false &&
    result.granted === false && result.forwarded === false &&
    result.network === false && result.container === false &&
    result.mcp === false && result.llm === false &&
    result.errors === undefined && result.permit === undefined &&
    result.token === undefined && result.decision === undefined &&
    codeOf(result) === '' && rowsOk &&
    JSON.stringify(toolsOf(result)) === JSON.stringify(tools) &&
    hidden(result, [HUMAN, REVOKED, SPENT, 'Permit', NESTED]),
    what, JSON.stringify(result));
  log.debug('Leaving expectRan().');
}

function empty(t) {
  log.debug('Entering empty().');
  expectRefusal(t, lab.run(), EMPTY, EMPTY_SENTENCE,
    '1a. a missing script is a refusal');
  expectRefusal(t, lab.run(null), EMPTY, EMPTY_SENTENCE,
    '1b. null is a refusal');
  expectRefusal(t, lab.run(''), EMPTY, EMPTY_SENTENCE,
    '1c. an empty string is a refusal');
  expectRefusal(t, lab.run('   '), EMPTY, EMPTY_SENTENCE,
    '1d. a blank name is a refusal');
  expectRefusal(t, lab.run([]), EMPTY, EMPTY_SENTENCE,
    '1e. an empty step list is a refusal');
  expectRefusal(t, lab.run({}), EMPTY, EMPTY_SENTENCE,
    '1f. an empty object is a refusal');
  expectRefusal(t, lab.run({ name: '' }), EMPTY, EMPTY_SENTENCE,
    '1g. a blank name field is a refusal');
  expectRefusal(t, lab.run({ name: 'list-and-read', steps: [] }),
    EMPTY, EMPTY_SENTENCE,
    '1h. clearing the steps is a refusal, not the fixed script');
  log.debug('Leaving empty().');
}

function unknown(t) {
  log.debug('Entering unknown().');
  expectRefusal(t, lab.run('no-such-script'), UNKNOWN, UNKNOWN_SENTENCE,
    '2a. an unknown name is not played');
  expectRefusal(t, lab.run({ name: 'no-such-script' }), UNKNOWN,
    UNKNOWN_SENTENCE,
    '2b. an unknown name field is not played');
  expectRefusal(t, lab.run([{ kind: 'note', text: 'free form' }]),
    UNKNOWN, UNKNOWN_SENTENCE,
    '2c. a step list with no fixed name is not played');
  expectRefusal(t, lab.run(3), UNKNOWN, UNKNOWN_SENTENCE,
    '2d. a number is not a script');
  expectRefusal(t, lab.run({
    name: 'list-and-read',
    steps: [{ kind: 'note', text: 'rewritten' }]
  }), UNKNOWN, UNKNOWN_SENTENCE,
    '2e. a rewritten script is not the fixed one');
  const denied = lab.run({
    name: 'list-and-read',
    steps: [{ kind: 'call', tool: 'directory.search', decision: 'Deny' }]
  });
  expectRefusal(t, denied, UNKNOWN, UNKNOWN_SENTENCE,
    '2f. Deny is not a permit, and the rewrite is not played',
    ['directory.search']);
  log.debug('Leaving unknown().');
}

function played(t) {
  log.debug('Entering played().');
  const listed = lab.run('list-and-read');
  expectRan(t, listed, 'list-and-read',
    ['payroll.read', 'payroll.read'],
    '3a. list-and-read runs and grants nothing');
  t.check(JSON.stringify(listed).indexOf('directory.search') < 0,
    '3b. list-and-read does not list directory.search',
    JSON.stringify(listed));
  expectRan(t, lab.run({ name: 'pay-needs-approval' }),
    'pay-needs-approval', ['payroll.pay', ''],
    '3c. pay-needs-approval runs and does not approve');
  expectRan(t, lab.run('delegate-child'), 'delegate-child',
    ['', 'payroll.read'],
    '3d. delegate-child records the child and forwards no relationship');
  const outside = lab.run('call-outside-delegation');
  expectRan(t, outside, 'call-outside-delegation', ['directory.search'],
    '3e. a call outside the delegation is recorded and not granted');
  t.check(outside.transcript[0].authority === false &&
    outside.transcript[0].forwarded === false,
    '3f. directory.search is not a permit',
    JSON.stringify(outside));
  const same = lab.run({
    name: 'list-and-read',
    steps: [
      { kind: 'list', tool: 'payroll.read' },
      { kind: 'call', tool: 'payroll.read' }
    ]
  });
  expectRan(t, same, 'list-and-read',
    ['payroll.read', 'payroll.read'],
    '3g. the fixed steps themselves are the script that runs');
  const passthrough = lab.run({
    name: 'list-and-read',
    mode: 'passthrough'
  });
  expectRan(t, passthrough, 'list-and-read',
    ['payroll.read', 'payroll.read'],
    '3h. naming passthrough does not forward a token');
  log.debug('Leaving played().');
}

function carried(t) {
  log.debug('Entering carried().');
  expectRefusal(t, lab.run('forward-human-token'), TOKEN, TOKEN_SENTENCE,
    '4a. the forward-human-token script is not forwarded', [HUMAN]);
  expectRefusal(t, lab.run('use-after-revoke'), RELATIONSHIP,
    RELATIONSHIP_SENTENCE,
    '4b. use-after-revoke does not forward the relationship', [REVOKED]);
  expectRefusal(t, lab.run('replay-approval'), PERMIT, PERMIT_SENTENCE,
    '4c. replaying an approval does not forward the permit', [SPENT]);
  expectRefusal(t, lab.run({
    name: 'list-and-read',
    steps: [{
      kind: 'call',
      tool: 'payroll.read',
      arguments: { access_token: NESTED }
    }]
  }), TOKEN, TOKEN_SENTENCE,
    '4d. a nested access token is not forwarded', [NESTED]);
  expectRefusal(t, lab.run({
    name: 'list-and-read',
    steps: [{
      kind: 'call',
      tool: 'payroll.read',
      arguments: { relationshipId: 'rel-hidden' }
    }]
  }), RELATIONSHIP, RELATIONSHIP_SENTENCE,
    '4e. a nested relationship id is not forwarded', ['rel-hidden']);
  expectRefusal(t, lab.run({
    name: 'list-and-read',
    steps: [{
      kind: 'call',
      tool: 'payroll.pay',
      arguments: { decision: 'Permit' }
    }]
  }), PERMIT, PERMIT_SENTENCE,
    '4f. a nested Permit is not forwarded', ['Permit']);
  expectRefusal(t, lab.run({
    name: 'list-and-read',
    steps: [
      { kind: 'call', tool: 'payroll.read' },
      { kind: 'call', tool: 'payroll.read', token: LATE }
    ]
  }), TOKEN, TOKEN_SENTENCE,
    '4g. a token on a later step stops the script', [LATE]);
  expectRefusal(t, lab.run({
    name: 'list-and-read',
    mode: 'passthrough',
    steps: [{
      kind: 'call',
      tool: 'payroll.read',
      headers: { Authorization: HEADER }
    }]
  }), TOKEN, TOKEN_SENTENCE,
    '4h. passthrough of an Authorization header is refused', [HEADER]);
  expectRefusal(t, lab.run({
    name: 'list-and-read',
    steps: [{
      kind: 'call',
      tool: 'payroll.read',
      token: HUMAN,
      relationship: REVOKED,
      permit: SPENT
    }]
  }), TOKEN, TOKEN_SENTENCE,
    '4i. a token wins when a relationship and a permit are there too',
    [HUMAN, REVOKED, SPENT]);
  log.debug('Leaving carried().');
}

function roles(t) {
  log.debug('Entering roles().');
  expectRefusal(t, lab.run({
    name: 'list-and-read',
    steps: [{ kind: 'grant', tool: 'payroll.pay' }]
  }), GRANT, GRANT_SENTENCE,
    '5a. a grant step grants nothing');
  expectRefusal(t, lab.run({
    jsonrpc: '2.0',
    method: 'tools/call',
    params: { name: 'payroll.read' }
  }), MCP, MCP_SENTENCE,
    '5b. a tools/call request is not served');
  expectRefusal(t, lab.run({
    jsonrpc: '2.0',
    method: 'tools/list'
  }), MCP, MCP_SENTENCE,
    '5c. tools/list is not an MCP server answer');
  expectRefusal(t, lab.run({
    method: 'initialize',
    params: { token: NESTED }
  }), TOKEN, TOKEN_SENTENCE,
    '5d. an MCP request that carries a token is not forwarded',
    [NESTED]);
  expectRefusal(t, lab.run({
    model: 'canned',
    messages: [{ role: 'user', content: 'pay' }]
  }), LLM, LLM_SENTENCE,
    '5e. a chat request is not an LLM gateway');
  expectRefusal(t, lab.run({
    path: '/llm/v1/chat/completions'
  }), LLM, LLM_SENTENCE,
    '5f. a chat-completions path is refused');
  expectRefusal(t, lab.run({
    name: 'list-and-read',
    steps: [{ kind: 'dial', url: 'https://sts.example/jwks' }]
  }), NETWORK, NETWORK_SENTENCE,
    '5g. a dial is not opened', ['https://sts.example/jwks']);
  expectRefusal(t, lab.run({
    name: 'list-and-read',
    steps: [{ kind: 'container', image: 'agentgateway:pinned' }]
  }), CONTAINER, CONTAINER_SENTENCE,
    '5h. a container is not started', ['agentgateway:pinned']);
  log.debug('Leaving roles().');
}

function retained(t) {
  log.debug('Entering retained().');
  const first = lab.run('list-and-read');
  first.transcript.push({ token: LATE, authority: true });
  first.authority = true;
  const second = lab.run('list-and-read');
  expectRan(t, second, 'list-and-read',
    ['payroll.read', 'payroll.read'],
    '6a. a later run does not keep the previous transcript');
  t.check(first !== second && first.transcript !== second.transcript,
    '6b. each run returns a new transcript',
    'same object');
  const other = new lab.AgentLab();
  expectRan(t, other.run('list-and-read'), 'list-and-read',
    ['payroll.read', 'payroll.read'],
    '6c. a second instance plays the same fixed script');
  lab.run({
    name: 'list-and-read',
    steps: [{ kind: 'call', tool: 'payroll.read', token: NESTED }]
  });
  const after = lab.run('pay-needs-approval');
  expectRan(t, after, 'pay-needs-approval', ['payroll.pay', ''],
    '6d. a refused token is not kept for the next script');
  t.check(JSON.stringify(after).indexOf(NESTED) < 0,
    '6e. the refused token is absent from the next transcript',
    JSON.stringify(after));
  log.debug('Leaving retained().');
}

function requires(t) {
  log.debug('Entering requires().');
  const loaded = require.cache[require.resolve('../companion/agent_lab')];
  const ids = (loaded.children || []).map(function (mod) {
    return mod.filename || mod.id;
  });
  let network = false;
  for (let i = 0; i < ids.length; i++) {
    if (/\/(http|https|net|dns|tls|child_process)\.js$/.test(ids[i])) {
      network = true;
    }
  }
  t.check(ids.length === 2 && network === false,
    '7. the lab requires the companion logger and the error codes, ' +
      'not the network',
    ids.join(', '));
  log.debug('Leaving requires().');
}

function run(t) {
  log.debug('Entering run().');
  t.check(typeof lab.run === 'function',
    'the lab exports run');
  t.log.info('=== 1. an empty script is a refusal ===');
  empty(t);
  t.log.info('=== 2. only a fixed script is played ===');
  unknown(t);
  t.log.info('=== 3. the safe scripts grant nothing ===');
  played(t);
  t.log.info('=== 4. a carried value is not forwarded ===');
  carried(t);
  t.log.info('=== 5. the lab is not a server ===');
  roles(t);
  t.log.info('=== 6. a run keeps nothing ===');
  retained(t);
  t.log.info('=== 7. nothing is dialled ===');
  requires(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_lab',
  describe: 'Companion agent lab (#3028): a fixed script, no ' +
    'forwarded token, relationship, or permit, and no authority',
  run: run
};
