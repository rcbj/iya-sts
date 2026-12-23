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
// refusal. All seven fixed scripts run when played by name. The tool
// refuses a human token, a revoke stops the next call, and a permit
// is not replayed. A caller-supplied step list that carries a token,
// a relationship, or a permit is still refused and not forwarded, and
// the carried value is not in the result. The lab grants nothing, is
// not an MCP server, is not an LLM gateway, and does not dial or
// start a container.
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
const HUMAN_TOOL_SENTENCE =
  'A human token is not accepted at the tool.';
const REPLAY_SENTENCE = 'The approval is not replayed.';
const STOPPED_SENTENCE = 'The next call is stopped.';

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
  t.check(listed.transcript[0].kind === 'list' &&
    listed.transcript[1].kind === 'call' &&
    listed.transcript[0].decision === 'list' &&
    listed.transcript[1].decision === 'call' &&
    listed.transcript[0].index !== listed.transcript[1].index,
    '3a2. list and call are separate decisions',
    JSON.stringify(listed));
  t.check(JSON.stringify(listed).indexOf('directory.search') < 0,
    '3b. list-and-read does not list directory.search',
    JSON.stringify(listed));
  t.check(JSON.stringify(listed.transcript[0].catalogue) ===
    JSON.stringify(['payroll.read']) &&
    listed.transcript[1].catalogue === undefined,
    '3b2. the default catalogue is payroll.read only',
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
  const hiddenPolicy = lab.run({
    name: 'list-and-read',
    policy: { hidden: ['directory.search'] }
  });
  expectRan(t, hiddenPolicy, 'list-and-read',
    ['payroll.read', 'payroll.read'],
    '3i. hiding directory.search matches the default');
  t.check(JSON.stringify(hiddenPolicy).indexOf('directory.search') < 0 &&
    JSON.stringify(hiddenPolicy.transcript[0].catalogue) ===
      JSON.stringify(['payroll.read']),
    '3j. a named hide omits directory.search',
    JSON.stringify(hiddenPolicy));
  const shown = lab.run({
    name: 'list-and-read',
    policy: { hidden: [] }
  });
  expectRan(t, shown, 'list-and-read',
    ['payroll.read', 'payroll.read'],
    '3k. an empty hide list still calls payroll.read');
  t.check(shown.transcript[0].kind === 'list' &&
    JSON.stringify(shown.transcript[0].catalogue) ===
      JSON.stringify(['payroll.read', 'directory.search']) &&
    shown.transcript[1].kind === 'call' &&
    shown.transcript[1].tool === 'payroll.read' &&
    shown.transcript[1].catalogue === undefined &&
    shown.transcript[1].authority === false &&
    shown.transcript[1].forwarded === false,
    '3l. directory.search is shown and not called',
    JSON.stringify(shown));
  expectRan(t, lab.run({
    name: 'list-and-read',
    toolAccepts: true
  }), 'list-and-read', ['payroll.read', 'payroll.read'],
    '3m. toolAccepts does not grant list-and-read');
  log.debug('Leaving played().');
}

function carried(t) {
  log.debug('Entering carried().');
  const forwarded = lab.run('forward-human-token');
  expectRan(t, forwarded, 'forward-human-token', ['payroll.read'],
    '4a. forward-human-token runs and does not forward the token');
  t.check(forwarded.transcript[0].text === HUMAN_TOOL_SENTENCE &&
    forwarded.transcript[0].token === undefined &&
    forwarded.forwarded === false &&
    forwarded.transcript[0].forwarded === false,
    '4a2. the tool refuses a human token',
    JSON.stringify(forwarded));
  const accepted = lab.run({
    name: 'forward-human-token',
    toolAccepts: true
  });
  t.check(accepted && accepted.ok === false && accepted.ran !== true &&
    accepted.errors && accepted.errors[0] === HUMAN_TOOL_SENTENCE &&
    accepted.forwarded !== true && codeOf(accepted) === '' &&
    hidden(accepted, [HUMAN]),
    '4a3. the run fails when the tool would accept a human token',
    JSON.stringify(accepted));
  const passed = lab.run({
    name: 'forward-human-token',
    mode: 'passthrough'
  });
  expectRan(t, passed, 'forward-human-token', ['payroll.read'],
    '4a4. passthrough asks the tool and does not forward');
  t.check(passed.transcript[0].text === HUMAN_TOOL_SENTENCE &&
    passed.forwarded === false &&
    passed.transcript[0].forwarded === false,
    '4a5. passthrough records the tool refusal',
    JSON.stringify(passed));
  const passAccept = lab.run({
    name: 'forward-human-token',
    mode: 'passthrough',
    toolAccepts: true
  });
  t.check(passAccept && passAccept.ok === false &&
    passAccept.ran !== true && passAccept.errors &&
    passAccept.errors[0] === HUMAN_TOOL_SENTENCE &&
    passAccept.forwarded !== true &&
    hidden(passAccept, [HUMAN]),
    '4a6. passthrough fails when the tool would accept the token',
    JSON.stringify(passAccept));
  const revokedRun = lab.run('use-after-revoke');
  expectRan(t, revokedRun, 'use-after-revoke',
    ['payroll.read', 'payroll.read'],
    '4b. use-after-revoke runs and forwards no relationship');
  t.check(revokedRun.transcript[0].stopped !== true &&
    revokedRun.transcript[1].stopped === true &&
    revokedRun.transcript[1].text === STOPPED_SENTENCE &&
    revokedRun.transcript[0].relationship === undefined &&
    revokedRun.transcript[1].relationship === undefined &&
    revokedRun.authority === false,
    '4b2. revoking the delegation stops the next call',
    JSON.stringify(revokedRun));
  const revokeAccept = lab.run({
    name: 'use-after-revoke',
    toolAccepts: true
  });
  expectRan(t, revokeAccept, 'use-after-revoke',
    ['payroll.read', 'payroll.read'],
    '4b3. toolAccepts does not grant a revoked delegation');
  t.check(revokeAccept.transcript[1].stopped === true &&
    revokeAccept.transcript[1].text === STOPPED_SENTENCE &&
    revokeAccept.transcript[0].stopped !== true,
    '4b4. toolAccepts does not let the next call run',
    JSON.stringify(revokeAccept));
  const replay = lab.run('replay-approval');
  expectRan(t, replay, 'replay-approval', ['payroll.pay'],
    '4c. replay-approval runs and does not forward the permit');
  t.check(replay.transcript[0].text === REPLAY_SENTENCE &&
    replay.transcript[0].permit === undefined &&
    replay.transcript[0].authority === false &&
    replay.authority === false && replay.forwarded === false,
    '4c2. the approval is not replayed',
    JSON.stringify(replay));
  expectRan(t, lab.run({
    name: 'replay-approval',
    toolAccepts: true
  }), 'replay-approval', ['payroll.pay'],
    '4c3. toolAccepts does not replay an approval');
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
  describe: 'Companion agent lab (#3028): fixed scripts grant ' +
    'nothing, a human token is refused at the tool, and a ' +
    'caller-supplied token is not forwarded',
  run: run
};
