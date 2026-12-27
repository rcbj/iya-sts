// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_tool_audience.js
//
// ===========================================================================
// EACH TOOL HAS ITS OWN AUDIENCE (#3028, section 11), in process.
//
// The real projection, not a stub. A human token is refused at the
// tool even when its audience is that tool's, and a different
// audience does not change the refusal. A tool that names no
// audience still accepts an agent or a workload token. A tool that
// names one accepts only that audience: `audience` is read, and
// `aud` only when `audience` is absent. `Payroll` is not `payroll`.
// Acceptance adds no token, no scope and no authority.
// ===========================================================================

delete process.env.CONFIG_FILE;

const projection = require('../common/agent_projection');
const errorCodes = require('../common/error_codes');

const log = require('bunyan').createLogger({ name: 'agent_tool_audience',
  level: process.env.LOG_LEVEL || 'info' });

const NAME_AUDIENCE = 'Name the audience.';
const WRONG_AUDIENCE =
  'That audience is not the audience of this exchange.';
const HUMAN = 'A human token is not accepted at the tool.';
const BAD_AUDIENCE = 'STS-AGENT-0109';
const BAD_HUMAN = 'STS-AGENT-0111';
const TOOL = 'payroll';

function codeOf(result) {
  log.debug('Entering codeOf().');
  const code = errorCodes.codeOf(result);
  log.debug('Leaving codeOf().');
  return code;
}

function clean(result) {
  log.debug('Entering clean().');
  const text = JSON.stringify(result);
  log.debug('Leaving clean().');
  return text.indexOf('STS-') < 0;
}

function expect(t, result, code, sentence, what) {
  log.debug('Entering expect().');
  const errors = result && result.errors;
  t.check(codeOf(result) === code && result && result.ok === false &&
    errors && errors.length === 1 && errors[0] === sentence &&
    clean(result) && result.scopes === undefined,
    what, JSON.stringify(result));
  log.debug('Leaving expect().');
}

function humanToken(t) {
  log.debug('Entering humanToken().');
  const matched = projection.toolAccept({
    presentedKind: 'human',
    toolAudience: TOOL,
    audience: TOOL
  });
  const different = projection.toolAccept({
    presentedKind: 'human',
    toolAudience: TOOL,
    audience: 'other'
  });
  expect(t, matched, BAD_HUMAN, HUMAN,
    '1. a human token is refused even when the audience matches');
  expect(t, different, BAD_HUMAN, HUMAN,
    '2. a human token with another audience is still not 0109');
  t.check(codeOf(different) !== BAD_AUDIENCE,
    '2b. that refusal is not an audience refusal',
    codeOf(different));
  log.debug('Leaving humanToken().');
}

function unnamedTool(t) {
  log.debug('Entering unnamedTool().');
  const agent = projection.toolAccept({ presentedKind: 'agent' });
  const workload = projection.toolAccept({ presentedKind: 'workload' });
  const empty = projection.toolAccept({
    presentedKind: 'agent',
    toolAudience: ''
  });
  const spaces = projection.toolAccept({
    presentedKind: 'agent',
    toolAudience: '   '
  });
  t.check(agent.ok === true && workload.ok === true &&
    agent.errors === undefined && workload.errors === undefined &&
    clean(agent) && clean(workload),
    '3. an agent token and a workload token need no audience ' +
      'when the tool names none',
    JSON.stringify([agent, workload]));
  t.check(empty.ok === true && spaces.ok === true &&
    empty.errors === undefined && spaces.errors === undefined &&
    clean(empty) && clean(spaces),
    '11. a blank tool audience keeps today\'s permit',
    JSON.stringify([empty, spaces]));
  log.debug('Leaving unnamedTool().');
}

function matching(t) {
  log.debug('Entering matching().');
  const named = projection.toolAccept({
    presentedKind: 'agent',
    toolAudience: TOOL,
    audience: TOOL
  });
  const fromAud = projection.toolAccept({
    presentedKind: 'agent',
    toolAudience: TOOL,
    aud: TOOL
  });
  const listed = projection.toolAccept({
    presentedKind: 'agent',
    toolAudience: TOOL,
    audience: [' other ', TOOL]
  });
  t.check(named.ok === true && named.errors === undefined &&
    clean(named),
    '4. an agent token for this tool\'s audience is accepted',
    JSON.stringify(named));
  t.check(fromAud.ok === true && fromAud.errors === undefined &&
    clean(fromAud),
    '5. aud is the audience when the audience property is absent',
    JSON.stringify(fromAud));
  t.check(listed.ok === true && listed.errors === undefined &&
    clean(listed),
    '10. one trimmed audience in the list is enough',
    JSON.stringify(listed));
  log.debug('Leaving matching().');
}

function mismatched(t) {
  log.debug('Entering mismatched().');
  const wins = projection.toolAccept({
    presentedKind: 'agent',
    toolAudience: TOOL,
    audience: 'other',
    aud: TOOL
  });
  const missing = projection.toolAccept({
    presentedKind: 'agent',
    toolAudience: TOOL
  });
  const blank = projection.toolAccept({
    presentedKind: 'agent',
    toolAudience: TOOL,
    audience: '  '
  });
  const blankAud = projection.toolAccept({
    presentedKind: 'agent',
    toolAudience: TOOL,
    audience: '  ',
    aud: TOOL
  });
  const folded = projection.toolAccept({
    presentedKind: 'agent',
    toolAudience: TOOL,
    audience: 'Payroll'
  });
  const wider = projection.toolAccept({
    presentedKind: 'workload',
    toolAudience: TOOL,
    audience: 'payroll.read'
  });
  expect(t, wins, BAD_AUDIENCE, WRONG_AUDIENCE,
    '6. audience is read and aud is not, so another audience ' +
      'is refused');
  expect(t, missing, BAD_AUDIENCE, NAME_AUDIENCE,
    '7. a tool that names an audience refuses a token that names ' +
      'none');
  expect(t, blank, BAD_AUDIENCE, NAME_AUDIENCE,
    '8. a blank audience is a missing audience');
  expect(t, blankAud, BAD_AUDIENCE, NAME_AUDIENCE,
    '8b. a blank audience is not filled in from aud');
  expect(t, folded, BAD_AUDIENCE, WRONG_AUDIENCE,
    '9. Payroll is not payroll');
  expect(t, wider, BAD_AUDIENCE, WRONG_AUDIENCE,
    '12. payroll.read is not this tool\'s audience');
  log.debug('Leaving mismatched().');
}

function hiddenCode(t) {
  log.debug('Entering hiddenCode().');
  const refused = projection.toolAccept({
    presentedKind: 'agent',
    toolAudience: TOOL,
    audience: 'other'
  });
  const text = JSON.stringify(refused);
  t.check(text.indexOf('STS-AGENT-0109') < 0 &&
    codeOf(refused) === BAD_AUDIENCE,
    '13. STS-AGENT-0109 is marked and is not an enumerable field',
    text + ' ' + codeOf(refused));
  log.debug('Leaving hiddenCode().');
}

function noGrant(t) {
  log.debug('Entering noGrant().');
  const accepted = projection.toolAccept({
    presentedKind: 'agent',
    toolAudience: TOOL,
    audience: TOOL
  });
  const text = JSON.stringify(accepted);
  t.check(accepted.ok === true && accepted.errors === undefined &&
    accepted.token === undefined && accepted.scopes === undefined &&
    accepted.authority !== true && text.indexOf('token') < 0 &&
    text.indexOf('scope') < 0 &&
    text.indexOf('"authority":true') < 0 &&
    text.indexOf('STS-') < 0,
    '14. acceptance grants no token, scope list or authority',
    text);
  log.debug('Leaving noGrant().');
}

function run(t) {
  log.debug('Entering run().');
  t.log.info('=== 1. a human token is still refused ===');
  humanToken(t);
  t.log.info('=== 2. no tool audience keeps today\'s permit ===');
  unnamedTool(t);
  t.log.info('=== 3. this tool\'s audience ===');
  matching(t);
  t.log.info('=== 4. another audience is refused ===');
  mismatched(t);
  t.log.info('=== 5. the code is not in the answer ===');
  hiddenCode(t);
  t.log.info('=== 6. acceptance is not a grant ===');
  noGrant(t);
  log.debug('Leaving run().');
}

module.exports = {
  name: 'agent_tool_audience',
  describe: 'Each tool has its own audience (#3028): a token for ' +
    'another audience is refused, and a human token still is',
  run: run
};
