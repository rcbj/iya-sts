// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_risk_nodes.js
//
// ===========================================================================
// THE RISK OF AN AGENT IS ONE SET OF ROWS FOR EVERY NODE (#3028, section 15).
// This process is one node and `tools/two_node_store.js`'s other hand is the
// other, over one database.
//
//   A  both stores are declared when the service loads
//   B  an assessment made at the other node is this node's too, and what is
//      made here after it is newer, though this node's clock may be behind
//   C  two that are made at once are both kept, and the higher counts
//   D  an agent marked at the other node is marked here, and this node's own
//      older row arriving late does not take the mark off
// ===========================================================================

const harness = require('./tools/two_node_store');

const log = require('bunyan').createLogger({ name: 'agent_risk_nodes',
  level: process.env.LOG_LEVEL || 'info' });

const ASSESSMENTS = 'risk.agentAssessments';
const MARKS = 'risk.agentCompromises';
const AGENT = '11111111-1111-4111-8111-111111111111';
const ASSERTIONS = 9;

function row(id, score, sequence) {
  log.debug('Entering row().');
  log.debug('Leaving row().');
  return { id: id, agent: AGENT, score: score, source: 'service',
    signals: [], reason: '', by: '', sessionId: '', settles: false,
    sequence: sequence, at: Date.now() };
}

async function assessments(t, node) {
  log.debug('Entering assessments().');
  const facts = require('../risk/agent_facts');
  const first = facts.record({ subject: AGENT, score: 1, source: 'service' });
  await node.minted.flush();
  t.equal(node.stored(ASSESSMENTS, first.assessmentId).score, 1,
    'B. an assessment made here is in the store');
  // The other node's clock is an hour ahead.
  const ahead = first.sequence + 3600000;
  node.write(ASSESSMENTS, 'there-1', row('there-1', 10, ahead));
  await node.arrives(ASSESSMENTS, 'there-1');
  t.check(facts.standing(AGENT).assessmentId === 'there-1' &&
    facts.standing(AGENT).level === 'HIGH',
  'B. one made at the other node counts here');
  const next = facts.record({ subject: AGENT, score: 1, source: 'service' });
  t.check(next.sequence > ahead && facts.standing(AGENT).level === 'LOW',
    'B. and the one made here after it is the newer', JSON.stringify(next));
  await node.minted.flush();
  node.write(ASSESSMENTS, 'there-2', row('there-2', 10, next.sequence));
  await node.arrives(ASSESSMENTS, 'there-2');
  t.check(facts.history(AGENT).length === 4 &&
    facts.standing(AGENT).assessmentId === 'there-2',
  'C. two at once are both kept, and the higher counts',
  JSON.stringify(facts.history(AGENT)));
  log.debug('Leaving assessments().');
}

async function marks(t, node) {
  log.debug('Entering marks().');
  const facts = require('../risk/agent_facts');
  facts.compromise({ subject: AGENT });
  facts.clearCompromise({ subject: AGENT });
  await node.minted.flush();
  const mine = node.stored(MARKS, AGENT);
  node.write(MARKS, AGENT, Object.assign({}, mine, { marked: true,
    rev: mine.rev + 1, source: 'the other node' }));
  await node.arrives(MARKS, AGENT);
  t.equal(facts.compromised(AGENT), true,
    'D. an agent marked at the other node is marked here');
  node.write(MARKS, AGENT, mine);
  await node.arrives(MARKS, AGENT);
  t.equal(facts.compromised(AGENT), true,
    'D. an older row arriving late does not take it off');
  // Its members in another order, so that no comparison of the text decides.
  node.write(MARKS, AGENT, Object.assign({ source: 'z', reason: 'z' }, mine,
    { marked: false, rev: mine.rev + 1 }));
  await node.arrives(MARKS, AGENT);
  t.equal(facts.compromised(AGENT), true,
    'D. nor does one that was cleared at the same moment');
  log.debug('Leaving marks().');
}

async function body(t, node) {
  log.debug('Entering body().');
  require('../common/protocol_stack');
  const declared = require('../common/realms').handles()
    .map((one) => one.handle);
  [ASSESSMENTS, MARKS].forEach(function (handle) {
    t.check(declared.indexOf(handle) >= 0, 'A. ' + handle + ' is declared');
  });
  // The subject here is the rows, and the agent is in no register.
  require('../risk/agent_facts').deps.agents = () => ({
    one: () => ({}), noteCompromised: () => true });
  await assessments(t, node);
  await marks(t, node);
  log.debug('Leaving body().');
}

function run(t) {
  log.debug('Entering run().');
  harness.runInChild(t, __filename, ASSERTIONS);
  log.debug('Leaving run().');
}

if (require.main === module && process.env[harness.OUT]) {
  harness.childMain(body);
}

module.exports = {
  name: 'agent_risk_nodes',
  describe: 'assessments and compromise marks of agents are one set of ' +
            'rows for every node (#3028)',
  run: run
};
