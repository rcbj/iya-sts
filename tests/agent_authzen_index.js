// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_authzen_index.js
//
// ===========================================================================
// A DECISION READS ONE AGENT, NOT THE REGISTERS (#3028, sections 10 and 21).
//
//   1. no register's whole list is read: agents, delegations, sessions,
//      hosts, holds, whoever else is registered
//   2. a register that cannot be read refuses, whichever it is, and never
//      throws at the caller
// ===========================================================================

delete process.env.CONFIG_FILE;

const world = require('./tools/agent_authz_world');
const question = require('../common/agent_question');

const log = require('bunyan').createLogger({ name: 'agent_authzen_index',
  level: process.env.LOG_LEVEL || 'info' });

function watched(target, names, seen) {
  log.debug('Entering watched().');
  const saved = {};
  names.forEach(function (name) {
    saved[name] = target[name];
    target[name] = function () {
      seen.push(name);
      return saved[name].apply(target, arguments);
    };
  });
  log.debug('Leaving watched().');
  return function () {
    Object.assign(target, saved);
  };
}

function lists(t, k, w) {
  log.debug('Entering lists().');
  t.log.info('=== 1. what is read ===');
  const seen = [];
  const undo = [
    watched(k.delegations, ['list', 'sponsoredBy'], seen),
    watched(k.sessions, ['list'], seen),
    watched(k.hosts, ['list', 'reports'], seen),
    watched(k.holds, ['list'], seen)];
  const one = k.agents.list;
  k.agents.list = function (query) {
    if (!query || !(query.agent || query.id || query.one)) {
      seen.push('agents.list');
    }
    return one.apply(k.agents, arguments);
  };
  let got = null;
  try {
    got = world.ask(k, w.agent.urn);
  } finally {
    k.agents.list = one;
    undo.forEach(function (back) {
      back();
    });
  }
  t.check(got && got.permit, 'fixture: the question is permitted',
    JSON.stringify(got));
  t.equal(seen.join(), '', '1. no whole list');
  log.debug('Leaving lists().');
}

function unreadable(t, k, w) {
  log.debug('Entering unreadable().');
  t.log.info('=== 2. a register that cannot be read ===');
  const down = function () {
    throw new Error('the register is down');
  };
  const refusal = function () {
    return k.errorCodes.mark({ ok: false, errors: ['no'] }, 'STS-AGENT-0330');
  };
  const without = function (name, change) {
    // The question's registers, and the few the decision reads itself.
    const deps = k.decision.AgentDecision.defaultDeps();
    const facts = question.AgentQuestion.defaultDeps();
    [deps, facts].forEach(function (some) {
      if (some[name]) {
        const real = some[name]();
        some[name] = function () {
          return change ? Object.assign(Object.create(real), change) : down();
        };
      }
    });
    deps.question = new question.AgentQuestion(facts);
    return world.ask(k, w.agent.urn, {
      decision: new k.decision.AgentDecision(deps) });
  };
  ['agents', 'delegations', 'sessions', 'hosts', 'holds', 'authority',
    'approvals', 'risk'].forEach(function (name) {
    const got = without(name, null);
    t.check(got && got.permit === false && got.code === 'STS-AGENT-0442',
      '2. ' + name, JSON.stringify(got));
  });
  const cases = [
    ['delegations', { delegatorsOf: refusal }, 'STS-AGENT-0442',
      'a delegation index that refuses'],
    ['risk', { evaluate: refusal }, 'STS-AGENT-0436',
      'a risk store that refuses'],
    ['risk', { evaluate: function () {
      return null;
    } }, 'STS-AGENT-0436', 'one that says nothing'],
    ['risk', { evaluate: function () {
      return { ok: true, sequence: 4, level: '', compromised: false };
    } }, 'STS-AGENT-0436', 'one that knows no level'],
    ['risk', { evaluate: function () {
      return { ok: true, sequence: 4, level: 'LOW' };
    } }, 'STS-AGENT-0436', 'one that does not say whether it is marked']];
  cases.forEach(function (row) {
    const got = without(row[0], row[1]);
    t.check(got && got.permit === false && got.code === row[2],
      '2. ' + row[3] + ' (' + row[2] + ')', JSON.stringify(got));
  });
  const unreported = without('risk', { evaluate: function () {
    return { ok: true, sequence: null, level: 'MEDIUM', assessmentId: '',
             compromised: false };
  } });
  t.check(unreported && unreported.permit === true &&
    unreported.facts.risk === 'MEDIUM',
  '2. an agent nobody assessed has the level the risk store says',
  JSON.stringify(unreported));
  log.debug('Leaving unreadable().');
}

function run(t) {
  log.debug('Entering run().');
  const k = world.registers();
  log.debug('Leaving run().');
  return world.inRealm(k, 'aai', function () {
    const w = world.ready(k);
    world.ready(k);
    lists(t, k, w);
    unreadable(t, k, w);
  });
}

module.exports = {
  name: 'agent_authzen_index',
  describe: 'a decision about an agent reads that agent through the ' +
            'indexes, and refuses when a register cannot be read (#3028)',
  run: run
};
