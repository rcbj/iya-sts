// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_standing_kit.js
//
// ---------------------------------------------------------------------------
// THE POLICIES OF A STANDING APPROVAL, FOR A TEST WITH NO DIRECTORY (#3028).
//
// The registers are written down (`agent_facts_kit.js`). The boundary, the
// realm's agent policy, the agent-approval policy and the engine are the real
// ones, each policy built from its template with the answers a test gives.
// ---------------------------------------------------------------------------

const facts = require('./agent_facts_kit');

const log = require('bunyan').createLogger({ name: 'agent_standing_kit',
  level: process.env.LOG_LEVEL || 'info' });

/** A policy under which a person and an administrator both choose. */
const CHOOSING = Object.freeze({ personChooses: 'yes',
                                 administratorChooses: 'yes' });

/**
 * The dependencies of `AgentStanding` that reach the policies.
 *
 * @param {object} w - read at every question. `policy` has the answers to
 *   the agent-approval template, or is null for no such policy; or it is a
 *   function of the built model, which returns another. `realm` has the
 *   answers to the realm's own. `risk` is LOW unless it is there, and
 *   `unreadable` is a register that does not answer.
 * @returns {object} `question`, `verdicts`, `policy` and `namedBy`
 */
function deps(w) {
  log.debug('Entering deps().');
  const templates = require('../../xacml/xacml_templates');
  const tool = require('../../xacml/agent_tool_policy');
  const verdicts = require('../../xacml/agent_verdicts');
  const answers = function (name) {
    log.debug('Entering answers().');
    const own = name === 'agent-approval';
    const given = own ? w.policy : (w.realm || {});
    let model = null;
    if (given) {
      model = templates.build(name, typeof given === 'function' ? CHOOSING
        : given, { name: name }).policy;
      model = typeof given === 'function' ? given(model) : model;
    }
    log.debug('Leaving answers().');
    return model;
  };
  const Policy = tool.AgentToolPolicy;
  const policy = new Policy(Object.assign(Policy.defaultDeps(), {
    store: function () {
      return {
        read: function (name) {
          const model = answers(name);
          return model ? { id: name, enabled: true, document: model } : null;
        },
        contentDigestOf: function () {
          return 'digest';
        },
        parseDocument: function (model) {
          return model;
        },
        repository: function () {
          return { get: function () {
            return null;
          } };
        }
      };
    } }));
  const Verdicts = verdicts.AgentVerdicts;
  const asks = new Verdicts(Object.assign(Verdicts.defaultDeps(), {
    policy: { POLICY_NAME: tool.POLICY_NAME,
              load: (name) => policy.load(name),
              judgeWith: (loaded, said) => policy.judgeWith(loaded, said) }
  }));
  const out = {
    question: { gather: function (asking) {
      if (w.unreadable) {
        return { ok: false, facts: {}, reason: 'unreadable', code: '',
                 why: 'the fixture says so' };
      }
      const action = asking.approval;
      return { ok: true, facts: Object.assign(facts.factsOf({
        id: asking.relationshipId, status: 'active', approval: 'ciba',
        delegator: 'person:alice', delegate: asking.agentId,
        expiresAt: '2099-01-01T00:00:00.000Z',
        operations: [action.operation], resources: [action.resource]
      }, asking), { risk: w.risk === undefined ? 'LOW' : w.risk }) };
    } },
    verdicts: function () {
      return asks;
    },
    policy: function () {
      return policy;
    },
    namedBy: function () {
      return '';
    }
  };
  log.debug('Leaving deps().');
  return out;
}

module.exports = { CHOOSING: CHOOSING, deps: deps };
