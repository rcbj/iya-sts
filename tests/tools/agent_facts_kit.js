// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_facts_kit.js
//
// ---------------------------------------------------------------------------
// THE BOUNDARY POLICY OVER A DELEGATION A TEST WRITES DOWN (#3028).
//
// A test of an adapter has a relationship as a literal and no directory. This
// turns that literal into the facts `common/agent_question.ts` would gather,
// with everything else in order, and has the real `agent_issuance.ts` ask the
// real boundary policy about them. The realm's own policy is not read.
// ---------------------------------------------------------------------------

const log = require('bunyan').createLogger({ name: 'agent_facts_kit',
  level: process.env.LOG_LEVEL || 'info' });

// A name as the register's identity: an agent by its id, whichever way it is
// written, and anybody else by the text.
function identity(text) {
  log.debug('Entering identity().');
  const value = String(text || '').trim();
  const dn = /^cn=((?:\\.|[^,\\])+),ou=agents(,|$)/i.exec(value);
  const urn = /^urn:uuid:(.+)$/i.exec(value);
  const out = dn ? 'agent:' + dn[1].replace(/\\(.)/g, '$1').toLowerCase()
    : (urn ? 'agent:' + urn[1].toLowerCase() : 'person:' + value);
  log.debug('Leaving identity().');
  return out;
}

function factsOf(row, asking) {
  log.debug('Entering factsOf().');
  const list = function (name) {
    return [].concat(row[name] || []);
  };
  const lists = { scopes: list('scopes'), audiences: list('audiences'),
    resources: list('resources'), operations: list('operations') };
  const id = String(row.id || 'row');
  const to = identity(row.delegate);
  const asked = String(asking.agentId || '');
  const hosts = asking.hostIds || [];
  const kind = row.approval || 'none';
  const out = Object.assign({}, {
    agentId: asked, owner: 'person:owner', sponsor: 'person:sponsor',
    actor: /[=:]/.test(asked) ? identity(asked)
      : 'agent:' + asked.toLowerCase(),
    lifecycle: 'active', capabilities: [], workloads: [],
    basis: 'delegation', door: asking.door || '', grant: asking.grant || '',
    relationshipId: id, delegator: row.delegator,
    principal: 'person:alice',
    principalKind: row.principalKind || 'person', depth: 1,
    chain: [Object.assign({ id: id, status: row.status || '',
      expiresAt: row.expiresAt || '', notBefore: row.notBefore || '',
      depth: 1, approval: kind, from: row.delegator ? identity(row.delegator)
        : 'person:alice', to: to, delegates: [],
      operationsListed: lists.operations.length > 0,
      operationClasses: [] }, lists)],
    forbidden: { operations: [], resources: [] },
    // Every operation of the row runs alone.
    classes: lists.operations.map((one) =>
      ({ from: 'realm', operation: one, of: 'read' })),
    holders: [Object.assign({ id: id }, lists),
              Object.assign({ id: 'held' }, lists)],
    parties: [to], standing: ['stands'], sponsors: ['enabled'],
    lifecycles: ['active'], hostIds: hosts, hostCount: hosts.length,
    holds: 0, holdsAbove: 0, attestation: 'none',
    attestationRequired: false, risk: 'LOW',
    assessmentId: '', unassessedRisk: '', compromised: false,
    compromisedAbove: false,
    directToOnwardOnly: false,
    clientAgents: [], sessionId: asking.sessionId || '',
    session: null, audience: asking.audience || '',
    semantics: asking.semantics || [], allowedSemantics: list('semantics'),
    approvalKind: kind, approvedFor: asking.approval || null,
    approval: kind === 'none' ? 'not-required'
      : (asking.approval ? 'approved' : 'required') });
  log.debug('Leaving factsOf().');
  return out;
}

/**
 * `agent_issuance.ts` over the rows `rows` holds by id.
 *
 * @param rows - a Map of relationship id to the literal
 * @returns the instance
 */
function issuance(rows) {
  log.debug('Entering issuance().');
  const real = require('../../common/agent_issuance');
  const verdicts = require('../../xacml/agent_verdicts');
  const Verdicts = verdicts.AgentVerdicts;
  const boundary = new Verdicts(Object.assign(Verdicts.defaultDeps(), {
    policy: { POLICY_NAME: 'none', load: function () {
      return { ref: { name: '', id: '', revision: 0, digest: '' } };
    }, judgeWith: function () {
      return { permit: true };
    } } }));
  const out = new real.AgentIssuance(Object.assign(
    real.AgentIssuance.defaultDeps(), {
      question: { gather: function (asking) {
        return { ok: true, facts: factsOf(
          rows.get(String(asking.relationshipId)) || {}, asking) };
      } },
      verdicts: { ask: (asked) => boundary.ask(asked),
                  refusal: (a, b) => boundary.refusal(a, b) },
      sessions: function () {
        return { resolve: function (input) {
          return { ok: true, session: {
            id: input.named || input.prior || 'session-1' } };
        } };
      },
      correlation: function () {
        return { append: function () {
          log.debug('Entering append(). Nothing is kept.');
        } };
      },
      explanations: function () {
        return { newId: () => 'none', record: function () {
          log.debug('Entering record(). Nothing is kept.');
        } };
      } }));
  log.debug('Leaving issuance().');
  return out;
}

/**
 * The exchange adapter with that behind it: `evaluate(input, hostId)`.
 *
 * @returns the adapter
 */
function exchange() {
  log.debug('Entering exchange().');
  const real = require('../../oauth-oidc/agent_exchange');
  const rows = new Map();
  const behind = issuance(rows);
  const adapter = new real.constructor({ issue: (one) => behind.issue(one) });
  log.debug('Leaving exchange().');
  return {
    evaluate: function (input, hostId) {
      const row = input && input.relationship;
      if (row && row.id) {
        rows.set(String(row.id), row);
      }
      return adapter.evaluate(input, hostId);
    }
  };
}

module.exports = { issuance: issuance, exchange: exchange,
                   factsOf: factsOf };
