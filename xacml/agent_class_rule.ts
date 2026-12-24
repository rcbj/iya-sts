// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_class_rule.ts
//
// ---------------------------------------------------------------------------
// WHICH OPERATIONS AN AGENT RUNS ALONE, AS A RULE (#3028, section 23).
//
// One Deny rule of the `agent-authorization` policy. An operation runs with
// nobody asked when every class it was given is one of `runsAlone`; any other
// needs an approval of exactly that operation, on that resource where one is
// named. An operation the realm gave no class is `unclassified`, which is
// outside the default, so it asks.
//
// The refusal carries a reason in an obligation, which is how the enforcement
// point (`agent_tool_policy.ts`) tells "ask a person" from "no".
//
// A STORED POLICY FROM BEFORE THIS RULE does not have it, and would let an
// agent do alone what nobody classified. `heldBy()` finds the rule by its
// id, as `agent_admin_rules.ts` does for its own, and where it is not there
// the enforcement point asks `policy()` first. Both have to permit.
//
// A SECOND RULE DEMANDS WORKLOAD EVIDENCE (`evidence()`), of the classes a
// realm names. It names none by default, so a policy from before it, and one
// nobody edited, asks for nothing. Its refusal has a reason of its own: no
// person's approval stands in for a credential that was not presented.
//
// A LIBRARY: it registers no route and reads no register.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import model = require('./xacml_model');

type Json = any;

const { log } = helpers;
const TYPE = model.TYPE;
const F1 = 'urn:oasis:names:tc:xacml:1.0:function:';
const NS = 'urn:sts:xacml:agent:';

/** How the id of the rule ends. */
const RULE = ':rule:class-approval';

/** What the refusal says, and the obligation that carries it. */
const REASON = 'class-approval';
const EVIDENCE = 'workload-evidence';
const OBLIGATION = 'urn:sts:xacml:obligation:agent-refusal';

/**
 * What a rule attaches where a person's approval is what is missing. It is
 * handed to an enforcement point that says it can carry it out, so its
 * assignments are members of an answer.
 */
const APPROVAL = 'urn:sts:xacml:obligation:agent-approval';
const DETAILS_TYPE = NS + 'authorization_details_type';
const TRANSACTION = 'agent_transaction';

/** The classes that run alone when nobody changed the policy. */
const RUNS_ALONE = 'read, reversible';

/** The facts the rule reads. */
const ATTRIBUTE = Object.freeze({
  // The action's: the classes of the operation asked about. Empty for a
  // question that names none.
  CLASS: NS + 'operation-class',
  // The environment's: "operation <name>" and "resource <value>" of this
  // question, and of what a person approved.
  ASKS_FOR: NS + 'asks-for',
  APPROVED: NS + 'approved-for',
  // The environment's: the SPIFFE ID the agent the work began with presented
  // in this run. `agent:workload` is every one recorded for the agent.
  PRESENTED: NS + 'workload-presented'
});

/**
 * Builds the rule about the classes of operations.
 */
class AgentClassRule {
  static readonly REASON = REASON;
  static readonly EVIDENCE = EVIDENCE;
  static readonly OBLIGATION = OBLIGATION;
  static readonly ATTRIBUTE = ATTRIBUTE;
  static readonly APPROVAL = APPROVAL;

  /** The template's parameter this rule reads. */
  static readonly PARAMETER = {
    name: 'runsAlone', label: 'Classes an agent runs alone',
    dflt: RUNS_ALONE, type: 'string',
    help: 'Comma separated: read, reversible, consequential, unclassified. ' +
          'An operation of any other class needs a person\'s approval of ' +
          'that one action. The realm says what class an operation has; ' +
          'one it gave none is unclassified. "none" lets nothing run alone.'
  };

  /** The template's parameter the rule about evidence reads. */
  static readonly EVIDENCE_PARAMETER = {
    name: 'evidenceClasses', label: 'Classes that need workload evidence',
    dflt: 'none', type: 'string',
    help: 'Comma separated, as above. For an operation of one of them the ' +
          'agent the work began with has to have presented its workload ' +
          'credential (a SPIFFE JWT-SVID) in this run, and it must not have ' +
          'expired. "none" builds no such rule.'
  };

  /**
   * Whether a policy has the rule.
   *
   * @param policy - the parsed policy or policy set
   * @returns true when it does, at any depth
   */
  static heldBy(policy: Json): boolean {
    log.debug("Entering AgentClassRule.heldBy().");
    const node = policy || {};
    const yes = (node.rules || []).some(function (rule: Json): boolean {
      return String((rule && rule.id) || '').endsWith(RULE);
    }) || (node.children || []).some(function (one: Json): boolean {
      return AgentClassRule.heldBy(one);
    });
    log.debug("Leaving AgentClassRule.heldBy(). " + yes);
    return yes;
  }

  // An obligation of the refusal: the reason, for the enforcement point.
  private static because(B: Json, reason: string): Json {
    log.debug("Entering AgentClassRule.because().");
    log.debug("Leaving AgentClassRule.because().");
    return { id: OBLIGATION, on: model.EFFECT.DENY,
      assignments: [{ attributeId: NS + 'reason', category: null,
        issuer: null, expression: B.value(TYPE.STRING, reason) }] };
  }

  /**
   * The rule that demands workload evidence.
   *
   * @param B - the template module's node builders
   * @param classes - the classes that need it
   * @param idBase - the policy's id
   * @returns the Deny rule
   */
  static evidence(B: Json, classes: string[], idBase: string): Json {
    log.debug("Entering AgentClassRule.evidence().");
    const oneOf = (id: string, words: string[]): Json =>
      B.apply(F1 + 'string-at-least-one-member-of', [
        B.designator(model.CATEGORY.ACTION, id, TYPE.STRING),
        B.apply(F1 + 'string-bag', words.map((one) =>
          B.value(TYPE.STRING, one)))]);
    const out = {
      id: idBase + ':rule:' + EVIDENCE, effect: model.EFFECT.DENY,
      description: 'An operation that is ' + classes.join(' or ') + ' needs ' +
        'the workload credential of the agent, presented in this run.',
      target: null,
      condition: B.apply(F1 + 'and', [
        oneOf(NS + 'action', ['open-session', 'issue', 'renew', 'use',
                              'act']),
        oneOf(ATTRIBUTE.CLASS, classes),
        B.apply(F1 + 'integer-equal', [
          B.apply(F1 + 'string-bag-size', [B.designator(
            model.CATEGORY.ENVIRONMENT, ATTRIBUTE.PRESENTED, TYPE.STRING)]),
          B.value(TYPE.INTEGER, '0')])]),
      obligations: [AgentClassRule.because(B, EVIDENCE)],
      advice: []
    };
    log.debug("Leaving AgentClassRule.evidence().");
    return out;
  }

  /**
   * The obligation that says a person can approve this, and how one is
   * asked: a request for a token, with the action as this type of
   * `authorization_details`.
   *
   * @param B - the template module's node builders
   * @returns the obligation
   */
  static approval(B: Json): Json {
    log.debug("Entering AgentClassRule.approval().");
    log.debug("Leaving AgentClassRule.approval().");
    return { id: APPROVAL, on: model.EFFECT.DENY,
      assignments: [{ attributeId: DETAILS_TYPE, category: null,
        issuer: null, expression: B.value(TYPE.STRING, TRANSACTION) }] };
  }

  /**
   * The approval obligation of an answer. A policy that does not attach it
   * does not say that a person can approve what it denies.
   *
   * @param answer - the engine's result
   * @returns the obligation as the engine answered it, or null
   */
  static approvalIn(answer: Json): Json {
    log.debug("Entering AgentClassRule.approvalIn().");
    const found = [].concat((answer && answer.obligations) || []).filter(
      function (one: Json): boolean {
        return one && one.id === APPROVAL;
      })[0] || null;
    log.debug("Leaving AgentClassRule.approvalIn(). " + !!found);
    return found;
  }

  /**
   * The rule.
   *
   * @param B - the template module's node builders
   * @param alone - the classes that run alone
   * @param idBase - the policy's id
   * @returns the Deny rule
   */
  static rule(B: Json, alone: string[], idBase: string): Json {
    log.debug("Entering AgentClassRule.rule().");
    const env = model.CATEGORY.ENVIRONMENT;
    const within = (some: Json, all: Json): Json =>
      B.apply(F1 + 'string-subset', [some, all]);
    const words = B.apply(F1 + 'string-bag', alone.filter((one) =>
      one !== 'none').map((one) => B.value(TYPE.STRING, one)));
    const out = {
      id: idBase + RULE, effect: model.EFFECT.DENY,
      description: 'An operation that is not ' + alone.join(' or ') +
        ' needs a person\'s approval of it.',
      target: null,
      // A use is of a token whose issue was asked this, and a session is
      // opened to ask for the approval in.
      condition: B.apply(F1 + 'and', [
        B.apply(F1 + 'not', [B.apply(F1 + 'string-at-least-one-member-of', [
          B.designator(model.CATEGORY.ACTION, NS + 'action', TYPE.STRING),
          B.apply(F1 + 'string-bag', ['open-session', 'use'].map((one) =>
            B.value(TYPE.STRING, one)))])]),
        B.apply(F1 + 'not', [within(B.designator(model.CATEGORY.ACTION,
          ATTRIBUTE.CLASS, TYPE.STRING), words)]),
        B.apply(F1 + 'not', [within(
          B.requiredDesignator(env, ATTRIBUTE.ASKS_FOR, TYPE.STRING),
          B.designator(env, ATTRIBUTE.APPROVED, TYPE.STRING))])]),
      obligations: [AgentClassRule.because(B, REASON),
        AgentClassRule.approval(B)],
      advice: []
    };
    log.debug("Leaving AgentClassRule.rule().");
    return out;
  }

  /**
   * The rule by itself, with the default classes, for a stored policy that
   * does not have it.
   *
   * @param B - the template module's node builders
   * @returns the policy: the rule, then a Permit
   */
  static policy(B: Json): Json {
    log.debug("Entering AgentClassRule.policy().");
    const id = 'urn:sts:xacml:policy:agent-operation-classes';
    log.debug("Leaving AgentClassRule.policy().");
    return {
      kind: 'Policy', id: id, version: '1.0',
      description: 'WHICH OPERATIONS AN AGENT RUNS ALONE. This service\'s ' +
                   'own, asked before a stored policy that has no such rule.',
      combiningAlgId: model.RULE_ALG.FIRST_APPLICABLE,
      target: null, variables: {},
      rules: [AgentClassRule.rule(B, B.listOf(RUNS_ALONE), id),
              { id: id + ':rule:other', effect: model.EFFECT.PERMIT,
                description: 'Permit what the rule above does not deny.',
                target: null, condition: null, obligations: [],
                advice: [] }],
      obligations: [], advice: []
    };
  }
}

/**
 * The rule about the classes of operations (#3028).
 *
 * @namespace
 */
export = AgentClassRule;
