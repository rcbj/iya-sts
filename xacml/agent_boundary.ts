// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_boundary.ts
//
// ---------------------------------------------------------------------------
// THE BOUNDARY OF WHAT AN AGENT WAS DELEGATED, AS A POLICY (#3028).
//
// The first of the two policies `agent_verdicts.ts` asks about an agent. It
// is this service's own: built here, never stored, and not a document an
// administrator edits. The realm's `agent-authorization` is asked after it
// and can only take away.
//
// FIRST-APPLICABLE. Each rule denies one thing and names it in an obligation
// (`REASON`, a word below), and the last rule permits. So the first rule that
// denies is the reason, and the order here is the order of the answers. No
// error code is in the policy: `agent_verdicts.ts` holds the one table from
// word to code.
//
// A FACT A RULE READS IS A REQUIRED DESIGNATOR. One that is absent is an
// Indeterminate, which refuses. The two counts of what is absent (`no-expiry`
// and `no-host`) are the exceptions, and each says why the thing is missing.
//
// COVERAGE. `ASKED` has "<link id> <kind> <value>" and an end mark for every
// link of the chain and for the person it begins with. `PASSED` has, for each
// value a link lists, the same text, and for an address the text of what is
// beneath it. Everything asked must begin with something passed, so a value
// needs every link, and a list that is empty passes nothing on.
//
// WHAT IS LEFT IS NAMED. A rule about values says which of them nothing
// covers, so one evaluation decides a whole request, however long the chain
// and its lists are. The comparison is this service's own function
// (`xacml_functions.js`, `NOT_BEGUN`), whose cost grows with the number of
// values and not with the number of pairs.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import functions = require('./xacml_functions');
import model = require('./xacml_model');
import templates = require('./xacml_templates');
import AgentClassRule = require('./agent_class_rule');

type Json = any;

const { log } = helpers;
const B = templates.PolicyBuilders;
const TYPE = model.TYPE;
const AGENT = templates.AGENT_ATTRIBUTE;
const F1 = 'urn:oasis:names:tc:xacml:1.0:function:';
const F3 = 'urn:oasis:names:tc:xacml:3.0:function:';
const NS = 'urn:sts:xacml:agent:';

/** The facts only this policy reads. All are the environment's. */
const FACT = Object.freeze({
  // `delegation`, or `itself` for an agent that acts for nobody.
  BASIS: NS + 'basis',
  // When the question was asked, to the millisecond.
  NOW: NS + 'asked-at',
  // One value for each link of the chain: its id, its stored status, when it
  // ends, when it starts, what depth it has left, what approval it asks for.
  LINK: NS + 'link',
  LINK_STATUS: NS + 'link-status',
  LINK_EXPIRY: NS + 'link-expiry',
  LINK_START: NS + 'link-start',
  LINK_DEPTH: NS + 'link-depth',
  LINK_APPROVAL: NS + 'link-approval',
  // The links that list at least one operation, by id.
  LISTS_OPERATIONS: NS + 'link-lists-operations',
  // The links that let their agent run with nobody present, by id, and
  // whether an agent that asks for itself was ever let act for its sponsor
  // instead.
  LINK_UNATTENDED: NS + 'link-unattended',
  HAS_UNATTENDED: NS + 'has-unattended',
  // Whether whoever let it is the sponsor of the first agent of the chain.
  BY_SPONSOR: NS + 'unattended-by-sponsor',
  // "<parent id> <party>": who each link below a parent is from, and to; whom
  // the parent let act, and whom it named.
  LINK_FROM: NS + 'link-from',
  LINK_HOLDER: NS + 'link-holder',
  LINK_TO: NS + 'link-to',
  LINK_NAMES: NS + 'link-names',
  // How far each link is inside its parent, below zero where it is outside:
  // seconds of expiry and of start, and steps of depth and of approval.
  MARGIN: NS + 'margin',
  DEPTH_MARGIN: NS + 'depth-margin',
  // Everything a link lists, and what its parent does, as ASKED and PASSED.
  LINK_LISTS: NS + 'link-lists',
  PARENT_PASSES: NS + 'parent-passes',
  // The agents of the chain, one for each time one is named.
  PARTY: NS + 'party',
  // Whether each person, group or application of the chain stands.
  STANDING: NS + 'delegator-standing',
  // How the sponsor of each link and of the agent stands.
  SPONSORS: NS + 'sponsor-standing',
  // The kinds of list the last link has, and those the delegator still
  // holds something of.
  LISTED: NS + 'listed-kind',
  STILL_HELD: NS + 'held-kind',
  ACTOR: NS + 'actor',
  // Who the last link is from, and to.
  DELEGATOR: NS + 'delegator-party',
  DELEGATE: NS + 'delegate',
  CLIENT_AGENT: NS + 'client-agent',
  ASKED: NS + 'asked',
  PASSED: NS + 'passed',
  SEMANTICS: NS + 'semantics',
  ALLOWED_SEMANTICS: NS + 'allowed-semantics',
  LIFECYCLES: NS + 'chain-lifecycle',
  // The lifecycle of the agent that delegates. A person sends none.
  DELEGATOR_LIFECYCLE: NS + 'delegator-lifecycle',
  HOLDS: NS + 'holds-in-force',
  // Those for the same person at the hosts of the agents above it.
  HOLDS_ABOVE: NS + 'holds-above',
  HOSTS: NS + 'host-count',
  ATTESTATION: NS + 'attestation',
  ATTESTATION_REQUIRED: NS + 'attestation-required',
  COMPROMISED: NS + 'compromised',
  // Whether an agent above it on the chain is marked as compromised.
  COMPROMISED_ABOVE: NS + 'compromised-above',
  // Whether a link is from a party that is not an agent to an agent that
  // takes delegations only from another agent (#3676).
  DIRECT_TO_ONWARD_ONLY: NS + 'direct-to-onward-only',
  // The status of the credential an outside platform's agent is known by.
  CREDENTIAL: NS + 'credential-status',
  // Whether a platform's registration lets a first use make an agent.
  FIRST_USE: NS + 'first-use',
  // "<agent> <delegation> <audience>" of the session and of the question.
  SESSION_FOR: NS + 'session-for',
  SESSION_ASKED: NS + 'session-asked',
  SESSION_STATE: NS + 'session-state',
  SESSION_EXPIRY: NS + 'session-expiry',
  // "<operation or resource> <value>": of the approval, and of everything
  // that is asked at once, whichever value one question is about.
  APPROVED_FOR: NS + 'approved-for',
  ACTING: NS + 'acting',
  // The kind an approval was given as, and every kind that is asked for:
  // the request's and the delegation's own.
  APPROVAL_GIVEN: NS + 'approval-given',
  APPROVAL_NEEDED: NS + 'approval-needed',
  // "<operation or resource> <value>" with an end mark, and for a resource
  // what is beneath it: the never lists, and what this question is about.
  FORBIDDEN: NS + 'forbidden',
  WANTED: NS + 'wanted',
  // The pause rules of the agent and where each condition stands. A
  // condition with no rule sends nothing.
  PAUSE_RISK: NS + 'pause-risk',
  REFUSALS: NS + 'refusals',
  REFUSAL_LIMIT: NS + 'refusal-limit',
  REVIEW_DUE: NS + 'review-due',
  DRILL_DUE: NS + 'drill-due'
});

/** What a question is about. */
const ACTION = Object.freeze({
  // The register's own: is the delegation live, and may its agent run on it.
  STAND: 'stand',
  RUN: 'run',
  DELEGATE: 'delegate',
  REDELEGATE: 'redelegate',
  // A platform names an agent nobody has registered: may one be made, with
  // the delegation proposed for it.
  FIRST_USE: 'first-use',
  // The doors'.
  OPEN_SESSION: 'open-session',
  ISSUE: 'issue',
  RENEW: 'renew',
  USE: 'use',
  ACT: 'act',
  // May a running agent go on. The scheduler asks it for the agent's pause
  // rules (`common/agent_watch.ts`). It is asked of the realm's policy alone
  // when the agent's risk was assessed, and a Deny then ends the session.
  CONTINUE: 'continue',
  // A standing approval's: may a person let this agent repeat an action, on
  // this schedule, and may it repeat it now.
  LET_REPEAT: 'let-repeat',
  REPEAT: 'repeat',
  // May an approval be recorded, or stand for an act, as the kind it was
  // given as (`common/agent_approvals.ts`). It is about that approval alone.
  ACCEPT_APPROVAL: 'accept-approval'
});

const HOSTED: string[] = [ACTION.OPEN_SESSION, ACTION.ISSUE, ACTION.RENEW,
                          ACTION.ACT];
const RUNS: string[] = HOSTED.concat([ACTION.RUN, ACTION.USE,
                                       ACTION.REPEAT]);
const GRANTS: string[] = [ACTION.DELEGATE, ACTION.REDELEGATE];

/** The obligation that carries the reason, and its one assignment. */
const OBLIGATION = 'urn:sts:xacml:obligation:agent-refusal';
const REASON = NS + 'reason';

// The rules that are about some of the values asked for, and the assignment
// that says which. Any other rule refuses whatever was asked.
const BY_VALUE: string[] = ['not-held', 'uncovered'];
const OUTSIDE = NS + 'outside';

// The never rule says it the other way about: the values that are on no never
// list, since a policy can only name what begins with none of a list.
const CLEAR = NS + 'clear';

/**
 * The approvals a delegation may ask for, weakest first. This is the one
 * order there is: the rule `approval-strength` is made of it.
 */
const APPROVALS = Object.freeze(['none', 'ciba', 'webauthn']);

/**
 * Builds the boundary policy.
 */
class AgentBoundary {
  private static env(id: string, type: string = TYPE.STRING): Json {
    return B.requiredDesignator(model.CATEGORY.ENVIRONMENT, id, type);
  }

  // The same, where an absent fact is an empty bag.
  private static bag(id: string, type: string = TYPE.STRING): Json {
    return B.designator(model.CATEGORY.ENVIRONMENT, id, type);
  }

  private static fn(id: string): Json {
    return { kind: 'function', functionId: id };
  }

  static not(one: Json): Json {
    return B.apply(F1 + 'not', [one]);
  }

  static any(some: Json[]): Json {
    return B.apply(F1 + 'or', some);
  }

  static both(some: Json[]): Json {
    return B.apply(F1 + 'and', some);
  }

  private static words(list: ReadonlyArray<string>): Json {
    return B.apply(F1 + 'string-bag', list.map(function (one) {
      return B.value(TYPE.STRING, one);
    }));
  }

  private static within(some: Json, all: Json): Json {
    return B.apply(F1 + 'string-subset', [some, all]);
  }

  // Whether any integer of a bag is below a bound.
  static below(id: string, bound: string): Json {
    return B.apply(F3 + 'any-of', [
      AgentBoundary.fn(F1 + 'integer-greater-than'),
      B.value(TYPE.INTEGER, bound), AgentBoundary.bag(id, TYPE.INTEGER)]);
  }

  private static one(id: string, type: string, name: string): Json {
    return B.apply(F1 + name + '-one-and-only',
                   [AgentBoundary.env(id, type)]);
  }

  // The values of the first bag that begin with none of the second's.
  static outside(asked: string, passed: string): Json {
    return B.apply(functions.NOT_BEGUN,
                   [AgentBoundary.bag(asked), AgentBoundary.bag(passed)]);
  }

  // Whether every value of the first bag begins with one of the second.
  static covered(asked: string, passed: string): Json {
    return B.apply(F1 + 'integer-less-than', [
      AgentBoundary.size(AgentBoundary.outside(asked, passed)),
      B.value(TYPE.INTEGER, '1')]);
  }

  // Whether a bag has a dateTime that is not after the question.
  static past(id: string): Json {
    return B.apply(F3 + 'any-of', [
      AgentBoundary.fn(F1 + 'dateTime-greater-than-or-equal'),
      AgentBoundary.one(FACT.NOW, TYPE.DATETIME, 'dateTime'),
      AgentBoundary.bag(id, TYPE.DATETIME)]);
  }

  static size(bag: Json): Json {
    return B.apply(F1 + 'string-bag-size', [bag]);
  }

  static doing(actions: ReadonlyArray<string>): Json {
    return AgentBoundary.within(B.requiredDesignator(model.CATEGORY.ACTION,
      AGENT.ACTION, TYPE.STRING), AgentBoundary.words(actions));
  }

  /**
   * The rules as `[reason, description, condition]`, in order.
   *
   * @returns the rules
   */
  private static rules(): Array<[string, string, Json]> {
    const A = AgentBoundary;
    const same = function (a: Json, b: Json): Json {
      return B.apply(F1 + 'string-equal', [a, b]);
    };
    const chain = function (one: Json): Json {
      return A.both([same(A.one(FACT.BASIS, TYPE.STRING, 'string'),
                          B.value(TYPE.STRING, 'delegation')), one]);
    };
    const when = function (actions: ReadonlyArray<string>, one: Json): Json {
      return A.both([A.doing(actions), one]);
    };
    const count = function (id: string, name: string, bound: string): Json {
      return B.apply(F1 + name, [
        A.one(id, TYPE.INTEGER, 'integer'), B.value(TYPE.INTEGER, bound)]);
    };
    const parties = A.env(FACT.PARTY);
    const paused = function (one: Json): Json {
      return A.both([A.doing([ACTION.CONTINUE]), one]);
    };
    return [
      // The one question with nobody asking. Each names its rule.
      ['pause-risk', 'The risk of the agent is not one its own rule stops ' +
        'it for.', paused(B.apply(F3 + 'any-of-any', [
        A.fn(F1 + 'string-equal'), A.bag(FACT.PAUSE_RISK),
        A.bag(AGENT.RISK)]))],
      ['pause-refusals', 'Fewer decisions about the agent were refusals ' +
        'than its own rule allows.', paused(B.apply(F3 + 'any-of-any', [
        A.fn(F1 + 'integer-greater-than-or-equal'),
        A.bag(FACT.REFUSALS, TYPE.INTEGER),
        A.bag(FACT.REFUSAL_LIMIT, TYPE.INTEGER)]))],
      ['pause-review', 'The review of the agent is not later than its own ' +
        'rule allows.', paused(A.past(FACT.REVIEW_DUE))],
      ['pause-drill', 'The last shutdown drill of the agent is not longer ' +
        'ago than its own rule allows.', paused(A.past(FACT.DRILL_DUE))],
      ['undelegated', 'An agent that acts for nobody acts for itself only: ' +
        'with client credentials, or for a credential about itself, on no ' +
        'delegation.', A.both([
        A.doing(HOSTED.concat([ACTION.USE])),
        A.not(same(A.one(FACT.BASIS, TYPE.STRING, 'string'),
                   B.value(TYPE.STRING, 'delegation'))),
        A.not(A.both([
          same(A.one(FACT.BASIS, TYPE.STRING, 'string'),
               B.value(TYPE.STRING, 'itself')),
          A.within(A.env(AGENT.GRANT), A.words(['client_credentials',
                                                'agent-credential']))]))])],
      ['has-sponsor', 'An agent whose sponsor let it run with nobody ' +
        'present acts on that delegation, and never on none. A credential ' +
        'about the agent carries nothing of the delegation.', A.both([
        A.doing(HOSTED.concat([ACTION.USE])),
        A.not(same(A.one(FACT.BASIS, TYPE.STRING, 'string'),
                   B.value(TYPE.STRING, 'delegation'))),
        A.one(FACT.HAS_UNATTENDED, TYPE.BOOLEAN, 'boolean'),
        A.not(A.within(A.env(AGENT.GRANT),
                       A.words(['agent-credential'])))])],
      // Whichever door the delegation is made through.
      ['restricted-delegator', 'A restricted agent delegates to nobody.',
        when(GRANTS, B.apply(F1 + 'string-is-in', [
          B.value(TYPE.STRING, 'restricted'),
          A.bag(FACT.DELEGATOR_LIFECYCLE)]))],
      ['inactive-delegator', 'An agent that delegates is active.', when(
        GRANTS, A.not(A.within(A.bag(FACT.DELEGATOR_LIFECYCLE),
                               A.words(['active']))))],
      // Before the direction, which would refuse some of the same chains.
      ['not-person', 'An identity assertion is about a person, who let the ' +
        'agent act.', when([ACTION.ISSUE], chain(A.both([
        same(A.one(AGENT.GRANT, TYPE.STRING, 'string'),
             B.value(TYPE.STRING, 'id-jag')),
        A.not(B.apply(F3 + 'string-starts-with', [
          B.value(TYPE.STRING, 'person:'),
          A.one(FACT.DELEGATOR, TYPE.STRING, 'string')]))])))],
      ['cycle', 'No agent is on a chain twice.', chain(
        B.apply(F1 + 'integer-greater-than', [A.size(parties),
          A.size(B.apply(F1 + 'string-union', [parties, parties]))]))],
      ['direction', 'Each link is from the agent its parent let act, and the ' +
        'chain begins with a party that is not an agent.', chain(A.any([
        A.not(A.within(A.bag(FACT.LINK_FROM), A.bag(FACT.LINK_HOLDER))),
        A.not(A.within(A.env(AGENT.PRINCIPAL_KIND),
          A.words(['person', 'group', 'application'])))]))],
      // Whichever door the delegation is made through, and at every later
      // decision: the mark is read as it is now (#3676), so a grant that
      // raced the mark and escaped its revocation is refused at its use. An
      // agent's own hand-off is from an agent.
      ['onward-only', 'Nobody but an agent delegates to an agent that takes ' +
        'delegations only from another agent.', chain(
        A.one(FACT.DIRECT_TO_ONWARD_ONLY, TYPE.BOOLEAN, 'boolean'))],
      ['expired', 'No link is revoked or past its expiry.', chain(A.any([
        B.apply(F1 + 'string-is-in', [B.value(TYPE.STRING, 'revoked'),
                                      A.env(FACT.LINK_STATUS)]),
        A.past(FACT.LINK_EXPIRY)]))],
      ['no-expiry', 'Every link says when it ends.', chain(
        A.not(B.apply(F1 + 'integer-equal', [
          B.apply(F1 + 'dateTime-bag-size',
                  [A.bag(FACT.LINK_EXPIRY, TYPE.DATETIME)]),
          A.size(A.env(FACT.LINK))])))],
      ['not-live', 'Every link is active, and has started.', chain(A.any([
        A.not(A.within(A.env(FACT.LINK_STATUS), A.words(['active']))),
        B.apply(F3 + 'any-of', [A.fn(F1 + 'dateTime-less-than'),
          A.one(FACT.NOW, TYPE.DATETIME, 'dateTime'),
          A.bag(FACT.LINK_START, TYPE.DATETIME)])]))],
      ['depth', 'A link leaves room for each link below it.', chain(A.any([
        A.below(FACT.LINK_DEPTH, '1'), A.below(FACT.DEPTH_MARGIN, '0')]))],
      ['first-use-off', 'An agent is made at its first use only where the ' +
        'platform\'s registration says so.', when([ACTION.FIRST_USE],
        A.not(A.one(FACT.FIRST_USE, TYPE.BOOLEAN, 'boolean')))],
      ['named', 'A link names whom its agent may let act.', chain(
        A.not(A.within(A.bag(FACT.LINK_TO), A.bag(FACT.LINK_NAMES))))],
      ['approval-unknown', 'Every link asks for an approval this service ' +
        'knows, or for none.', chain(
        A.not(A.within(A.env(FACT.LINK_APPROVAL), A.words(APPROVALS))))],
      // A link nobody could say this of is not in the second bag.
      ['no-operations', 'Every link lists the operations its agent may ' +
        'carry out. One that lists none gets no token, approved or not.',
        when([ACTION.OPEN_SESSION, ACTION.ISSUE, ACTION.RENEW, ACTION.USE,
          ACTION.FIRST_USE], chain(A.not(A.within(A.env(FACT.LINK),
                               A.bag(FACT.LISTS_OPERATIONS)))))],
      ['widened', 'A link lists, asks for and lasts no more than its parent.',
        chain(A.any([A.below(FACT.MARGIN, '0'),
          A.not(A.covered(FACT.LINK_LISTS, FACT.PARENT_PASSES))]))],
      ['standing', 'Every party that is not an agent is an enabled entry of ' +
        'this realm.', chain(
        A.not(A.within(A.env(FACT.STANDING), A.words(['stands']))))],
      ['scope-lost', 'The delegator still holds a scope of the delegation.',
        chain(A.both([
          B.apply(F1 + 'string-is-in', [B.value(TYPE.STRING, 'scope'),
                                        A.bag(FACT.LISTED)]),
          A.not(B.apply(F1 + 'string-is-in', [B.value(TYPE.STRING, 'scope'),
                                          A.bag(FACT.STILL_HELD)]))]))],
      ['target-lost', 'The delegator may still use an API of the delegation.',
        chain(A.not(A.within(A.bag(FACT.LISTED), B.apply(F1 + 'string-union',
          [A.bag(FACT.STILL_HELD), A.words(['scope', 'operation'])]))))],
      ['not-held', 'A delegator grants only what it holds.', when(GRANTS,
        A.not(A.covered(FACT.ASKED, FACT.PASSED)))],
      // Before everything a delegation or an approval could say, and on the
      // lists of every agent above this one.
      ['never', 'Nothing asked for is on the never list of the realm or of ' +
        'an agent of the chain.', when(
        HOSTED.concat([ACTION.USE]), B.apply(F3 + 'any-of-any', [
          A.fn(F3 + 'string-starts-with'), A.bag(FACT.FORBIDDEN),
          A.bag(FACT.WANTED)]))],
      ['not-delegate', 'The agent is the one the delegation names.', when(
        RUNS, chain(A.not(same(A.one(FACT.ACTOR, TYPE.STRING, 'string'),
                               A.one(FACT.DELEGATE, TYPE.STRING, 'string')))))],
      ['other-client', 'The client that asks is not another agent\'s.', when(
        RUNS, A.not(A.within(A.bag(FACT.CLIENT_AGENT),
                             A.env(FACT.ACTOR))))],
      ['uncovered', 'Every link of the chain, and the party it begins with, ' +
        'passes on what is asked.', chain(
        A.not(A.covered(FACT.ASKED, FACT.PASSED)))],
      ['semantics', 'The delegation allows acting as the person.', when(RUNS,
        A.not(A.within(A.bag(FACT.SEMANTICS),
                       A.bag(FACT.ALLOWED_SEMANTICS))))],
      ['unattended', 'Every link of the chain lets its agent run with ' +
        'nobody present, where nobody is.', when(RUNS, chain(A.both([
        A.one(AGENT.NOBODY_PRESENT, TYPE.BOOLEAN, 'boolean'),
        A.not(A.within(A.env(FACT.LINK), A.bag(FACT.LINK_UNATTENDED)))])))],
      ['not-sponsor', 'Nobody but the sponsor of the first agent of a chain ' +
        'lets an agent run with nobody present.', chain(A.both([
        A.any([A.both([A.doing(GRANTS), B.apply(F1 + 'integer-greater-than',
          [A.size(A.bag(FACT.LINK_UNATTENDED)),
           B.value(TYPE.INTEGER, '0')])]),
          A.both([A.doing(RUNS),
            A.one(AGENT.NOBODY_PRESENT, TYPE.BOOLEAN, 'boolean')])]),
        A.not(A.one(FACT.BY_SPONSOR, TYPE.BOOLEAN, 'boolean'))]))],
      ['no-principal', 'A hold is on one person\'s agents, so the delegation ' +
        'says whose they are.', when(HOSTED, same(
        A.one(AGENT.PRINCIPAL, TYPE.STRING, 'string'),
        B.value(TYPE.STRING, '')))],
      // An agent that acts for itself may have no host. One it does have is
      // read, so a hold there refuses it all the same.
      ['no-host', 'An agent that acts for somebody runs on a host this ' +
        'service knows.', when(HOSTED, chain(
        count(FACT.HOSTS, 'integer-less-than', '1')))],
      ['held', 'No restriction hold is in force.', when(
        HOSTED.concat([ACTION.USE]),
        count(FACT.HOLDS, 'integer-greater-than', '0'))],
      // A gateway that is an agent below the calling agent's delegation is
      // stopped with it, whatever token it kept.
      ['held-above', 'No restriction hold is in force at the host of an ' +
        'agent above it on the chain.', when(HOSTED.concat([ACTION.USE]),
        chain(count(FACT.HOLDS_ABOVE, 'integer-greater-than', '0')))],
      ['lifecycle', 'Every agent of the chain is active or restricted.', when(
        RUNS, A.not(A.within(A.env(FACT.LIFECYCLES),
                             A.words(['active', 'restricted']))))],
      ['credential', 'The credential a platform knows the agent by is ' +
        'active.', when(HOSTED,
        A.not(A.within(A.bag(FACT.CREDENTIAL), A.words(['active']))))],
      ['sponsor', 'Whoever answers for a delegation, and for the agent, is ' +
        'an enabled entry of this realm. How strong an approval is ' +
        'depends on nobody.', A.both([
        A.not(A.doing([ACTION.ACCEPT_APPROVAL])),
        A.not(A.within(A.env(FACT.SPONSORS), A.words(['enabled'])))])],
      ['attestation', 'The agent\'s workload evidence is current, and is ' +
        'there where the realm requires it.', when(RUNS, A.any([
        same(A.one(FACT.ATTESTATION, TYPE.STRING, 'string'),
             B.value(TYPE.STRING, 'stale')),
        A.both([same(A.one(FACT.ATTESTATION, TYPE.STRING, 'string'),
                     B.value(TYPE.STRING, 'none')),
          A.one(FACT.ATTESTATION_REQUIRED, TYPE.BOOLEAN, 'boolean')])]))],
      ['session-other', 'The execution session is this agent\'s, on this ' +
        'delegation.', when(RUNS, A.not(A.within(
        A.bag(FACT.SESSION_ASKED), A.bag(FACT.SESSION_FOR))))],
      ['session-ended', 'The execution session has not ended.', when(RUNS,
        A.any([A.not(A.within(A.bag(FACT.SESSION_STATE),
                              A.words(['open']))),
               A.past(FACT.SESSION_EXPIRY)]))],
      ['no-session', 'An action runs in an execution session.', when(
        [ACTION.ACT], B.apply(F1 + 'integer-equal', [
          A.size(A.bag(FACT.SESSION_STATE)),
          B.value(TYPE.INTEGER, '0')]))],
      ['compromised', 'The agent is not marked as compromised.', when(
        HOSTED.concat([ACTION.USE]),
        A.one(FACT.COMPROMISED, TYPE.BOOLEAN, 'boolean'))],
      ['compromised-above', 'No agent above it on the chain is marked as ' +
        'compromised.', when(HOSTED.concat([ACTION.USE]), chain(
        A.one(FACT.COMPROMISED_ABOVE, TYPE.BOOLEAN, 'boolean')))],
      ['unassessed', 'Somebody assessed the risk of the agent, where one ' +
        'nobody assessed is refused.', when(HOSTED.concat([ACTION.USE]),
        same(A.one(AGENT.RISK, TYPE.STRING, 'string'),
             B.value(TYPE.STRING, 'REFUSE')))],
      // Neither is ever empty: an absent one is what refuses.
      ['answerable', 'An agent that acts has an owner and a sponsor.', when(
        [ACTION.ACT], A.any([AGENT.OWNER, AGENT.SPONSOR].map((one) => same(
          A.one(one, TYPE.STRING, 'string'), B.value(TYPE.STRING, '')))))],
      // A kind that is missing, or is not known, is as strong as nothing.
      ['approval-strength', 'An approval is of a kind at least as strong as ' +
        'every kind that is asked for.', when([ACTION.ACCEPT_APPROVAL],
        A.any([
          B.apply(F1 + 'integer-equal', [A.size(A.bag(FACT.APPROVAL_NEEDED)),
            B.value(TYPE.INTEGER, '0')]),
          A.not(A.any(APPROVALS.map((kind, i) => A.both([
            B.apply(F1 + 'string-is-in', [B.value(TYPE.STRING, kind),
                                          A.bag(FACT.APPROVAL_GIVEN)]),
            A.within(A.bag(FACT.APPROVAL_NEEDED),
                     A.words(APPROVALS.slice(0, i + 1)))]))))]))],
      ['approval', 'What asks for an approval has one, of this operation ' +
        'on this resource and no other.', when(
        [ACTION.ISSUE, ACTION.RENEW, ACTION.ACT], chain(A.both([
          A.not(same(A.one(AGENT.APPROVAL_KIND, TYPE.STRING, 'string'),
                     B.value(TYPE.STRING, 'none'))),
          A.any([
            A.not(same(A.one(AGENT.APPROVAL, TYPE.STRING, 'string'),
                       B.value(TYPE.STRING, 'approved'))),
            A.not(A.within(A.env(FACT.APPROVED_FOR), A.bag(FACT.ACTING))),
            A.not(A.within(A.bag(FACT.ACTING), A.env(FACT.APPROVED_FOR)))
          ])])))]
    ];
  }

  /**
   * The strongest of some kinds of approval, for a person to be told. Whether
   * one is strong enough is the policy's to say.
   *
   * @param kinds - the kinds
   * @returns the strongest that is known, or '' where none is
   */
  static strongest(kinds: string[]): string {
    log.debug("Entering AgentBoundary.strongest().");
    const known = APPROVALS.filter((one) => kinds.indexOf(one) >= 0);
    log.debug("Leaving AgentBoundary.strongest().");
    return known.length ? known[known.length - 1] : '';
  }

  /**
   * The policy as the engine reads it.
   *
   * @returns the policy model
   */
  static build(): Json {
    log.debug("Entering AgentBoundary.build().");
    const id = 'urn:sts:xacml:policy:agent-boundary';
    const rules = AgentBoundary.rules().map(function (one): Json {
      return { id: id + ':rule:' + one[0], effect: model.EFFECT.DENY,
               description: one[1], target: null, condition: one[2],
               obligations: [{ id: OBLIGATION, on: model.EFFECT.DENY,
                 assignments: [{ attributeId: REASON, category: null,
                   issuer: null,
                   expression: B.value(TYPE.STRING, one[0]) }].concat(
                   BY_VALUE.indexOf(one[0]) < 0 ? [] : [{
                     attributeId: OUTSIDE, category: null, issuer: null,
                     expression: AgentBoundary.outside(FACT.ASKED,
                                                       FACT.PASSED) }]).concat(
                   one[0] !== 'never' ? [] : [{
                     attributeId: CLEAR, category: null, issuer: null,
                     expression: AgentBoundary.outside(FACT.WANTED,
                       FACT.FORBIDDEN) }]) }].concat(
                 one[0] === 'approval' ? [AgentClassRule.approval(B)] : []),
               advice: [] };
    });
    rules.push({ id: id + ':rule:delegated', effect: model.EFFECT.PERMIT,
                 description: 'Permit what no rule above denies.',
                 target: null, condition: null, obligations: [],
                 advice: [] });
    log.debug("Leaving AgentBoundary.build(). " + rules.length);
    return {
      kind: 'Policy', id: id, version: '1.0',
      description: 'THE BOUNDARY OF WHAT AN AGENT WAS DELEGATED. This ' +
                   'service\'s own, asked before the realm\'s agent ' +
                   'authorization policy.',
      combiningAlgId: model.RULE_ALG.FIRST_APPLICABLE,
      target: null, variables: {}, rules: rules, obligations: [], advice: []
    };
  }
}

/**
 * The agent boundary policy and its vocabulary (#3028).
 *
 * @namespace
 */
export = {
  AgentBoundary: AgentBoundary,
  FACT: FACT,
  ACTION: ACTION,
  APPROVALS: APPROVALS,
  OBLIGATION: OBLIGATION,
  REASON: REASON,
  OUTSIDE: OUTSIDE,
  CLEAR: CLEAR,
  strongest: (kinds: string[]): string => AgentBoundary.strongest(kinds),
  build: (): Json => AgentBoundary.build()
};
