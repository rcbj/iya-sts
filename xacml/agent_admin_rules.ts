// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_admin_rules.ts
//
// ---------------------------------------------------------------------------
// THE ACCESS-CONTROL RULES ABOUT AI AGENTS (#3028): who may administer an
// agent, its risk, a host, a hold, a delegation, a session, a
// workload-evidence link and a standing approval, and who may answer an approval.
//
// `xacml_templates.ts` puts them in the `access-control` template.
// `common/agent_administration.ts` gathers the facts and asks. Every fact is
// an attribute of `ATTRIBUTE` below, or of the owner rule's (the object's
// kind and id, the action, the attributes it writes).
//
// THE SHAPE. One Permit rule, and one Deny rule for each reason to refuse.
// The Permit rule is "nothing below refuses", so the two cannot disagree.
// Under deny-unless-permit the Deny rules change no decision: each carries
// the REASON in its advice, and the first one that fired is the reason that
// is recorded. No error code is in the policy.
//
// EVERY RULE FAILS CLOSED: a fact that was not sent is an empty bag, and an
// empty bag is never a relation, a standing or a sign-in.
//
// No state and no route: a leaf over `xacml_model.js`.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import model = require('./xacml_model');

type Json = any;

const { log } = helpers;
const { TYPE, CATEGORY } = model;
const F1 = 'urn:oasis:names:tc:xacml:1.0:function:';
const F3 = 'urn:oasis:names:tc:xacml:3.0:function:';
const NS = 'urn:sts:xacml:agent-admin:';

// `common/access_gate.ts`'s RESOURCE.AGENT_ADMINISTRATION, written out for
// the template's reason: this file does not require that module.
const RESOURCE = 'agent-administration';

// How the Permit rule's id ends. A stored access-control policy that holds a
// rule with this ending decides these questions alone; any other is asked
// together with the built-in rules (`xacml_access_pep.ts`).
const RULE = ':rule:agent-administration';

const ADVICE = NS + 'refusal';

// The acts on an agent that are a Security Administrator's: the name of its
// approval policy, what it counts as while nobody has assessed its risk, and
// a version of its schemas. And on an agent host, the operation classes of
// its own (#3584), which replace the realm's for its agents and so may make
// an operation laxer, as only a Security Administrator's setting may.
const SECURITY_ACTS = ['setApprovalPolicy', 'setUnassessedRisk',
  'registerSchema', 'clearCompromise', 'setOperationClasses'];

/** The attributes of a question about agent administration. */
const ATTRIBUTE = {
  // On the SUBJECT. Why the caller is let ask at all: `administrator`,
  // `security-administrator`, `owner` (owner:write), `owner-read`
  // (owner:read), `administrator-read` (Admin Read, for a report),
  // `person` (signed in to the user portal), `open` (development's
  // management API with no token), `internal` (this service's own code) or
  // `registrant` (whoever sent a client registration, #3309).
  STANDING: NS + 'caller-standing',
  // What the caller is: `person`, `application`, `agent`, `delegated` (a
  // token somebody else acts with), `nobody`, or `unreadable`.
  CALLER: NS + 'caller-kind',
  // The caller's own DN, and each other name of theirs that is one.
  IDENTITY: NS + 'caller-identity',
  // What the caller is to the object: `owner`, `operator`, `delegator`,
  // `approver`, `giver`, `held-person`, `addressee`, `deputy`, `offered`,
  // `accountable`, `sponsor`, `self` (the caller is that very agent),
  // `supervisor` (an Agent Supervisor of THIS agent, delegation or hold: of
  // a host it runs on, by the host's own supervisors or else the realm's
  // group, #3271 and #3523; of anything, for the supervision pages).
  RELATION: NS + 'relation',
  // On the RESOURCE. What is true of it now, one word each.
  STATE: NS + 'state',
  // The owners a change would leave, and how many.
  OWNER_AFTER: NS + 'owner-after',
  OWNER_COUNT: NS + 'owner-count',
  // What the person a link would go to is to the agent.
  ADDRESSEE: NS + 'addressee-relation',
  // The approval the delegation asks for.
  APPROVAL: NS + 'approval-kind',
  // On the ENVIRONMENT: the door, and the sign-in behind the question.
  DOOR: NS + 'door',
  SIGN_IN_AGE: NS + 'sign-in-age',
  SIGN_IN_AGE_LIMIT: NS + 'sign-in-age-limit',
  SIGN_IN_CLASS: NS + 'sign-in-class',
  // How many agents in a row a new delegation would allow, and the most the
  // realm lets a person allow.
  DEPTH: NS + 'delegation-depth',
  DEPTH_LIMIT: NS + 'delegation-depth-limit',
  // In the advice of a refusal.
  REASON: NS + 'reason'
};

// The owner rule's attributes, which say what the object is (#607).
const OBJECT_KIND = 'urn:sts:xacml:object-kind';
const OBJECT_ATTRIBUTE = 'urn:sts:xacml:object-attribute';
const ADMIN_ACTION = 'urn:sts:xacml:admin-action';

/** What a list of this policy's parameters is when nobody changed it. */
const DEFAULTS = {
  agent: 'read, runDrill, update, activate, suspend, resume, restrict, ' +
    'unrestrict, expire, revoke, terminate, issueCredential, ' +
    'rotateCredential, activateCredential, suspendCredential, ' +
    'revokeCredential, attestWorkload, quarantine, askSponsor',
  host: 'read, place, restore, update',
  operator: 'owner, deputy, sponsor, operators, owners, roles, ' +
    'forbiddenOperations, forbiddenResources, operationClasses, ' +
    'pauseRules, pauseConditions',
  credential: 'self, owner',
  registrant: 'publisher',
  cardReader: 'agent, application, person',
  supervisedAgent: 'read, suspend, resume, quarantine, releaseQuarantine, ' +
    'review',
  supervisedDelegation: 'read, suspend, resume',
  supervisedHold: 'read, place, restore'
};

// What a supervisor does to an agent, and never on what is their own: each
// lifts a restriction or says that all is well (#3271). Not a parameter.
const LIFTS = ['resume', 'releaseQuarantine', 'restore', 'review'];

// What a supervisor may be given at all, whatever a parameter lists.
const SUPERVISED: Record<string, string[]> = {
  agent: ['read', 'suspend', 'resume', 'quarantine', 'releaseQuarantine',
    'review'],
  delegation: ['read', 'suspend', 'resume'],
  hold: ['read', 'place', 'restore']
};

/** The template's parameters these rules read. */
const PARAMETERS = [
  { name: 'permitAgentAdministration',
    label: 'Permit the administration of AI agents',
    dflt: 'yes', type: 'string',
    help: 'yes or no. The rule about agents (#3028): who may change an ' +
          'agent, an agent host, a hold, a delegation, a session, a ' +
          'workload-evidence link and a standing approval, and who may ' +
          'answer an approval. No refuses every one of them. While no ' +
          'policy decides, an administrator may still read them, place a ' +
          'hold, suspend and revoke.' },
  { name: 'operatorProtectedAttributes',
    label: 'What an operator may not change',
    dflt: DEFAULTS.operator, type: 'list',
    help: 'Comma- or newline-separated: `owner`, `deputy`, `sponsor`, ' +
          '`operators`, `forbiddenOperations`, `forbiddenResources`, ' +
          '`operationClasses`, `pauseRules` and `pauseConditions` of an ' +
          'agent; `owners`, `operators`, `roles` and `operationClasses` of ' +
          'an agent host. An ' +
          'operator is a person listed as one who is neither its owner ' +
          'nor an administrator.' },
  { name: 'agentCredentialRelations',
    label: 'Who is issued a credential about an agent',
    dflt: DEFAULTS.credential, type: 'list',
    help: 'Comma- or newline-separated, besides an administrator: `self`, ' +
          'the agent; `owner`, its owner, or its deputy in the owner\'s ' +
          'place; `operator`. It is the verifiable credential about an ' +
          'agent, or about a delegation to it, that the OpenID4VCI issuer ' +
          'offers. `none` leaves the administrator.' },
  { name: 'agentRegistrants',
    label: 'Whose agents may register themselves',
    dflt: DEFAULTS.registrant, type: 'list',
    help: 'Comma- or newline-separated: `publisher`, an agent described in ' +
          'a software statement this realm trusts; `anyone`, an agent ' +
          'described by the request alone. Such an agent is made pending ' +
          'and can do nothing until it is activated. `none` allows ' +
          'nobody. Nothing is registered while ' +
          'agents.registrationSponsor is empty.' },
  { name: 'agentCardReaders',
    label: 'Who reads the registry of Agent Cards',
    dflt: DEFAULTS.cardReader, type: 'list',
    help: 'Comma- or newline-separated: `agent`, an agent, for itself or ' +
          'for somebody; `application`, a client with a token of its own; ' +
          '`person`, a client with a person\'s token. Each presents an ' +
          'access token of this realm, and is shown the cards an ' +
          'administrator put in the registry. `none` leaves the cards ' +
          'that everybody is shown.' },
  { name: 'supervisorAgentActions',
    label: 'What an Agent Supervisor does to an agent',
    dflt: DEFAULTS.supervisedAgent, type: 'list',
    help: 'Comma- or newline-separated: `read`, `suspend`, `resume`, ' +
          '`quarantine`, `releaseQuarantine`, `review`. An Agent ' +
          'Supervisor supervises the agents of a host that names them ' +
          'among its own supervisors, and those of every host that names ' +
          'none, and of no host, when they are in the group ' +
          'roles.agentSupervisorGroup names. They work in the user ' +
          'portal. They never resume, release or review an agent they ' +
          'own, operate or answer for. Another act listed here is ' +
          'ignored. `none` allows nothing.' },
  { name: 'supervisorDelegationActions',
    label: 'What an Agent Supervisor does to a delegation',
    dflt: DEFAULTS.supervisedDelegation, type: 'list',
    help: 'Comma- or newline-separated: `read`, `suspend`, `resume`. A ' +
          'delegation the person who made it suspended themselves is ' +
          'theirs to resume. `none` allows nothing.' },
  { name: 'supervisorHoldActions',
    label: 'What an Agent Supervisor does to a hold',
    dflt: DEFAULTS.supervisedHold, type: 'list',
    help: 'Comma- or newline-separated: `read`, `place`, `restore`. They ' +
          'never lift the hold on themselves, or one at a host they own ' +
          'or operate. `none` allows nothing.' },
  { name: 'forbidLiftingOwnHold',
    label: 'Refuse a person who lifts the hold on themselves',
    dflt: 'yes', type: 'string',
    help: 'yes or no. With yes, the person whose agents are held on a ' +
          'host cannot restore them, an administrator included: somebody ' +
          'else has to.' }
];

/**
 * Builds the access-control rules about agents (#3028).
 */
class AgentAdminRules {
  /** The resource these rules are about. */
  static readonly RESOURCE = RESOURCE;
  /** How the id of the Permit rule ends. */
  static readonly RULE = RULE;
  /** The advice a refusal carries. */
  static readonly ADVICE = ADVICE;
  static readonly ATTRIBUTE = ATTRIBUTE;
  static readonly PARAMETERS = PARAMETERS;
  static readonly DEFAULTS = DEFAULTS;

  /**
   * Whether a policy holds these rules.
   *
   * @param policy - a parsed policy or policy set
   * @returns true when one of its rules is the Permit rule built here
   */
  static heldBy(policy: Json): boolean {
    log.debug("Entering AgentAdminRules.heldBy().");
    const node = policy || {};
    const yes = (node.rules || []).some(function (rule: Json): boolean {
      return String((rule && rule.id) || '').endsWith(RULE);
    }) || (node.children || []).some(
      function (one: Json): boolean {
        return AgentAdminRules.heldBy(one);
      });
    log.debug("Leaving AgentAdminRules.heldBy(). " + yes);
    return yes;
  }

  /**
   * The rules, for the template's answers.
   *
   * @param B - the template module's node builders
   * @param given - the answers to the template's parameters
   * @param idBase - the policy's id
   * @returns the Permit rule, then a Deny rule for each reason
   */
  static build(B: Json, given: Json, idBase: string): Json[] {
    log.debug("Entering AgentAdminRules.build().");
    // Small builders over one bag each. They run several dozen times in one
    // build, so they have no Entering/Leaving pair.
    const and = (...args: Json[]): Json =>
      args.length === 1 ? args[0] : B.apply(F1 + 'and', args);
    const or = (...args: Json[]): Json =>
      args.length === 1 ? args[0] : B.apply(F1 + 'or', args);
    const not = (one: Json): Json => B.apply(F1 + 'not', [one]);
    const has = (category: string, attribute: string) =>
      (...values: string[]): Json => values.length
        ? B.apply(F3 + 'any-of-any', [
          { kind: 'function', functionId: F1 + 'string-equal' },
          B.designator(category, attribute, TYPE.STRING),
          B.apply(F1 + 'string-bag', values.map((one) =>
            B.value(TYPE.STRING, one)))])
        : B.value(TYPE.BOOLEAN, 'false');
    const empty = (category: string, attribute: string): Json =>
      B.apply(F1 + 'integer-equal', [
        B.apply(F1 + 'string-bag-size', [
          B.designator(category, attribute, TYPE.STRING)]),
        B.value(TYPE.INTEGER, '0')]);
    const S = CATEGORY.ACCESS_SUBJECT;
    const R = CATEGORY.RESOURCE;
    const E = CATEGORY.ENVIRONMENT;
    const kind = has(R, OBJECT_KIND);
    const act = has(CATEGORY.ACTION, ADMIN_ACTION);
    const writes = has(R, OBJECT_ATTRIBUTE);
    const standing = has(S, ATTRIBUTE.STANDING);
    const caller = has(S, ATTRIBUTE.CALLER);
    const relation = has(S, ATTRIBUTE.RELATION);
    const state = has(R, ATTRIBUTE.STATE);
    const addressee = has(R, ATTRIBUTE.ADDRESSEE);
    const approval = has(R, ATTRIBUTE.APPROVAL);
    const door = has(E, ATTRIBUTE.DOOR);
    const listed = function (name: string, dflt: string): string[] {
      return B.listOf(given[name] === undefined ? dflt : given[name]);
    };
    const administrator = standing('administrator');
    // No token was asked for, or the service itself asks.
    const trusted = standing('open', 'internal');
    // THE DEPUTY HAS THE OWNER'S PLACE while the owner is disabled or gone,
    // and is nobody to the agent at any other time.
    const owner = or(relation('owner'), and(relation('deputy'),
      state('owner-disabled', 'owner-gone')));
    const steward = or(owner, relation('operator'));
    const portal = door('portal');
    // An owner's token is the owner rule's too, which can be switched off.
    const byToken = B.yes(given.permitOwnerAdministration, true);
    const owners = (word: string): Json => byToken ? standing(word)
      : B.value(TYPE.BOOLEAN, 'false');

    // A CREDENTIAL ABOUT AN AGENT is the one thing here an agent may ask
    // for, and only for the one about itself.
    const receivers = listed('agentCredentialRelations',
      DEFAULTS.credential);
    const receives = (word: string, one: Json): Json[] =>
      receivers.indexOf(word) >= 0 ? [one] : [];
    const never = B.value(TYPE.BOOLEAN, 'false');
    const credential = and(kind('agent-credential'), act('issue'));
    const itself = and(credential, caller('agent'), or(never,
      ...receives('self', relation('self'))));

    // THE REGISTRY OF AGENT CARDS (#3721): reading one an administrator put
    // there, with an access token of this realm.
    const readers = listed('agentCardReaders', DEFAULTS.cardReader);
    const readsCard = and(kind('agent-card'), act('read'),
      state('shown-to-registry', 'shown-to-everybody'), or(never,
        ...([['agent', 'agent'], ['agent', 'delegated'],
          ['application', 'application'], ['person', 'person']])
          .filter(([word]) => readers.indexOf(word) >= 0)
          .map(([, one]) => caller(one))));

    // AN AGENT WRITES PEOPLE, GROUPS AND APPLICATIONS with a right it was
    // given at a door, and none that answer for it or are its own client
    // (`common/agent_stewards.ts`). It is not a parameter: an agent that
    // could would choose its own owner, or its own approver.
    const entry = kind('directory-person', 'directory-group',
      'directory-application');
    const writesEntry = and(entry, caller('agent'),
      act('create', 'update', 'delete'));

    // WHAT ONE NAMED PERSON DOES, and nobody does for them.
    const personal = kind('agent-accountability', 'agent-sponsorship',
      'agent-approval');

    // WHAT A SECURITY ADMINISTRATOR DECIDES: `SECURITY_ACTS`, and
    // whose assertions about agents this realm believes.
    const secured = or(act(...SECURITY_ACTS), kind('agent-platform'));

    // AN AGENT THAT REGISTERS ITSELF (#3309): one act, which makes a pending
    // agent, and nothing else is ever asked with this standing.
    const registrants = listed('agentRegistrants', DEFAULTS.registrant);
    const registers = and(kind('agent'), act('register'));
    const registered = and(standing('registrant'), registers, or(never,
      ...['publisher', 'anyone'].filter((one) =>
        registrants.indexOf(one) >= 0).map((one) =>
        state('described-by-' + one))));

    // AN AGENT SUPERVISOR (#3271): a person of this realm, in the portal, on
    // an agent, a delegation or a hold they supervise. That is a relation to
    // the object (#3523): a host's own supervisors replace the realm's for
    // the agents on it, and the gatherer says which applies. Where the agent
    // is theirs in any way, the role lifts nothing; what they may do as its
    // owner is the owner's arm below. A review's own acts are asked with
    // `review` beside them.
    const supervises = and(relation('supervisor'), portal, caller('person'));
    const allowed = (name: string, dflt: string, most: string[]): string[] =>
      listed(name, dflt).filter((one) => most.indexOf(one) >= 0);
    const onAgent = allowed('supervisorAgentActions',
      DEFAULTS.supervisedAgent, SUPERVISED.agent);
    const supervisable = or(
      and(kind('agent'), act(...onAgent)),
      and(kind('agent-delegation'), or(
        act(...allowed('supervisorDelegationActions',
          DEFAULTS.supervisedDelegation, SUPERVISED.delegation)),
        and(act('narrow', 'revoke'),
          act(...onAgent.filter((one) => one === 'review'))))),
      and(kind('agent-hold'), act(...allowed('supervisorHoldActions',
        DEFAULTS.supervisedHold, SUPERVISED.hold))));
    const theirOwn = relation('owner', 'deputy', 'operator', 'sponsor',
      'delegator', 'held-person');
    const supervised = and(supervises, supervisable,
      not(and(act(...LIFTS), theirOwn)));

    // WHO MAY ASK FOR WHAT. Each arm is one kind of caller.
    const admitted = or(
      // An administrator: everything but what is a Security Administrator's,
      // and what one named person does.
      and(administrator, not(secured), not(personal)),
      and(standing('security-administrator'), secured),
      // An agent host is an administrator's, with no token too.
      and(trusted, not(personal),
        or(not(kind('agent-host')), act('end-session'))),
      // The person the realm names signs its accountability record, by
      // whichever door.
      and(kind('agent-accountability'), act('read', 'sign'),
        caller('person'), relation('accountable')),
      // A report on every agent, for somebody the console shows them to.
      and(standing('administrator-read'), kind('agent'), act('read')),
      // An owner's read, with owner:read.
      and(owners('owner-read'), steward, act('read'), or(
        and(kind('agent'),
          act(...listed('ownerAgentActions', DEFAULTS.agent))),
        and(kind('agent-hold'),
          act(...listed('ownerAgentHostActions', DEFAULTS.host))))),
      supervised,
      itself,
      registered,
      writesEntry,
      readsCard,
      and(credential, caller('person'), owners('owner-read'), or(never,
        ...receives('owner', owner),
        ...receives('operator', relation('operator')))),
      // The owners and operators of an agent or a host, with owner:write or
      // in the portal, for the acts this policy lists.
      and(or(owners('owner'), standing('person')), steward, or(
        and(kind('agent'),
          act(...listed('ownerAgentActions', DEFAULTS.agent)),
          not(act('create', 'releaseQuarantine', ...SECURITY_ACTS))),
        and(kind('agent-evidence'), act('offer')),
        and(kind('agent-hold'),
          act(...listed('ownerAgentHostActions', DEFAULTS.host))),
        and(kind('agent-host'), standing('person'),
          act(...listed('ownerAgentHostActions', DEFAULTS.host))))),
      // A person in the portal, for what is theirs.
      and(standing('person'), portal, or(
        and(kind('agent-delegation', 'agent-host', 'agent-approval',
          'agent-sponsorship'), act('list')),
        and(kind('agent-delegation'), or(act('grant'),
          and(relation('delegator'),
            act('read', 'suspend', 'resume', 'revoke')))),
        // An approver answers what waits for them, takes back what they
        // gave, and ends the session the request came from.
        and(kind('agent-approval'), relation('approver'), or(
          and(act('approve', 'deny'), state('pending')),
          and(act('withdraw'), state('pending', 'approved')),
          and(act('endSession'), state('session-of-request')))),
        and(kind('agent-standing'), relation('giver', 'held-person'),
          act('revoke')),
        // The person a workload-evidence link was sent to.
        and(kind('agent-evidence'), relation('addressee'),
          act('read', 'submit')),
        and(kind('agent-sponsorship'), relation('offered'),
          act('accept', 'decline')))));

    const operatorOnly = and(relation('operator'), not(owner),
      not(administrator));
    const guarded = listed('operatorProtectedAttributes',
      DEFAULTS.operator);
    const guards = function (...names: string[]): Json {
      return writes(...names.filter((one) => guarded.indexOf(one) >= 0));
    };
    const atLeast = (limit: string, value: string): Json =>
      B.apply(F3 + 'any-of-any', [
        { kind: 'function', functionId: F1 +
          'integer-greater-than-or-equal' },
        B.designator(E, limit, TYPE.INTEGER),
        B.designator(E, value, TYPE.INTEGER)]);

    // THE REASONS, in the order one is recorded.
    const reasons: [string, string, Json][] = [
      ['unreadable-caller', 'Who asks could not be established, or is ' +
        'needed to judge the owners a change leaves.',
        or(caller('unreadable'), empty(S, ATTRIBUTE.CALLER),
          and(act('set-owners'), caller('person'),
            empty(S, ATTRIBUTE.IDENTITY)))],
      ['agent', 'An agent, or a token somebody acts with for another ' +
        'person, administers nothing and approves nothing.',
        and(caller('agent', 'delegated'), not(itself), not(writesEntry),
          not(readsCard))],
      ['answers-for-caller', 'An agent does not change the people, ' +
        'groups and applications that are its owner, deputy, sponsor or ' +
        'operator, that approve what it asks for, or that answer for the ' +
        'agent host it runs on.',
        and(entry, state('owner-of-caller', 'deputy-of-caller',
          'sponsor-of-caller', 'operator-of-caller', 'approver-of-caller',
          'host-steward-of-caller'))],
      ['client-of-caller', 'An agent does not change its own OAuth client.',
        and(entry, state('client-of-caller'))],
      ['client-of-parent', 'An agent does not change the OAuth client of ' +
        'an agent above it in a delegation.',
        and(entry, state('client-of-parent'))],
      ['nobody', 'The signed-in name is no enabled person of this realm.',
        and(portal, caller('nobody'))],
      ['security-setting', 'The user portal does not change what a ' +
        'Security Administrator decides.',
        and(portal, writes('enabled', 'policy', 'standing'))],
      ['portal-limit', 'The user portal does not create, delete, rename ' +
        'or bind an agent host.',
        and(portal, kind('agent-host'), or(act('create', 'delete'),
          writes('displayName', 'clientId', 'spiffeIds')))],
      ['portal-supervisors', 'In the user portal a host\'s own Agent ' +
        'Supervisors are shown, and an administrator changes them.',
        and(portal, kind('agent-host'), writes('supervisors'))],
      ['own-host-supervisor', 'Nobody who owns or operates an agent host ' +
        'names themselves, or a group they are in, among its Agent ' +
        'Supervisors.',
        and(kind('agent-host'), state('supervises-own-host'))],
      ['not-addressee', 'A workload-evidence link is opened and submitted ' +
        'by the person it was sent to.',
        and(or(act('answer-link'), and(portal, kind('agent-evidence'))),
          not(relation('addressee')))],
      ['own-supervision', 'An Agent Supervisor does not lift a ' +
        'restriction on what they own, operate, sponsor or delegated, and ' +
        'does not review it.',
        and(supervises, supervisable, act(...LIFTS), theirOwn,
          not(admitted))],
      ['not-theirs', 'The object is not this person\'s.',
        and(portal, not(act('list', 'grant')), not(supervised),
          not(kind('agent-accountability')),
          not(or(steward,
            relation('delegator', 'approver', 'giver', 'offered',
              'addressee'),
            and(kind('agent-standing'), relation('held-person')))))],
      ['security', 'Only a Security Administrator names an approval ' +
        'policy, says what an agent nobody assessed counts as, takes a ' +
        'compromise mark off, or changes which platforms are believed about ' +
        'agents.',
        and(secured, not(admitted))],
      ['administrator-only', 'Only an administrator creates or deletes an ' +
        'agent host.',
        and(kind('agent-host'), act('create', 'delete'),
          standing('open', 'internal', 'person'), not(admitted))],
      ['not-configurer', 'Neither an owner, an operator nor an ' +
        'administrator of the host.',
        and(kind('agent-host'), act('update', 'set-owners'),
          standing('open', 'internal', 'person'), not(admitted))],
      ['quarantine', 'An administrator or an Agent Supervisor releases an ' +
        'agent from quarantine, and nobody else changes one that is in it.',
        or(and(kind('agent'), not(administrator), not(trusted),
          not(supervised),
          or(act('releaseQuarantine'),
            and(state('quarantined'), not(act('read'))))),
        and(kind('agent-evidence'), act('submit'), state('quarantined'),
          not(addressee('administrator'))))],
      ['not-accountable', 'The accountability record is signed by the ' +
        'person the realm names.',
        and(kind('agent-accountability'), not(admitted))],
      ['registrant', 'An agent registers itself only as this policy ' +
        'allows, and does nothing else with that.',
        and(standing('registrant'), not(registered))],
      ['needs-write', 'The caller is no administrator, and does not own ' +
        'or operate this for the act.', not(admitted)],
      ['operator-owner', 'An operator changes neither the owner nor the ' +
        'sponsor.',
        and(operatorOnly, or(guards('owner', 'deputy', 'sponsor', 'owners'),
          act('askSponsor')))],
      ['operator-operators', 'An operator does not change the operators.',
        and(operatorOnly, guards('operators'))],
      ['operator-roles', 'An operator does not change what an agent host ' +
        'may do.', and(operatorOnly, guards('roles'))],
      ['operator-limits', 'An operator does not change what the agent may ' +
        'never do, does only with an approval, or is stopped for.',
        and(operatorOnly, guards('forbiddenOperations', 'forbiddenResources',
                                 'operationClasses', 'pauseRules',
                                 'pauseConditions'))],
      ['own-review', 'Somebody else reviews an agent: not its owner, its ' +
        'deputy or an operator.',
        and(kind('agent'), act('review'),
          relation('owner', 'deputy', 'operator'))],
      ['review-interval', 'An administrator says how often an agent is ' +
        'reviewed.',
        and(kind('agent'), act('update'), writes('review'),
          not(administrator), not(trusted))],
      ['owner-only', 'An operator does not run a shutdown drill.',
        and(operatorOnly, act('runDrill'))],
      ['last-owner', 'The last owner is not taken off.',
        and(act('set-owners'), not(B.apply(F3 + 'any-of', [
          { kind: 'function', functionId: F1 + 'integer-less-than' },
          B.value(TYPE.INTEGER, '0'),
          B.designator(R, ATTRIBUTE.OWNER_COUNT, TYPE.INTEGER)])))],
      ['only-caller', 'Nobody leaves a host with themselves as its only ' +
        'owner.',
        and(act('set-owners'), B.apply(F1 + 'all-of-any', [
          { kind: 'function', functionId: F1 + 'string-equal' },
          B.designator(R, ATTRIBUTE.OWNER_AFTER, TYPE.STRING),
          B.designator(S, ATTRIBUTE.IDENTITY, TYPE.STRING)]))],
      ['internal-client', 'No agent is bound to a client of this ' +
        'service\'s own.',
        and(act('bind-credential'), state('client-internal'))],
      ['binding', 'An owner or an operator binds only a client whose ' +
        'application they own and that is open to its owners.',
        and(act('bind-credential'), not(administrator), not(trusted),
          not(and(state('client-owned'), not(state('client-protected')))))],
      ['addressee', 'A workload-evidence link goes to the agent\'s ' +
        'owner, an operator, or an administrator.',
        and(act('address'),
          not(addressee('owner', 'operator', 'administrator')))],
      ['platform-sponsor', 'A person who can still act answers for a ' +
        'platform.',
        and(act('answer-for-platform'), or(not(state('sponsor-person')),
          not(state('sponsor-stands'))))],
      ['resume', 'A delegation is resumed in the portal by the person who ' +
        'suspended it there, and otherwise by an Agent Supervisor, while ' +
        'its sponsor stands.',
        and(portal, kind('agent-delegation'), act('resume'),
          state('suspended'), or(not(state('sponsor-stands')),
            and(relation('delegator'), not(state('suspended-in-portal'))),
            and(not(relation('delegator')),
              state('suspended-in-portal'))))],
      ['depth', 'In the portal a person lets no more agents act one after ' +
        'another than the realm allows.',
        and(portal, kind('agent-delegation'), act('grant'),
          not(atLeast(ATTRIBUTE.DEPTH_LIMIT, ATTRIBUTE.DEPTH)))],
      ['sign-in', 'An approval needs a recent sign-in, and one with a ' +
        'passkey or a security key where the delegation asks for it.',
        and(act('approve', 'sign'), or(
          not(atLeast(ATTRIBUTE.SIGN_IN_AGE_LIMIT, ATTRIBUTE.SIGN_IN_AGE)),
          and(or(act('sign'), not(approval('none', 'ciba'))),
            not(has(E, ATTRIBUTE.SIGN_IN_CLASS)('phr')))))]
    ];
    if (B.yes(given.forbidLiftingOwnHold, true)) {
      reasons.push(['own-hold', 'Somebody else lifts the hold on a ' +
        'person, an administrator included.',
        and(kind('agent-hold'), act('restore'), relation('held-person'))]);
    }
    const target = B.targetOf([[
      B.match(F1 + 'string-equal', B.value(TYPE.STRING, RESOURCE),
        B.designator(R, model.ATTRIBUTE.RESOURCE_ID, TYPE.STRING))]]);
    const permitted = B.yes(given.permitAgentAdministration, true);
    const rules: Json[] = [{
      id: idBase + RULE,
      effect: model.EFFECT.PERMIT,
      description: permitted ? 'Permit the administration of an AI agent, ' +
        'and of what belongs to one (#3028), when none of the rules below ' +
        'refuses it.' : 'The administration of AI agents is switched off.',
      target: target,
      condition: permitted ? not(or(...reasons.map((one) => one[2])))
        : B.value(TYPE.BOOLEAN, 'false'),
      obligations: [], advice: []
    }].concat(reasons.map(function (one): Json {
      return {
        id: idBase + ':rule:agent-' + one[0],
        effect: model.EFFECT.DENY,
        description: one[1],
        target: target,
        condition: one[2],
        obligations: [],
        advice: [{ id: ADVICE, on: model.EFFECT.DENY,
          assignments: [{ attributeId: ATTRIBUTE.REASON, category: null,
            issuer: null, expression: B.value(TYPE.STRING, one[0]) }] }]
      };
    }));
    log.debug("Leaving AgentAdminRules.build(). " + rules.length);
    return rules;
  }
}

export = AgentAdminRules;
