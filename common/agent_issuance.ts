// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_issuance.ts
//
// ---------------------------------------------------------------------------
// WHAT AN AGENT IS ISSUED, FOR EVERY DOOR THAT ISSUES (#3028).
//
// A door has checked that the request is valid and knows which agent asks, on
// which delegation and for what. `issue()` reads the registers once
// (`agent_question.ts`), asks the two policies (`xacml/agent_verdicts.ts`)
// about each scope, audience, resource and operation, opens the execution
// session, and answers what the token may carry. It decides nothing itself:
// a value is on the token because the policies kept it.
//
// THE ONE-TIME THINGS COME AFTER THE ANSWER. A session is opened once
// everything is permitted. Where the delegation asks for an approval, the
// first question is `open-session`, the door settles the approval, and
// `mayIssue()` asks `issue` again at the moment before it is spent, because a
// person can take an hour to answer.
//
// THE OPERATIONS OF A TOKEN are those of the delegation the policies keep: no
// protocol here has a parameter that asks for one. An approval is of one, and
// then that is the only one.
//
// `mayUse()` asks about a token somebody presents, and `mayRenew()` about one
// that is renewed. A library (rule 3): it registers no route.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import errorCodes = require('./error_codes');
import agentQuestion = require('./agent_question');
import agentBoundHosts = require('./agent_bound_hosts');
import verdicts = require('../xacml/agent_verdicts');

type Json = any;
type Asking = Parameters<typeof agentQuestion.gather>[0];
type Gathered = ReturnType<typeof agentQuestion.gather>;
type Asked = Parameters<typeof verdicts.ask>[0];
type Verdict = ReturnType<typeof verdicts.ask>;
type Question = Verdict['kept'][number];

/** What a door wants to issue. */
interface Wanted extends Asking {
  scopes?: string[];
  audiences?: string[];
  resources?: string[];
  operations?: string[];
  // Addresses, whichever of a delegation's two lists has them.
  targets?: string[];
  // A session the presented token was issued in, used when none is named.
  priorSessionId?: string;
  fromSessionId?: string;
  workload?: { spiffeId: string, expiresAt: number };
  // The door settles an approval next, where one is asked for.
  settles?: boolean;
  // Which of the scopes are operations: the actions of GNAP rights.
  actions?: string[];
  // The one action the request names for a person to approve.
  transaction?: { operation: string, resource: string, id?: string } | null;
  // For `issueAlone()`: the delegation the request names, and the audiences
  // of a token about the agent itself where the request names none.
  named?: string;
  own?: string[];
  // The delegation's scope that each of `scopes` is inside, where that is a
  // pattern (`kaif_exchange.ts`).
  under?: Record<string, string>;
  // Told the policies' refusal, where a protocol has more than one error.
  onRefusal?: (verdict: Verdict) => void;
}

interface IssuanceDeps {
  log: typeof helpers.log;
  errorCodes: { mark(target: object, code: string): object };
  question: { gather(asking: Asking): Gathered };
  verdicts: { ask(asked: Asked): Verdict;
              refusal(verdict: Verdict, sentence?: string): Json };
  sessions(): Json;
  delegations(): Json;
  correlation(): Json;
  explanations(): Json;
  /** The hosts each agent was issued on (`agent_bound_hosts.ts`). */
  bound(): { record(agentId: string, hostIds: string[]): void };
}

const EMPTY = 'The intersection of the request and the relationship ' +
  'is empty.';

const NO_RELATIONSHIP = 'Name the relationship.';

const NEEDS_TRANSACTION = 'No operation of the delegation runs without an ' +
  'approval. Name the transaction in one authorization_details entry of ' +
  'type agent_transaction.';

const CLASS_REASON = 'class-approval';

const { ACTION } = verdicts;

const LISTS: ReadonlyArray<[keyof Question, string]> = Object.freeze([
  ['scope', 'scopes'], ['audience', 'audiences'], ['resource', 'resources'],
  ['operation', 'operations'], ['target', 'targets']] as Array<[keyof Question, string]>);

/**
 * Asks the policies on behalf of the doors that issue to an agent.
 */
class AgentIssuance {
  /**
   * @param deps - the logger, the gatherer, the policies and the registers
   */
  constructor(private readonly deps: IssuanceDeps) {
  }

  /**
   * The real ones.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): IssuanceDeps {
    helpers.log.debug("Entering AgentIssuance.defaultDeps().");
    helpers.log.debug("Leaving AgentIssuance.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      question: agentQuestion,
      verdicts: verdicts,
      sessions: function (): Json {
        return require('./agent_sessions');
      },
      delegations: function (): Json {
        return require('./agent_delegations');
      },
      correlation: function (): Json {
        return require('./agent_correlation');
      },
      bound: function () {
        return agentBoundHosts;
      },
      explanations: function (): Json {
        return require('../xacml/agent_explanations');
      }
    };
  }

  /**
   * The operation a GNAP action is, for its class. A permission is delegated
   * by its identifier, and an operation is classified and approved by its
   * name.
   *
   * @param scope - the action as the delegation has it
   * @returns the operation
   */
  static actNamed(scope: string): string {
    helpers.log.debug("Entering AgentIssuance.actNamed().");
    const permission = require('./applications').forPermission(scope);
    helpers.log.debug("Leaving AgentIssuance.actNamed().");
    return permission ? String(permission.name) : scope;
  }

  // One question for each value of each list. An address asked for as an
  // audience and as a resource is one question, which needs both.
  //
  // A SCOPE THAT NAMES AN OPERATION IS THAT OPERATION, at every door (rcbj,
  // 2026-12-28): it is asked as one, by its class, whether or not the door
  // said it is (`AgentOperations.scopeOperation()`). A scope the delegation
  // lists as an operation is one: `delegated` is that list where `wanted`
  // does not carry it as its own operations (`mayIssue()`).
  //
  // IN THE CLASSES OF THE CHAIN ASKED ABOUT (#3584): `about` is what
  // `gather()` read, whose classes layer the hosts of the chain over the
  // realm's, so an operation a host of it classes is one. Facts that could
  // not be read are refused by the verdict whatever is asked, so the
  // questions are then those of the realm's layer, as before #3584.
  private static questions(wanted: Json, delegated?: unknown,
      about?: Gathered): Question[] {
    helpers.log.debug("Entering AgentIssuance.questions().");
    const operations = require('./agent_operations');
    const out: Question[] = [];
    const both = (wanted.audiences || []).filter((one: string) =>
      (wanted.resources || []).indexOf(one) >= 0);
    const audiences = (wanted.audiences || []).map(String);
    const listed = delegated !== undefined ? delegated : wanted.operations;
    const classes = about && about.ok === true
      ? (about.facts as Json).classes : undefined;
    LISTS.forEach(function (one) {
      new Set<string>((wanted[one[1]] || []).map(String))
        .forEach(function (value) {
          const named = one[0] === 'scope'
            ? operations.scopeOperation(value, { operations: listed,
              audiences: audiences, classes: classes }) : '';
          const under = one[0] === 'scope' && wanted.under &&
            wanted.under[value] ? { under: wanted.under[value] } : {};
          if (both.indexOf(value) < 0) {
            out.push(one[0] === 'scope' &&
              ((wanted.actions || []).indexOf(value) >= 0 || named)
              ? { scope: value, acts: named || AgentIssuance.actNamed(value),
                  ...under }
              : { [one[0]]: value, ...under });
          } else if (one[0] === 'audience') {
            out.push({ audience: value, resource: value });
          }
        });
    });
    helpers.log.debug("Leaving AgentIssuance.questions(). " + out.length);
    return out;
  }

  // The operations of the delegation gathered for a question, or none.
  private static delegatedOperations(about: Gathered): string[] {
    helpers.log.debug("Entering AgentIssuance.delegatedOperations().");
    const chain = ((about && about.facts) as Json || {}).chain;
    const out = Array.isArray(chain) && chain[0] &&
      Array.isArray(chain[0].operations)
      ? chain[0].operations.map(String) : [];
    helpers.log.debug("Leaving AgentIssuance.delegatedOperations(). " +
                      out.length);
    return out;
  }

  // The values of one kind among some questions.
  private static values(some: Question[], kind: keyof Question): string[] {
    helpers.log.debug("Entering AgentIssuance.values(). " + kind);
    const out = some.filter((one) => one[kind] !== undefined).map((one) =>
      String(one[kind]));
    helpers.log.debug("Leaving AgentIssuance.values(). " + out.length);
    return out;
  }

  private refuse(code: string, sentence: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentIssuance.refuse(). " + code);
    const out = this.deps.errorCodes.mark({ ok: false, errors: [sentence] },
                                          code);
    log.debug("Leaving AgentIssuance.refuse().");
    return out;
  }

  // Writes the answer down, for `GET /admin-api/agent-decisions`.
  private record(about: Gathered, verdict: Verdict, action: string,
      sessionId: string): void {
    const { log } = this.deps;
    log.debug("Entering AgentIssuance.record().");
    const store = this.deps.explanations();
    const facts = about.facts as Json;
    const why = verdict.refused || { why: 'the policies permitted it',
                                     code: '' };
    store.record(store.newId(), Object.assign({}, facts, {
      operation: action, resource: facts.audience,
      sessionId: sessionId || facts.sessionId }),
    { permit: verdict.ok, code: why.code, why: why.why,
      policy: verdict.policy },
    verdict.ok ? 'permit' : 'deny', '');
    // A permit is issued on the hosts the agent's credentials map to, and a
    // hold at any of them stops what it issued, wherever they map
    // afterwards.
    if (verdict.ok) {
      this.recordIssued(about);
    }
    log.debug("Leaving AgentIssuance.record().");
  }

  /**
   * Writes down the hosts the agent's own credentials map to, for a door
   * that issued on these facts (`agent_bound_hosts.ts`). Every door that
   * issues an agent anything calls this or `record()`.
   *
   * @param about - what `gather()` answered for the permit
   */
  recordIssued(about: Gathered): void {
    const { log } = this.deps;
    log.debug("Entering AgentIssuance.recordIssued().");
    if (about && about.ok === true) {
      this.deps.bound().record(String(about.facts.agentId || ''),
        about.credentialHosts || []);
    }
    log.debug("Leaving AgentIssuance.recordIssued().");
  }

  /**
   * Whether what is left is a token: something of every list that was asked
   * for, and the audience the token is for. What the policies dropped is not
   * put back, and a list emptied is not issued as no limit.
   *
   * @param verdict - the policies' answer
   * @param audience - the audience the token is for
   * @returns the refusal of what is missing, or null
   */
  private static missing(verdict: Verdict, audience: string): Json {
    helpers.log.debug("Entering AgentIssuance.missing().");
    const out = verdict.dropped.filter(function (one) {
      return LISTS.some(function (list) {
        const kind = list[0];
        return kind !== 'operation' && one.question[kind] !== undefined &&
          (!AgentIssuance.values(verdict.kept, kind).length ||
           (kind === 'audience' && one.question[kind] === audience));
      });
    })[0] || null;
    helpers.log.debug("Leaving AgentIssuance.missing(). " + !!out);
    return out;
  }

  /**
   * Why a token would carry no operation, where the request named a
   * delegation that lists some: every one of them needs an approval, or is
   * forbidden. A token that left them out would read as one for all of them.
   *
   * @param verdict - the policies' answer
   * @returns the refusal of the first, the one a person could lift before
   *   any other, or null
   */
  private static idle(verdict: Verdict): Verdict['dropped'][number] | null {
    helpers.log.debug("Entering AgentIssuance.idle().");
    const lost = AgentIssuance.values(verdict.kept, 'operation').length ? []
      : verdict.dropped.filter((one) => one.question.operation !== undefined);
    const out = lost.filter((one) => one.reason === CLASS_REASON)[0] ||
      lost[0] || null;
    helpers.log.debug("Leaving AgentIssuance.idle(). " + !!out);
    return out;
  }

  /**
   * What the policies say of the action a request names, with no approval.
   * `null` runs alone, and nobody has to be asked.
   *
   * @param about - what was gathered
   * @param transaction - the action
   * @returns the refusal, whose reason is `class-approval` where a person
   *   could approve it
   */
  private unapproved(about: Gathered, transaction: { operation: string,
      resource: string }): Verdict | null {
    const { log } = this.deps;
    log.debug("Entering AgentIssuance.unapproved().");
    const verdict = this.deps.verdicts.ask({ action: ACTION.ISSUE,
      about: about, questions: [{ operation: transaction.operation,
                                  resource: transaction.resource }] });
    log.debug("Leaving AgentIssuance.unapproved(). " + verdict.ok);
    return verdict.ok ? null : verdict;
  }

  /**
   * Asks the policies one issuance, and writes a refusal down.
   *
   * @param wanted - the agent, the delegation and what is asked for
   * @returns the facts, the verdict, the action it was asked as, and whether
   *   a person is asked before the token is issued
   */
  private decided(wanted: Wanted): { about: Gathered, verdict: Verdict,
      action: string, asks: boolean } {
    const { log } = this.deps;
    log.debug("Entering AgentIssuance.decided().");
    const about = this.deps.question.gather(Object.assign({}, wanted, {
      sessionId: wanted.sessionId || wanted.priorSessionId || '' }));
    const facts = about.facts;
    // The stricter of the delegation and the operation's class. An action
    // that runs alone is not one to approve, and one the policies refuse
    // whoever approves it is put to nobody.
    const alone = wanted.settles && wanted.transaction &&
      about.ok === true && facts.approvalKind === 'none'
      ? this.unapproved(about, wanted.transaction) : null;
    if (alone && (alone.refused as Json).reason !== CLASS_REASON) {
      this.record(about, alone, ACTION.ISSUE, '');
      log.debug("Leaving AgentIssuance.decided(). The transaction.");
      return { about: about, verdict: alone, action: ACTION.ISSUE,
               asks: false };
    }
    const asks = !!wanted.settles && about.ok === true &&
      (facts.approvalKind !== 'none' || !!alone);
    const action = asks ? ACTION.OPEN_SESSION : ACTION.ISSUE;
    const questions = AgentIssuance.questions(Object.assign({}, wanted, {
      operations: wanted.operations || (facts.chain && facts.chain[0] &&
        facts.chain[0].operations) || [] }), undefined, about);
    const verdict = this.deps.verdicts.ask({ action: action, about: about,
                                             questions: questions });
    const left = verdict.ok
      ? AgentIssuance.missing(verdict, String(wanted.audience || '')) ||
        AgentIssuance.idle(verdict) : null;
    if (left) {
      verdict.ok = false;
      verdict.refused = left;
    }
    if (!verdict.ok) {
      this.record(about, verdict, action, '');
      if (wanted.onRefusal) {
        wanted.onRefusal(verdict);
      }
    }
    log.debug("Leaving AgentIssuance.decided(). " + verdict.ok);
    return { about: about, verdict: verdict, action: action, asks: asks };
  }

  /**
   * Whether an agent that is not made yet would be issued this once it was.
   * It is `issue()`'s own question, so what would refuse the agent refuses
   * before there is one. It opens no session.
   *
   * @param wanted - as `issue()`'s, with `rows` and `proposed`
   * @returns whether it would be issued
   */
  wouldIssue(wanted: Wanted): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentIssuance.wouldIssue(). " + wanted.door);
    const ok = this.decided(wanted).verdict.ok;
    log.debug("Leaving AgentIssuance.wouldIssue(). " + ok);
    return ok;
  }

  /**
   * What an agent may ask ANOTHER authorization server for on somebody's
   * behalf (#3513): the scopes and addresses its delegation and the policies
   * leave of a request. The assertion that carries them is redeemed there,
   * where an approval is settled, so none is asked for here, no operation is
   * decided and no session is opened. A scope that names an operation needing
   * an approval is carried only with the `transaction` to be approved, as
   * `issue()` has it: with none, there is nothing to put to a person there.
   *
   * @param wanted - as `issue()`'s
   * @returns `{ ok: true, scopes, targets }`, or a refusal marked with its
   *   code
   */
  mayCarry(wanted: Wanted): Json {
    const { log } = this.deps;
    log.debug("Entering AgentIssuance.mayCarry(). " + wanted.door);
    if (!wanted.relationshipId) {
      log.debug("Leaving AgentIssuance.mayCarry(). No relationship.");
      return this.refuse('STS-AGENT-0105', NO_RELATIONSHIP);
    }
    const { about, verdict, action } = this.decided(Object.assign({}, wanted,
      { settles: true, operations: [] }));
    if (!verdict.ok) {
      log.debug("Leaving AgentIssuance.mayCarry(). Refused.");
      return this.deps.verdicts.refusal(verdict);
    }
    this.record(about, verdict, action, '');
    log.debug("Leaving AgentIssuance.mayCarry(). Allowed.");
    return { ok: true, scopes: AgentIssuance.values(verdict.kept, 'scope'),
             targets: AgentIssuance.values(verdict.kept, 'target') };
  }

  /**
   * Decides one issuance, and opens its session.
   *
   * @param wanted - the agent, the delegation and what is asked for
   * @returns `{ ok: true }` with the lists of what is kept, `sessionId`,
   *   `risk`, `riskAssessment` (the id, or ''), `approvalKind` and `asks`,
   *   whether a person is asked before the token is issued; or a refusal
   *   marked with its code
   */
  issue(wanted: Wanted): Json {
    const { log } = this.deps;
    log.debug("Entering AgentIssuance.issue(). " + wanted.door);
    if (!wanted.relationshipId) {
      log.debug("Leaving AgentIssuance.issue(). No relationship.");
      return this.refuse('STS-AGENT-0105', NO_RELATIONSHIP);
    }
    const { about, verdict, action, asks } = this.decided(wanted);
    const facts = about.facts;
    if (!verdict.ok) {
      log.debug("Leaving AgentIssuance.issue(). Refused.");
      if (wanted.settles && !wanted.transaction &&
          (verdict.refused as Json).reason === CLASS_REASON) {
        return this.refuse('STS-AGENT-0490', NEEDS_TRANSACTION);
      }
      return this.deps.verdicts.refusal(verdict,
        (verdict.refused as Json).reason === 'uncovered' ? EMPTY : undefined);
    }
    const audience = String(wanted.audience ||
      AgentIssuance.values(verdict.kept, 'audience')[0] ||
      AgentIssuance.values(verdict.kept, 'target')[0] || '');
    const session = this.deps.sessions().resolve({ agentId: wanted.agentId,
      delegationId: wanted.relationshipId, audience: audience,
      named: wanted.sessionId, prior: wanted.priorSessionId,
      unattended: facts.unattended, from: wanted.fromSessionId,
      workload: wanted.workload,
      awaited: wanted.transaction && wanted.transaction.id
        ? require('./agent_approvals').sessionOf(wanted.relationshipId,
          wanted.transaction.id) : '' });
    if (!session || session.ok !== true) {
      log.debug("Leaving AgentIssuance.issue(). No session.");
      return session;
    }
    const sessionId = String(session.session.id);
    this.record(about, verdict, action, sessionId);
    this.deps.correlation().append(sessionId, 'risk',
      [facts.risk, facts.assessmentId].filter(Boolean).join(' '));
    const out: Json = { ok: true, sessionId: sessionId, risk: facts.risk,
                        riskAssessment: facts.assessmentId,
                        approvalKind: facts.approvalKind, asks: asks };
    LISTS.forEach(function (one) {
      out[one[1]] = AgentIssuance.values(verdict.kept, one[0]);
    });
    log.debug("Leaving AgentIssuance.issue(). Issued.");
    return out;
  }

  /**
   * Decides a token an agent asks for as itself. It acts for nobody, so no
   * delegation limits it and it runs in no session. Its lifecycle, evidence,
   * holds, sponsor and risk do, and the realm's policy.
   *
   * @param wanted - the agent, its client, the grant and what is asked for
   * @returns `{ ok: true }` with `scopes`, `audiences` and `targets`, or a
   *   refusal
   */
  issueItself(wanted: Wanted): Json {
    const { log } = this.deps;
    log.debug("Entering AgentIssuance.issueItself().");
    const about = this.deps.question.gather(wanted);
    const verdict = this.deps.verdicts.ask({ action: ACTION.ISSUE,
      about: about, questions: AgentIssuance.questions(wanted, undefined,
        about) });
    const left = verdict.ok ? AgentIssuance.missing(verdict, '') : null;
    if (left) {
      verdict.ok = false;
      verdict.refused = left;
    }
    this.record(about, verdict, ACTION.ISSUE, '');
    const out = verdict.ok ? { ok: true,
      scopes: AgentIssuance.values(verdict.kept, 'scope'),
      audiences: AgentIssuance.values(verdict.kept, 'audience'),
      targets: AgentIssuance.values(verdict.kept, 'target') }
      : this.deps.verdicts.refusal(verdict);
    log.debug("Leaving AgentIssuance.issueItself(). " + verdict.ok);
    return out;
  }

  /**
   * Decides a token an agent asks for with its own credential alone. Once its
   * sponsor has let it run with nobody present, it is decided on that
   * delegation, as an exchange is, and never as a token of its own: a
   * delegation that is over refuses. An agent nobody let has a token of its
   * own (`issueItself()`).
   *
   * @param wanted - as `issue()`'s, with `named`, and `own`
   * @returns `issue()`'s answer with `relationshipId`, `situation` and
   *   `subject`, or `issueItself()`'s. A refusal on a delegation has its
   *   `relationshipId` too, for the door to tell its standing approvals
   */
  issueAlone(wanted: Wanted): Json {
    const { log } = this.deps;
    log.debug("Entering AgentIssuance.issueAlone(). " + wanted.door);
    const delegations = this.deps.delegations();
    let named = String(wanted.named || '');
    if (!named && wanted.sessionId) {
      const held = this.deps.sessions().get(wanted.sessionId);
      if (held.ok !== true) {
        log.debug("Leaving AgentIssuance.issueAlone(). No session.");
        return held;
      }
      named = String(held.session.delegationId);
    }
    const found = delegations.unattendedOf(wanted.agentId, named);
    if (found.ok !== true) {
      log.debug("Leaving AgentIssuance.issueAlone(). Not one.");
      return found;
    }
    const asked = (wanted.audiences || []).length > 0 ||
      (wanted.targets || []).length > 0;
    if (!found.id) {
      log.debug("Leaving AgentIssuance.issueAlone(). For itself.");
      return this.issueItself(asked || !wanted.own ? wanted
        : Object.assign({}, wanted, { audiences: wanted.own }));
    }
    const row = delegations.read(found.id);
    const only = !asked && row.ok === true &&
      row.relationship.audiences.length === 1
      ? row.relationship.audiences : wanted.own;
    const out = this.issue(Object.assign({}, wanted,
      { relationshipId: found.id }, asked ? {} : { audiences: only || [] }));
    if (out.ok === true) {
      Object.assign(out, { relationshipId: found.id,
        situation: 'agent-for-sponsor', subject: String(wanted.agentId) });
    } else {
      out.relationshipId = found.id;
    }
    log.debug("Leaving AgentIssuance.issueAlone(). " + out.ok);
    return out;
  }

  /**
   * The last question before an approval is spent: the same agent, on the
   * same delegation, in the session that was opened, for exactly what the
   * token will carry and what was approved.
   *
   * @param wanted - as `issue()`'s, with `approval`
   * @returns null when it may be issued, or the refusal
   */
  mayIssue(wanted: Wanted): Json {
    const { log } = this.deps;
    log.debug("Entering AgentIssuance.mayIssue().");
    const about = this.deps.question.gather(wanted);
    const approved = wanted.approval;
    const questions = AgentIssuance.questions({ scopes: wanted.scopes,
      audiences: wanted.audiences, targets: wanted.targets,
      actions: wanted.actions }, wanted.operations ||
      AgentIssuance.delegatedOperations(about), about);
    if (approved) {
      questions.push({ operation: approved.operation,
                       resource: approved.resource });
    }
    const verdict = this.whole(this.deps.verdicts.ask({
      action: ACTION.ISSUE, about: about, questions: questions }));
    this.record(about, verdict, ACTION.ISSUE, '');
    const out = verdict.ok ? null : this.deps.verdicts.refusal(verdict);
    log.debug("Leaving AgentIssuance.mayIssue(). " + (out ? 'No.' : 'Yes.'));
    return out;
  }

  /**
   * Whether a person may be asked to approve an action. Everything that
   * would refuse it whoever approved it is asked here first, so nobody is
   * asked for what the agent may never do.
   *
   * @param wanted - as `issue()`'s, with `transaction`
   * @returns null when they may, or the refusal
   */
  mayAsk(wanted: Wanted): Json {
    const { log } = this.deps;
    log.debug("Entering AgentIssuance.mayAsk().");
    const about = this.deps.question.gather(wanted);
    const verdict = this.whole(this.deps.verdicts.ask({
      action: ACTION.OPEN_SESSION, about: about, questions: [{
        operation: String(wanted.transaction?.operation),
        resource: String(wanted.transaction?.resource) }] }));
    if (!verdict.ok) {
      this.record(about, verdict, ACTION.OPEN_SESSION, '');
    }
    log.debug("Leaving AgentIssuance.mayAsk(). " + verdict.ok);
    return verdict.ok ? null : this.deps.verdicts.refusal(verdict);
  }

  // A verdict on something that cannot be narrowed any more.
  private whole(verdict: Verdict): Verdict {
    const { log } = this.deps;
    log.debug("Entering AgentIssuance.whole().");
    const out = verdict.ok && verdict.dropped.length
      ? Object.assign({}, verdict, { ok: false, kept: [],
                                     refused: verdict.dropped[0] }) : verdict;
    log.debug("Leaving AgentIssuance.whole(). " + out.ok);
    return out;
  }

  /**
   * Whether a credential may be renewed with all it would carry.
   *
   * @param wanted - as `issue()`'s; `settles` where an approval is settled
   *   next, which then decides
   * @param questions - what the renewal would carry
   * @returns null when it may, or the refusal
   */
  mayRenew(wanted: Wanted, questions: Question[]): Json {
    const { log } = this.deps;
    log.debug("Entering AgentIssuance.mayRenew().");
    const action = wanted.settles ? ACTION.OPEN_SESSION : ACTION.RENEW;
    const about = this.deps.question.gather(wanted);
    const verdict = this.whole(this.deps.verdicts.ask({
      action: action, about: about, questions: questions }));
    this.record(about, verdict, action, '');
    const out = verdict.ok ? null : this.deps.verdicts.refusal(verdict);
    log.debug("Leaving AgentIssuance.mayRenew(). " + (out ? 'No.' : 'Yes.'));
    return out;
  }

  /**
   * What is left of a token somebody presents. A permitted use is not
   * recorded: it is asked at every request.
   *
   * @param token - `agentId`, `relationshipId` or none for an agent that
   *   acts for itself, `sessionId` and `grant`
   * @param questions - what the token carries
   * @returns the verdict
   */
  mayUse(token: Asking, questions: Question[]): Verdict {
    const { log } = this.deps;
    log.debug("Entering AgentIssuance.mayUse().");
    const out = this.deps.verdicts.ask({ action: ACTION.USE,
      about: this.deps.question.gather(token), questions: questions });
    log.debug("Leaving AgentIssuance.mayUse(). " + out.ok);
    return out;
  }
}

const shared = new AgentIssuance(AgentIssuance.defaultDeps());

/**
 * What an agent is issued, renews and uses (#3028).
 *
 * @namespace
 */
export = {
  AgentIssuance: AgentIssuance,
  actNamed: AgentIssuance.actNamed,
  issue: (wanted: Wanted): Json => shared.issue(wanted),
  wouldIssue: (wanted: Wanted): boolean => shared.wouldIssue(wanted),
  issueItself: (wanted: Wanted): Json => shared.issueItself(wanted),
  issueAlone: (wanted: Wanted): Json => shared.issueAlone(wanted),
  mayIssue: (wanted: Wanted): Json => shared.mayIssue(wanted),
  mayAsk: (wanted: Wanted): Json => shared.mayAsk(wanted),
  mayCarry: (wanted: Wanted): Json => shared.mayCarry(wanted),
  mayRenew: (wanted: Wanted, questions: Question[]): Json =>
    shared.mayRenew(wanted, questions),
  mayUse: (token: Asking, questions: Question[]): Verdict =>
    shared.mayUse(token, questions),
  recordIssued: (about: Gathered): void => shared.recordIssued(about)
};
