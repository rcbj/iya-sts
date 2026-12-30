// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_verdicts.ts
//
// ---------------------------------------------------------------------------
// MAY THIS AGENT DO THIS (#3028). The one place that is decided, and both of
// its answers are the embedded PDP's.
//
//   1. THE BOUNDARY (`agent_boundary.ts`), this service's own: the
//      delegation, the agent, the session, the holds, the approval.
//   2. THE REALM'S POLICY (`agent_tool_policy.ts`), the stored
//      `agent-authorization` entry and any other the caller names. It can
//      only take away.
//
// Both must permit. A policy that is missing, disabled or unreadable, one
// that does not apply, an Indeterminate and an obligation nothing here can
// carry out are each a refusal, in every mode.
//
// ONE QUESTION PER VALUE. A door names what it would put on a token, one
// scope, audience, resource or operation at a time, and issues what is in
// `kept`. The boundary is asked about all of them at once first, since a
// Permit needs every one to pass, and one at a time when that is denied.
//
// THE REASON TABLE. The policy names a word. `CODES` turns it into the error
// code an operator already knows, which for some words is the action's or
// the door's own. A word the table does not have is the policy's denial.
//
// A LIBRARY: it registers no route and changes nothing. The one register it
// reads is the applications' declared permissions, for the permission a
// scope is where the never list is compared (`wanted()`).
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import model = require('./xacml_model');
import xacmlRequest = require('./xacml_request');
import templates = require('./xacml_templates');
import AgentClassRule = require('./agent_class_rule');
import boundary = require('./agent_boundary');
import toolPolicy = require('./agent_tool_policy');
import agentQuestion = require('../common/agent_question');
import operations = require('../common/agent_operations');

type Json = any;
type Gathered = ReturnType<typeof agentQuestion.gather>;
type Facts = Extract<Gathered, { ok: true }>['facts'];
type PolicyRef = ReturnType<typeof toolPolicy.judge>['policy'];

/** What one question is about; every member given has to be allowed. */
interface Question {
  scope?: string;
  audience?: string;
  resource?: string;
  operation?: string;
  // An address, whichever of the two lists of a delegation has it.
  target?: string;
  // The operation a scope is: an action of a GNAP right. It has a class.
  acts?: string;
}

interface Refused {
  code: string;
  reason: string;
  why: string;
  // The policy's obligation to have a person approve it, or null.
  approval?: Json;
}

/** What the boundary refused, and the values it is about where it says. */
interface Denied {
  reason: string;
  why: string;
  outside: Set<string>;
  approval?: Json;
}

/** What `ask()` answers. */
interface Verdict {
  ok: boolean;
  kept: Question[];
  dropped: Array<Refused & { question: Question }>;
  // The first refusal, when nothing is kept.
  refused: Refused | null;
  // The realm's document that was asked.
  policy: PolicyRef;
  // What the policies said beside their Permits. None of it permits.
  advice: Advice[];
}

type Advice = ReturnType<typeof toolPolicy.judge>['advice'][number];

/**
 * Where one ask is: the addresses of all its questions (`places()`), and the
 * permissions each value named there and the application each address is
 * at, each read once for the ask
 * (`permissionsAt()`).
 */
interface Where {
  at: string[];
  seen: Map<string, string[]>;
  apps: Map<string, Json | null>;
}

interface VerdictDeps {
  log: typeof helpers.log;
  errorCodes: { mark(target: object, code: string): object;
                tag(code: string): string };
  pdp(): Json;
  policy: typeof toolPolicy;
}

const { AuthorizationRequest } = xacmlRequest;
const { FACT, ACTION } = boundary;
const AGENT = templates.AGENT_ATTRIBUTE;
const TYPE = model.TYPE;

// The end of a whole value in `ASKED` and `PASSED`. No value has one: a
// question with a control character in it is refused before it is asked.
const END = '\n';

// Later than any question.
const NEVER = '9999-12-31T00:00:00.000Z';

const CONTROL = /[\u0000-\u001f\u007f]/;

const KINDS: ReadonlyArray<keyof Question> = Object.freeze(['scope',
  'audience', 'resource', 'operation', 'target']);

// What the realm's policy is asked about.
const REALM = [ACTION.OPEN_SESSION, ACTION.ISSUE, ACTION.RENEW, ACTION.USE,
               ACTION.ACT, ACTION.LET_REPEAT, ACTION.REPEAT] as string[];

const DENIED = 'STS-AGENT-0122';
const UNKNOWN = 'STS-AGENT-0123';

/**
 * Word to code: `default`, then the action's own where it has one. `use` is
 * one code for every way a token stops being good but a hold and a policy.
 */
const CODES: Record<string, Record<string, string>> = Object.freeze({
  'undelegated': { default: 'STS-AGENT-0398' },
  'has-sponsor': { default: 'STS-AGENT-0791' },
  'unattended': { default: 'STS-AGENT-0790', use: 'STS-AGENT-0790' },
  'not-sponsor': { default: 'STS-AGENT-0793', use: 'STS-AGENT-0793' },
  'pause-risk': { default: 'STS-AGENT-0713' },
  'pause-refusals': { default: 'STS-AGENT-0714' },
  'pause-review': { default: 'STS-AGENT-0715' },
  'pause-drill': { default: 'STS-AGENT-0716' },
  'never': { default: 'STS-AGENT-0710', use: 'STS-AGENT-0710' },
  'direction': { default: 'STS-AGENT-0072',
    act: 'STS-AGENT-0439' },
  'cycle': { default: 'STS-AGENT-0075',
    act: 'STS-AGENT-0439' },
  'expired': { default: 'STS-AGENT-0077',
    act: 'STS-AGENT-0439' },
  'no-expiry': { default: 'STS-AGENT-0078',
    act: 'STS-AGENT-0439' },
  'not-live': { default: 'STS-AGENT-0072',
    act: 'STS-AGENT-0439' },
  'depth': { default: 'STS-AGENT-0074',
    act: 'STS-AGENT-0439' },
  'named': { default: 'STS-AGENT-0076',
    act: 'STS-AGENT-0439' },
  'approval-unknown': { default: 'STS-AGENT-0073' },
  'no-operations': { default: 'STS-AGENT-0420', use: 'STS-AGENT-0420' },
  'widened': { default: 'STS-AGENT-0073',
    act: 'STS-AGENT-0439' },
  'standing': { default: 'STS-AGENT-0331',
    act: 'STS-AGENT-0439' },
  'sponsor': { default: 'STS-AGENT-0419' },
  'not-person': { default: 'STS-AGENT-0288' },
  'scope-lost': { default: 'STS-AGENT-0079',
    act: 'STS-AGENT-0439' },
  'target-lost': { default: 'STS-AGENT-0416',
    act: 'STS-AGENT-0439' },
  'not-held': { default: 'STS-AGENT-0079', audience: 'STS-AGENT-0416',
                resource: 'STS-AGENT-0416' },
  'not-delegate': { default: 'STS-AGENT-0107', renew: 'STS-AGENT-0352',
                    act: 'STS-AGENT-0439' },
  'other-client': { default: 'STS-AGENT-0352' },
  'uncovered': { default: 'STS-AGENT-0106', act: 'STS-AGENT-0121',
                 renew: 'STS-AGENT-0352' },
  'semantics': { default: 'STS-AGENT-0112' },
  'no-principal': { default: 'STS-AGENT-0397' },
  'no-host': { default: 'STS-AGENT-0215' },
  'held': { default: 'STS-AGENT-0223', use: 'STS-AGENT-0223' },
  'held-above': { default: 'STS-AGENT-0986', use: 'STS-AGENT-0986' },
  'lifecycle': { default: 'STS-AGENT-0302' },
  'restricted-delegator': { default: 'STS-AGENT-0160' },
  'inactive-delegator': { default: 'STS-AGENT-0302' },
  'attestation': { default: 'STS-AGENT-0372' },
  'session-other': { default: 'STS-AGENT-0394', act: 'STS-AGENT-0440',
                     renew: 'STS-AGENT-0352' },
  'session-ended': { default: 'STS-AGENT-0092', act: 'STS-AGENT-0440',
                     renew: 'STS-AGENT-0352' },
  'no-session': { default: 'STS-AGENT-0441' },
  'compromised': { default: 'STS-AGENT-0417', use: 'STS-AGENT-0417' },
  'compromised-above': { default: 'STS-AGENT-0987',
                         use: 'STS-AGENT-0987' },
  'unassessed': { default: 'STS-AGENT-0537', use: 'STS-AGENT-0537' },
  'answerable': { default: UNKNOWN },
  'unknown': { default: UNKNOWN, use: UNKNOWN },
  'approval-strength': { default: 'STS-AGENT-0745' },
  'approval': { default: 'STS-AGENT-0443', issue: 'STS-AGENT-0353',
                renew: 'STS-AGENT-0352' },
  'first-use-off': { default: 'STS-AGENT-0625' },
  'credential': { default: 'STS-AGENT-0626' },
  'oversized': { default: 'STS-AGENT-0421' },
  'risk-unknown': { default: 'STS-AGENT-0436' },
  'value': { default: 'STS-AGENT-0418' },
  'unreadable': { default: 'STS-AGENT-0442' }
});

const ENDED = 'STS-AGENT-0395';

/**
 * Asks both policies about an agent.
 */
class AgentVerdicts {
  // Built once: it has no parameter and nothing edits it.
  private built: Json = null;

  /**
   * @param deps - the logger, the error codes, the engine and the realm's
   *   policy
   */
  constructor(private readonly deps: VerdictDeps) {
  }

  /**
   * The real engine and policy.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): VerdictDeps {
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      pdp: function (): Json {
        return require('./xacml_pdp');
      },
      policy: toolPolicy
    };
  }

  /**
   * The code of a reason.
   *
   * @param reason - the policy's word
   * @param action - what was asked
   * @param question - what it was asked about
   * @returns the error code
   */
  static codeOf(reason: string, action: string, question?: Question):
      string {
    const row = CODES[reason];
    const kind = KINDS.filter(function (one) {
      return !!row && !!question && question[one] !== undefined &&
        !!row[one];
    })[0];
    const out = !row ? DENIED
      : (row[action] || (action === ACTION.USE ? ENDED
        : (kind ? row[kind] : row.default)));
    return out;
  }

  // One value as the boundary compares it.
  private static text(id: string, kind: string, value: string): string {
    return id + ' ' + kind + ' ' + value;
  }

  // Whether a value is one the comparison can be trusted with. An address
  // that climbs, or hides a slash, is not beneath what it seems to be.
  private static sound(kind: string, value: string): boolean {
    let ok = !!value && !CONTROL.test(value);
    if (ok && kind !== 'scope' && kind !== 'operation' &&
        /^https?:\/\//i.test(value)) {
      ok = !/(^|\/)(\.|%2e){1,2}(\/|$|[?#])|%2f|%5c|\\/i.test(
        value.replace(/^https?:\/\//i, ''));
    }
    return ok;
  }

  // What a holder passes on of one kind: each value whole, and for an
  // address what is beneath it.
  private static passed(id: string, kind: string, values: string[]):
      string[] {
    const out: string[] = [];
    values.forEach(function (value) {
      const text = AgentVerdicts.text(id, kind, value);
      out.push(text + END);
      if ((kind === 'resource' || kind === 'target') &&
          /^https?:\/\/[^?#]+$/.test(value)) {
        out.push(text.replace(/\/$/, '') + '/');
      }
    });
    return out;
  }

  private static listed(holder: Json, kind: string): string[] | undefined {
    return kind === 'target'
      ? (holder.audiences && holder.audiences.concat(holder.resources || []))
      : holder[kind + 's'];
  }

  private static values(question: Question): Array<[string, string]> {
    return KINDS.filter(function (kind) {
      return question[kind] !== undefined;
    }).map(function (kind): [string, string] {
      return [kind, String(question[kind])];
    });
  }

  // What some questions want, as the never list is compared. An action of a
  // GNAP right is a scope here, so a scope is an operation as well; every
  // kind of address is a resource.
  //
  // AN OPERATION IS COMPARED AS THE PERMISSION IT IS, HOWEVER ITS SCOPE IS
  // WRITTEN. The never list names an operation (`shred`), or one API's
  // permission by its identifier (`https://api.example/shred`). So beside
  // the text as it was written and the operation a door said it is
  // (`acts`), a scope or an operation is compared as every application
  // permission it names (`permissionsAt()`): its identifier and its name.
  // A bare name names the permission of that name at each address the whole
  // ask is about (`where`, `places()`), so an identifier on the
  // list bars that API's permission asked for by its bare name, and not
  // another API's of the same name (rcbj, 2026-12-29).
  //
  // It is asked here, and not by each door, because the doors that ask
  // about a token's use, a renewal or an approval set no `acts` (the class
  // of an operation is not asked there), and a door that asks about a scope
  // and its audiences asks them as separate questions. A register that
  // cannot be read throws, and `bounded()` refuses it.
  //
  // Once for each question at each pass of `within()`, so no Entering/Leaving
  // pair: `permissionsAt()` logs its own.
  private static wanted(questions: Question[],
      where: Where = { at: [], seen: new Map(), apps: new Map() }): string[] {
    const out: string[] = [];
    questions.forEach(function (question) {
      AgentVerdicts.values(question).forEach(function (one) {
        const operation = one[0] === 'operation' || one[0] === 'scope';
        AgentVerdicts.said(out, operation ? 'operation' : 'resource', one[1]);
        if (operation) {
          AgentVerdicts.permissionsAt(one[1], where).forEach((named) =>
            AgentVerdicts.said(out, 'operation', named));
        }
      });
      if (question.acts !== undefined) {
        AgentVerdicts.said(out, 'operation', String(question.acts));
      }
    });
    return out.filter((one, i) => out.indexOf(one) === i);
  }

  // One value of what is wanted, in every spelling it is compared in.
  private static said(out: string[], kind: string, value: string): void {
    helpers.log.debug("Entering AgentVerdicts.said(). " + kind);
    operations.spellings(value).forEach(function (text) {
      out.push(kind + ' ' + text + END);
    });
    helpers.log.debug("Leaving AgentVerdicts.said().");
  }

  // The addresses an ask is about: every audience, resource and target of
  // its questions, each once.
  private static places(questions: Question[]): string[] {
    helpers.log.debug("Entering AgentVerdicts.places().");
    const out: string[] = [];
    questions.forEach(function (question) {
      [question.audience, question.resource, question.target]
        .forEach(function (one) {
          if (one !== undefined && out.indexOf(String(one)) < 0) {
            out.push(String(one));
          }
        });
    });
    helpers.log.debug("Leaving AgentVerdicts.places(). " + out.length);
    return out;
  }

  // The application permissions a scope or an operation names
  // (`AgentOperations.permissionIdsAt()`), each by its identifier and by its
  // name, read once for each value of an ask (`where.seen`). It is asked in
  // every spelling the never list is compared in, and for an address also
  // as `AgentOperations.plainAddress()` writes it (no fragment, query or
  // user information, one `/` for a run of them) and as
  // `writtenAddress()` does (the same, its host in the case it was written,
  // since an identifier is matched exactly), so the comparison may
  // refuse more spellings than one, never fewer. An escaped `/` (`%2F`) is
  // not a separator and is not read as one. A lookup that throws is not
  // caught: what cannot be read refuses.
  private static permissionsAt(value: string, where: Where): string[] {
    helpers.log.debug("Entering AgentVerdicts.permissionsAt().");
    const known = where.seen.get(value);
    if (known) {
      helpers.log.debug("Leaving AgentVerdicts.permissionsAt(). Read.");
      return known;
    }
    const plain = operations.plainAddress(value);
    const written = operations.writtenAddress(value);
    const tried = [value.trim()].concat(operations.spellings(value),
      plain ? [plain].concat(operations.spellings(plain)) : [],
      written ? [written] : []);
    const out: string[] = [];
    tried.filter((one, i) => !!one && tried.indexOf(one) === i)
      .forEach(function (text) {
        operations.permissionIdsAt(text, where.at, where.apps)
          .forEach(function (id) {
            [id, operations.scopeOperation(id, { classes: [] })]
              .forEach(function (one) {
                if (one && out.indexOf(one) < 0) {
                  out.push(one);
                }
              });
          });
      });
    where.seen.set(value, out);
    helpers.log.debug("Leaving AgentVerdicts.permissionsAt(). " +
                      out.join());
    return out;
  }

  // Whether a refusal names one question. One whose wanted values cannot
  // be read is named, so it is refused rather than kept.
  private static names(question: Question, facts: Facts, where: Where,
      outside: Set<string>): boolean {
    helpers.log.debug("Entering AgentVerdicts.names().");
    let out = true;
    try {
      out = AgentVerdicts.askedOf(question, facts)
        .concat(AgentVerdicts.wanted([question], where))
        .some((text) => outside.has(text));
    } catch (e) {
      helpers.log.debug("Caught in AgentVerdicts.names(): " +
        ((e && (e as Error).message) || e));
    }
    helpers.log.debug("Leaving AgentVerdicts.names(). " + out);
    return out;
  }

  // The never list, as it is compared.
  private static forbidden(facts: Facts): string[] {
    const out: string[] = [];
    facts.forbidden.operations.forEach(function (one) {
      operations.spellings(one).forEach(function (text) {
        out.push('operation ' + text + END);
      });
    });
    facts.forbidden.resources.forEach(function (one) {
      operations.spellings(one).forEach(function (text) {
        const said = 'resource ' + text;
        out.push(said + END);
        ['/', '?', '#'].forEach(function (mark) {
          out.push(said.replace(/\/$/, '') + mark);
        });
      });
    });
    return out;
  }

  // What one question asks of every link, and of the party they begin with.
  private static askedOf(question: Question, facts: Facts): string[] {
    const out: string[] = [];
    AgentVerdicts.values(question).forEach(function (value) {
      facts.holders.forEach(function (holder) {
        if (AgentVerdicts.listed(holder, value[0])) {
          out.push(AgentVerdicts.text(holder.id, value[0], value[1]) + END);
        }
      });
    });
    return out;
  }

  // The operations and the resources of some questions.
  private static acting(questions: Question[]): string[] {
    const out: string[] = [];
    questions.forEach(function (question) {
      AgentVerdicts.values(question).forEach(function (one) {
        if (one[0] === 'operation' || one[0] === 'resource') {
          out.push(one[0] + ' ' + one[1]);
        }
      });
    });
    return out;
  }

  /**
   * The boundary's request about some questions at once.
   *
   * @param action - what is asked
   * @param facts - what the registers say
   * @param questions - what it is asked about
   * @param acting - the operations and resources of the whole ask
   * @param wanted - what the questions want (`wanted()`), read once by
   *   `bounded()`
   * @returns the request
   */
  private request(action: string, facts: Facts, questions: Question[],
      acting: string[], wanted: string[] = []): Json {
    const { log } = this.deps;
    log.debug("Entering AgentVerdicts.request(). " + action);
    const r = new AuthorizationRequest({ includeInResult: false });
    const env = function (id: string, values: unknown[], type?: string):
        void {
      r.environment(id, values, type || TYPE.STRING);
    };
    const one = function (value: unknown): unknown[] {
      return value === undefined || value === null ? [] : [value];
    };
    const instants = function (some: string[]): string[] {
      return some.filter(function (at) {
        return Number.isFinite(Date.parse(at));
      }).map(function (at) {
        return new Date(at).toISOString();
      });
    };
    r.action(AGENT.ACTION, [action]);
    env(FACT.BASIS, one(facts.basis));
    env(AGENT.NOBODY_PRESENT, [facts.unattended === true], TYPE.BOOLEAN);
    env(FACT.HAS_UNATTENDED, one(facts.hasUnattended), TYPE.BOOLEAN);
    env(FACT.BY_SPONSOR, one(facts.bySponsor), TYPE.BOOLEAN);
    env(FACT.NOW, [new Date().toISOString()], TYPE.DATETIME);
    env(AGENT.GRANT, one(facts.grant));
    env(AGENT.OWNER, one(facts.owner || undefined));
    env(AGENT.SPONSOR, one(facts.sponsor || undefined));
    env(AGENT.PRINCIPAL, one(facts.principal));
    env(AGENT.PRINCIPAL_KIND, one(facts.principalKind));
    const chain = facts.chain;
    if (chain.length) {
      this.links(env, instants, facts, [ACTION.DELEGATE,
        ACTION.REDELEGATE].indexOf(action as 'delegate') >= 0);
    }
    // A door that asks about the agent has read all of this.
    env(FACT.SPONSORS, facts.sponsors || []);
    env(FACT.ACTOR, one(facts.actor));
    env(FACT.DELEGATE, one(chain[0] && chain[0].to));
    env(FACT.CLIENT_AGENT, facts.clientAgents || []);
    env(FACT.SEMANTICS, facts.semantics);
    env(FACT.ALLOWED_SEMANTICS, facts.allowedSemantics);
    env(FACT.LIFECYCLES, facts.lifecycles || []);
    env(FACT.DELEGATOR_LIFECYCLE, one(facts.delegatorLifecycle || undefined));
    env(FACT.HOLDS, one(facts.holds), TYPE.INTEGER);
    env(FACT.HOLDS_ABOVE, one(facts.holdsAbove), TYPE.INTEGER);
    env(FACT.HOSTS, one(facts.hostCount), TYPE.INTEGER);
    env(FACT.ATTESTATION, one(facts.attestation));
    env(FACT.ATTESTATION_REQUIRED, one(facts.attestationRequired),
        TYPE.BOOLEAN);
    env(FACT.COMPROMISED, one(facts.compromised), TYPE.BOOLEAN);
    env(FACT.COMPROMISED_ABOVE, one(facts.compromisedAbove), TYPE.BOOLEAN);
    env(AGENT.RISK, one(facts.risk));
    env(FACT.CREDENTIAL, one(facts.credential));
    env(FACT.FIRST_USE, one(facts.firstUse), TYPE.BOOLEAN);
    env(AGENT.APPROVAL, one(facts.approval));
    env(AGENT.APPROVAL_KIND, one(facts.approvalKind));
    env(FACT.APPROVAL_GIVEN, one(facts.approvalGiven || undefined));
    env(FACT.APPROVAL_NEEDED, facts.approvalNeeded || []);
    env(FACT.APPROVED_FOR, facts.approvedFor ? AgentVerdicts.acting(
      [{ operation: facts.approvedFor.operation,
         resource: facts.approvedFor.resource }]) : []);
    env(FACT.ACTING, acting);
    env(FACT.FORBIDDEN, AgentVerdicts.forbidden(facts));
    env(FACT.WANTED, wanted);
    const pause = facts.pause;
    if (pause) {
      env(FACT.PAUSE_RISK, pause.pauseRisk || []);
      env(AGENT.RISK, one(pause.risk));
      env(FACT.REFUSALS, one(pause.refusals), TYPE.INTEGER);
      env(FACT.REFUSAL_LIMIT, one(pause.refusalLimit), TYPE.INTEGER);
      env(FACT.REVIEW_DUE, one(pause.reviewDue), TYPE.DATETIME);
      env(FACT.DRILL_DUE, one(pause.drillDue), TYPE.DATETIME);
    }
    const session = facts.session;
    if (session) {
      const named = function (kind: string, value: string): string {
        return kind + ' ' + value;
      };
      env(FACT.SESSION_FOR, [named('agent', session.agent),
        named('delegation', session.delegationId),
        named('audience', session.audience)]);
      env(FACT.SESSION_ASKED, [named('agent', facts.actor),
        named('delegation', facts.relationshipId)].concat(facts.audience
        ? [named('audience', facts.audience)] : []));
      env(FACT.SESSION_STATE, [session.state]);
      env(FACT.SESSION_EXPIRY, instants([session.expiresAt]),
          TYPE.DATETIME);
    }
    const asked: string[] = [];
    const passed: string[] = [];
    questions.forEach(function (question) {
      asked.push(...AgentVerdicts.askedOf(question, facts));
    });
    const kinds = KINDS.filter(function (kind) {
      return questions.some((question) => question[kind] !== undefined);
    });
    facts.holders.forEach(function (holder) {
      kinds.forEach(function (kind) {
        passed.push(...AgentVerdicts.passed(holder.id, kind,
          AgentVerdicts.listed(holder, kind) || []));
      });
    });
    env(FACT.ASKED, asked);
    env(FACT.PASSED, passed);
    log.debug("Leaving AgentVerdicts.request().");
    return r.build();
  }

  // The part of the request about the links of the chain. For a use
  // (`leafOnly`, rcbj 2026-12-30, #3689) the leaf alone is `LINK` and is
  // decided in full; the links above it are `LINK_ABOVE`, and only their
  // status, end and start are said, for whether they are live. Their lists,
  // depths, approvals and flags, and how each fits its parent, were decided
  // when each hop was made, and the next exchange decides them again.
  private links(env: (id: string, values: unknown[], type?: string) => void,
      instants: (some: string[]) => string[], facts: Facts,
      proposed: boolean): void {
    const { log } = this.deps;
    log.debug("Entering AgentVerdicts.links().");
    const whole = facts.chain;
    const chain = facts.leafOnly ? whole.slice(0, 1) : whole;
    env(FACT.LINK, chain.map((one) => one.id));
    env(FACT.LINK_ABOVE, whole.slice(chain.length).map((one) => one.id));
    env(FACT.LINK_STATUS, whole.map((one) => one.status));
    env(FACT.LINK_EXPIRY, instants(whole.map((one) => one.expiresAt)),
        TYPE.DATETIME);
    // One nobody can read has not started. A link that is only proposed may
    // start later; the ones above it have to have started.
    env(FACT.LINK_START, instants((proposed ? whole.slice(1) : whole).filter(
      (one) => !!one.notBefore).map((one) =>
      Number.isFinite(Date.parse(one.notBefore)) ? one.notBefore : NEVER)),
        TYPE.DATETIME);
    env(FACT.LINK_DEPTH, chain.map((one) => one.depth), TYPE.INTEGER);
    env(FACT.LINK_APPROVAL, chain.map((one) => one.approval));
    env(FACT.LISTS_OPERATIONS, chain.filter((one) =>
      one.operationsListed === true).map((one) => one.id));
    env(FACT.LINK_UNATTENDED, chain.filter((one) =>
      one.unattended === true).map((one) => one.id));
    env(FACT.PARTY, facts.parties);
    env(FACT.STANDING, facts.standing);
    env(FACT.DELEGATOR, [chain[0].from]);
    const last = chain[0];
    const held = facts.holders[chain.length];
    const kinds = function (holder: Json): string[] {
      return ['scope', 'audience', 'resource'].filter(function (kind) {
        return (AgentVerdicts.listed(holder, kind) || []).length > 0;
      });
    };
    env(FACT.LISTED, kinds(last));
    env(FACT.STILL_HELD, kinds(held));
    const from: string[] = [];
    const holder: string[] = [];
    const to: string[] = [];
    const names: string[] = [];
    const lists: string[] = [];
    const passes: string[] = [];
    const margins: number[] = [];
    const depths: number[] = [];
    const seconds = function (later: string, sooner: string): number {
      const gap = Date.parse(later) - Date.parse(sooner);
      return Number.isFinite(gap) ? Math.floor(gap / 1000) : -1;
    };
    chain.slice(0, -1).forEach(function (child, i) {
      const parent = chain[i + 1];
      from.push(parent.id + ' ' + (child.from || '?'));
      holder.push(parent.id + ' ' + parent.to);
      to.push(parent.id + ' ' + child.to);
      parent.delegates.forEach(function (one) {
        names.push(parent.id + ' ' + one);
      });
      depths.push(parent.depth - 1 - child.depth);
      margins.push(seconds(parent.expiresAt, child.expiresAt),
        boundary.APPROVALS.indexOf(child.approval) -
          boundary.APPROVALS.indexOf(parent.approval));
      margins.push(child.unattended && !parent.unattended ? -1 : 0);
      if (parent.notBefore) {
        margins.push(seconds(child.notBefore, parent.notBefore));
      }
      const each = function (kind: string, mine: string[],
          theirs: string[]): void {
        mine.forEach(function (value) {
          lists.push(AgentVerdicts.text(parent.id, kind, value) + END);
        });
        passes.push(...AgentVerdicts.passed(parent.id, kind, theirs));
      };
      each('scope', child.scopes, parent.scopes);
      each('audience', child.audiences, parent.audiences);
      each('resource', child.resources, parent.resources);
      each('operation', child.operations, parent.operations);
      each('delegate', child.delegates, parent.delegates);
    });
    env(FACT.LINK_FROM, from);
    env(FACT.LINK_HOLDER, holder);
    env(FACT.LINK_TO, to);
    env(FACT.LINK_NAMES, names);
    env(FACT.MARGIN, margins, TYPE.INTEGER);
    env(FACT.DEPTH_MARGIN, depths, TYPE.INTEGER);
    env(FACT.LINK_LISTS, lists);
    env(FACT.PARENT_PASSES, passes);
    log.debug("Leaving AgentVerdicts.links().");
  }

  /**
   * The boundary's answer to some questions at once.
   *
   * @param action - what is asked
   * @param facts - what the registers say
   * @param questions - what it is asked about
   * @param acting - the operations and resources of the whole ask
   * @param where - the addresses of the whole ask, and what they named
   * @returns the refusal, with the values it is about where it says them, or
   *   null for a Permit
   */
  private bounded(action: string, facts: Facts, questions: Question[],
      acting: string[],
      where: Where = { at: [], seen: new Map(), apps: new Map() }):
      Denied | null {
    const { log } = this.deps;
    log.debug("Entering AgentVerdicts.bounded().");
    let answer: Json = null;
    // Read once, where a register that cannot be read is an answer nobody
    // can act on.
    let wanted: string[] = [];
    try {
      wanted = AgentVerdicts.wanted(questions, where);
      this.built = this.built || boundary.build();
      answer = this.deps.pdp().evaluate(this.built,
        this.request(action, facts, questions, acting, wanted), {});
    } catch (e) {
      log.debug("Caught in AgentVerdicts.bounded(): " +
        ((e && (e as Error).message) || e));
      answer = { status: { message: String((e && (e as Error).message) ||
        e) } };
    }
    const found = ((answer.obligations as Json[]) || []).filter((one) =>
      one && one.id === boundary.OBLIGATION)[0];
    const said = ((found && found.assignments) || []).filter((one: Json) =>
      one.attributeId === boundary.REASON)[0];
    let out: Denied | null = null;
    if (answer.decision === model.DECISION.DENY) {
      const reason = String((said && (said.lexical !== undefined
        ? said.lexical : said.value)) || '');
      const listed = function (id: string): string[] {
        return found ? found.assignments.filter((one: Json) =>
          one.attributeId === id).map((one: Json) => String(one.value)) : [];
      };
      // The never rule names what is clear of the list. Whatever it does not
      // name is refused, so an answer that names nothing refuses it all.
      const clear = new Set(listed(boundary.CLEAR));
      out = { reason: reason, approval: AgentClassRule.approvalIn(answer),
        outside: new Set(reason === 'never'
          ? wanted.filter((one) => !clear.has(one))
          : listed(boundary.OUTSIDE)),
        why: 'the delegation boundary denied it: ' +
          (reason || 'it gave no reason') };
    } else if (answer.decision !== model.DECISION.PERMIT ||
        (answer.obligations || []).length) {
      const status = answer.status || {};
      out = { reason: 'unknown', outside: new Set(), why: 'this service does ' +
        'not know everything the delegation boundary asks: ' +
        String(status.message || status.code || 'no reason was given') };
    }
    log.debug("Leaving AgentVerdicts.bounded(). " +
      (out ? out.reason : 'Permit.'));
    return out;
  }

  /**
   * Asks both policies.
   *
   * @param asked - `action`; `about`, what `agent_question.ts` gathered;
   *   `questions`, one for each value, or none for the agent alone; and
   *   `policies`, the names of entries to ask as well as the realm's
   * @returns what is allowed, and why the rest is not
   */
  ask(asked: { action: string, about: Gathered, questions?: Question[],
               policies?: string[] }): Verdict {
    const { log } = this.deps;
    log.debug("Entering AgentVerdicts.ask(). " + asked.action);
    const questions = asked.questions && asked.questions.length
      ? asked.questions : [{}];
    const out: Verdict = { ok: false, kept: [], dropped: [], refused: null,
      policy: { name: '', id: '', revision: 0, digest: '' }, advice: [] };
    const drop = function (question: Question, why: Refused): void {
      out.dropped.push(Object.assign({ question: question }, why));
    };
    const about = asked.about;
    if (about.ok !== true) {
      const code = about.code && asked.action !== ACTION.USE ? about.code
        : AgentVerdicts.codeOf(about.reason, asked.action);
      out.refused = { reason: about.reason, code: code, why: about.why };
      questions.forEach((one) => drop(one, out.refused as Refused));
      log.debug("Leaving AgentVerdicts.ask(). Not known.");
      return out;
    }
    let kept = questions.filter(function (one) {
      const sound = AgentVerdicts.values(one).every((value) =>
        AgentVerdicts.sound(value[0], value[1]));
      if (!sound) {
        drop(one, { reason: 'value', why: 'the value is not one a ' +
          'delegation can name',
        code: AgentVerdicts.codeOf('value', asked.action) });
      }
      return sound;
    });
    const acting = AgentVerdicts.acting(questions);
    kept = this.within(asked.action, about.facts, kept, acting, drop);
    if (kept.length && REALM.indexOf(asked.action) >= 0) {
      kept = this.byRealm(asked.action, about.facts, kept, out,
        asked.policies || []);
    }
    // What was approved is one thing: without it nothing else is issued.
    const lost = about.facts.approvedFor ? out.dropped.filter(
      (one) => one.question.operation !== undefined) : [];
    kept = lost.length ? [] : kept;
    out.kept = kept;
    out.ok = kept.length > 0;
    if (!out.ok) {
      const { reason, code, why, approval } = lost[0] || out.dropped[0];
      out.refused = { reason: reason, code: code, why: why,
                      approval: approval || null };
    }
    log.debug("Leaving AgentVerdicts.ask(). " + out.kept.length + " kept.");
    return out;
  }

  /**
   * Asks whether an approval given as one kind may be recorded, or stand for
   * an act. The boundary alone is asked: no realm's policy makes a weaker one
   * enough, and one stored from before the rule changes nothing.
   *
   * @param given - the kind it was given as
   * @param needed - every kind that is asked for
   * @returns the verdict
   */
  acceptsApproval(given: string, needed: string[]): Verdict {
    const { log } = this.deps;
    log.debug("Entering AgentVerdicts.acceptsApproval().");
    const facts: Partial<Facts> = { basis: 'approval', chain: [], holders: [],
      semantics: [], allowedSemantics: [], approvedFor: null,
      forbidden: { operations: [], resources: [] },
      approvalGiven: given, approvalNeeded: needed };
    const out = this.ask({ action: ACTION.ACCEPT_APPROVAL,
                           about: { ok: true, facts: facts as Facts } });
    log.debug("Leaving AgentVerdicts.acceptsApproval(). " + out.ok);
    return out;
  }

  /**
   * Whether the realm's policy ends a live execution session, now that the
   * risk of its agent was assessed: only where it answers Deny. The boundary
   * is not asked, because what it refuses it refuses at the next use.
   *
   * @param about - what `agent_question.ts` gathered about the session
   * @returns true when the session has to end
   */
  endsSession(about: Gathered): boolean {
    const { log, policy } = this.deps;
    log.debug("Entering AgentVerdicts.endsSession().");
    let ends = false;
    if (about.ok === true) {
      const facts = about.facts;
      const said = policy.judgeWith(policy.load(policy.POLICY_NAME),
        Object.assign({}, facts, { action: ACTION.CONTINUE,
          operation: ACTION.CONTINUE, scope: '', audience: facts.audience,
          resource: facts.audience || facts.agentId }));
      ends = said.permit !== true && said.code === DENIED;
    } else {
      log.info('agents: a session was not put to the policy: ' + about.why);
    }
    log.debug("Leaving AgentVerdicts.endsSession(). " + ends);
    return ends;
  }

  /**
   * Which operations the realm's policy has a person approve each time,
   * whatever a delegation says: it refuses them with the obligation to have
   * them approved, and permits them as if they were. The boundary is not
   * asked, as nothing is about to be done. One the policy refuses for
   * another reason is not named, because what it would say then is unknown.
   *
   * @param about - what `agent_question.ts` gathered, with no approval
   * @param questions - an operation and a resource each
   * @returns the questions of those operations
   */
  approvedEachTime(about: Gathered, questions: Question[]): Question[] {
    const { log } = this.deps;
    log.debug("Entering AgentVerdicts.approvedEachTime().");
    if (about.ok !== true) {
      log.debug("Leaving AgentVerdicts.approvedEachTime(). Not known.");
      return [];
    }
    const facts = about.facts;
    const judged = (given: Facts, some: Question[]): Verdict => {
      const said: Verdict = { ok: false, kept: [], dropped: [], refused: null,
        policy: { name: '', id: '', revision: 0, digest: '' }, advice: [] };
      said.kept = this.byRealm(ACTION.ACT, given, some, said, []);
      return said;
    };
    const out = judged(facts, questions).dropped.filter((one) =>
      !!one.approval).map((one) => one.question).filter((one) =>
      judged(Object.assign({}, facts, { approval: 'approved', approvedFor: {
        operation: String(one.operation), resource: String(one.resource) } }),
      [one]).kept.length === 1);
    log.debug("Leaving AgentVerdicts.approvedEachTime(). " + out.length);
    return out;
  }

  /**
   * What the boundary leaves. It is asked about everything at once. Where
   * its answer names the values that nothing covers, the questions they are
   * of are dropped and it is asked again about the rest; any other answer is
   * about all of them.
   *
   * @param action - what is asked
   * @param facts - what the registers say
   * @param questions - what it is asked about
   * @param acting - the operations and resources of the whole ask
   * @param drop - takes a question that is refused, and why
   * @returns the questions that are left
   */
  private within(action: string, facts: Facts, questions: Question[],
      acting: string[], drop: (one: Question, why: Refused) => void):
      Question[] {
    const { log } = this.deps;
    log.debug("Entering AgentVerdicts.within(). " + questions.length);
    const refused = new Map<Question, Refused>();
    // One ask: its addresses, and what each value names there, read once.
    const where: Where = { at: AgentVerdicts.places(questions),
                           seen: new Map(), apps: new Map() };
    let kept = questions;
    let got = kept.length ? this.bounded(action, facts, kept, acting, where)
      : null;
    while (got) {
      const { reason, why, outside, approval } = got;
      const named = kept.filter((one) =>
        AgentVerdicts.names(one, facts, where, outside));
      // Nothing named, or nothing this service asked: all of it is refused.
      const gone = new Set(named.length ? named : kept);
      gone.forEach((one) => refused.set(one, { reason: reason, why: why,
        approval: approval,
        code: AgentVerdicts.codeOf(reason, action, one) }));
      kept = kept.filter((one) => !gone.has(one));
      got = kept.length ? this.bounded(action, facts, kept, acting, where)
        : null;
    }
    questions.forEach(function (one) {
      const why = refused.get(one);
      if (why) {
        drop(one, why);
      }
    });
    log.debug("Leaving AgentVerdicts.within(). " + kept.length);
    return kept;
  }

  // What the realm's policy, and each other one named, leaves.
  private byRealm(action: string, facts: Facts, questions: Question[],
      out: Verdict, more: string[]): Question[] {
    const { log, policy } = this.deps;
    log.debug("Entering AgentVerdicts.byRealm().");
    let kept = questions;
    [policy.POLICY_NAME].concat(more).forEach(function (name, i) {
      const loaded = policy.load(name);
      if (!i) {
        out.policy = loaded.ref;
      }
      kept = kept.filter(function (one) {
        const acts = one.operation === undefined ? one.acts : one.operation;
        const said = policy.judgeWith(loaded, Object.assign({}, facts, {
          action: action, operation: one.operation || action,
          scope: one.scope || '',
          audience: one.audience || facts.audience,
          resource: one.resource || one.target || one.audience ||
            facts.audience || one.scope || facts.relationshipId ||
            facts.agentId,
          operationClasses: acts === undefined ? []
            : operations.wordsFor(facts.classes, acts),
          asksFor: acts === undefined ? []
            : AgentVerdicts.acting([{ operation: acts,
              ...(one.resource === undefined ? {}
                : { resource: one.resource }) }]),
          approvedActs: facts.approvedFor ? AgentVerdicts.acting(
            [{ operation: facts.approvedFor.operation,
               resource: facts.approvedFor.resource }]) : [] }));
        if (!said.permit) {
          out.dropped.push({ question: one, reason: said.reason || 'policy',
                             code: said.code, why: said.why,
                             approval: said.approval });
        } else {
          out.advice.push(...(said.advice || []));
        }
        return said.permit;
      });
    });
    log.debug("Leaving AgentVerdicts.byRealm(). " + kept.length);
    return kept;
  }

  /**
   * A refusal in the shape the stores answer with.
   *
   * @param verdict - a verdict that kept nothing
   * @param sentence - what the caller may be told
   * @returns `{ ok: false, errors }`, marked with the code
   */
  refusal(verdict: Verdict, sentence?: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentVerdicts.refusal().");
    const why = verdict.refused || { code: UNKNOWN, why: 'nothing was kept',
                                     reason: '' };
    const out = this.deps.errorCodes.mark({ ok: false,
      errors: [sentence || SENTENCES[why.reason] || SENTENCES.other] },
    why.code);
    log.info(this.deps.errorCodes.tag(why.code) + 'agents: refused: ' +
      why.why);
    log.debug("Leaving AgentVerdicts.refusal().");
    return out;
  }
}

/** What a caller is told. It never says which policy or register refused. */
const SENTENCES: Record<string, string> = Object.freeze({
  'held': 'That agent is held on this host.',
  'lifecycle': 'The agent is not active.',
  'uncovered': 'The request is outside the delegation.',
  'not-delegate': 'That agent is not the delegate.',
  'semantics': 'The delegation does not allow impersonation.',
  'no-host': 'Name the agent host.',
  'never': 'No agent may do that.',
  'class-approval': 'That operation needs a person\'s approval.',
  'workload-evidence': 'That operation needs the workload credential of ' +
    'the agent, presented in this session.',
  'session-other': 'That session is not for this agent, delegation and ' +
    'audience.',
  'session-ended': 'That session is not live.',
  'other': 'The agent may not do this now.'
});

const shared = new AgentVerdicts(AgentVerdicts.defaultDeps());

/**
 * May this agent do this (#3028).
 *
 * @namespace
 */
const api = {
  AgentVerdicts: AgentVerdicts,
  ACTION: ACTION,
  codeOf: AgentVerdicts.codeOf,
  ask: (asked: Parameters<AgentVerdicts['ask']>[0]): Verdict =>
    shared.ask(asked),
  endsSession: (about: Gathered): boolean => shared.endsSession(about),
  acceptsApproval: (given: string, needed: string[]): Verdict =>
    shared.acceptsApproval(given, needed),
  approvedEachTime: (about: Gathered, questions: Question[]): Question[] =>
    shared.approvedEachTime(about, questions),
  refusal: (verdict: Verdict, sentence?: string): Json =>
    shared.refusal(verdict, sentence)
};

export = api;
