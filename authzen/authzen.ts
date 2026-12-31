// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: authzen.ts
//
// ===========================================================================
// THE AUTHZEN AUTHORIZATION API (#563): THE ROUTES.
//
//   POST /access/v1/evaluation    one access evaluation (section 6) — #1161
//   GET  /.well-known/authzen-configuration[/realm/<id>]
//                                 the PDP's metadata (section 9) — #1163
//   POST /access/v1/evaluations   a batch of evaluations (section 7) — #1164
//   POST /access/v1/search/{subject,resource,action}
//                                 the three searches (section 8) — #1175
//   POST /access/v1/access-requests
//   GET  /access/v1/access-requests/schema
//   GET  /access/v1/access-requests/catalogs/:evaluation[/entitlements]
//   GET  /access/v1/access-requests/catalogs/:evaluation/entitlement-scopes
//   GET  /access/v1/access-requests/:id
//   POST|DELETE /access/v1/access-requests/:id/cancel
//                                 the Access Request and Approval Profile's
//                                 submission, its schema, task status and
//                                 cancellation (`authzen_access_request.ts`)
//                                 — #1180, the schema #1204
//
// per realm, under the realm's prefix. Deliberately thin, as `xacml/xacml.ts`
// is: it reads a request, asks `authzen_caller.ts` who is asking and whether
// they may, asks `authzen_map.ts` what the question is, hands the XACML
// request to the XACML surface's own `decide()` against the realm's ROOT
// policy and `enforce()`s the answer deny-biased, and writes what comes back.
// No decision logic lives here. **An application that enforces fine-grained
// authorization is the one exception (#564, P4)**: its evaluations are
// decided against ITS OWN policy, through `xacml/fga_pep.ts`'s
// `decideAccess()`, with the same result rules — `evaluateOne()` argues it.
// **An AI agent is decided TWICE (#3028).** `agent_decision.ts` first: its
// delegation, its execution session, its holds and the realm's agent
// authorization policy. A denial there is the answer. A permit there grants
// nothing by itself: the evaluation is then decided as anybody's is, and
// both must permit. Each decision about an agent is kept with its reasons
// (`xacml/agent_explanations.ts`), and `context.sts_agent` of the answer
// names it. The same holds for every candidate of a search, less the record.
//
// **A DENIAL IS A 200, AN ERROR IS NOT.** Section 5.5: `decision: false` is
// an answer. A request that could not be evaluated is 400 (its shape or a
// value), 401 (no caller), 403 (a caller that may not ask, or not about that
// application) or 500 (a fault the PDP reached), and never `false` — a PEP
// told `false` about a broken policy enforces its bias over somebody else's
// outage.
//
// **`X-Request-ID` IS ECHOED** whenever it was sent (section 10.1's MUST), on
// every answer including a refusal, and only when it is a printable token of
// at most 128 characters: a header value this service reflects is never
// arbitrary text.
//
// ---------------------------------------------------------------------------
// TYPESCRIPT, AS A CLASS (#50): `AuthzenSurface` takes what it uses through
// its constructor, `registerRoutes(app)` holds every route and requiring this
// module registers none — `common/protocol_stack.ts` calls it at 23c-ii,
// right after the XACML family's two. The exports are facades over the
// instance the root builds (`common/instance_slot.ts`).
// ===========================================================================

import helpers = require('../common/helpers');
import realms = require('../common/realms');
import InstanceSlot = require('../common/instance_slot');
import catalogue = require('./authzen_catalogue');
import map = require('./authzen_map');
import callers = require('./authzen_caller');
import search = require('./authzen_search');
import exchange = require('./authzen_exchange');
import accessRequests = require('./authzen_access_request');
import authzenModel = require('./authzen_model');
import agentDecision = require('./agent_decision');
import AuthzenProperties = require('./properties');
import cellPeople = require('../common/cell_people');
import agentExplanations = require('../xacml/agent_explanations');
import HttpStatus = require('../common/http_status');

const { log } = helpers;

type Req = import('express').Request;
type Res = import('express').Response;
type Handler = (req: Req, res: Res, next?: () => void) => unknown;

// The routes' own table of what an express app offers.
interface RouteTable {
  get(path: string, ...handlers: Handler[]): unknown;
  post(path: string, ...handlers: Handler[]): unknown;
  delete(path: string, ...handlers: Handler[]): unknown;
}

// The identifier of the API's own resource object, which carries the
// catalogue and whose absence turns the API off (#1140's rule).
const API_OBJECT = 'sts-authzen-api';

// The paths.
const EVALUATION_PATH = '/access/v1/evaluation';
const EVALUATIONS_PATH = '/access/v1/evaluations';
const METADATA_PATH = '/.well-known/authzen-configuration';
// The three searches (#1175), at the specification's default paths.
const SEARCH_PATH = '/access/v1/search/';

// The batch semantics (section 7.1.2) and the one meant when none is
// named: the model's (`models/authzen/authzen.tsp`, #1579).
const SEMANTIC_FIELD = authzenModel.fieldOf('evaluations',
                                            'options.evaluations_semantic');
const SEMANTICS = Object.freeze(SEMANTIC_FIELD.values.slice(0));

// The members a batch item overrides WHOLE (section 7.1.1): an
// evaluation's, as the model declares them.
const ITEM_MEMBERS = Object.freeze(authzenModel.request('evaluation').fields
  .map(function (field: any) {
    return field.name;
  }));

// A request id this service will echo.
const REQUEST_ID = /^[\x21-\x7e]{1,128}$/;

// What a PEP is told when an application that enforces fine-grained
// authorization has no usable policy (#564, STS-AUTHZEN-0046): that it is an
// error, and nothing about the policy, which is the deployment's business.
const UNUSABLE_MESSAGE = 'The application\'s fine-grained authorization ' +
  'policy cannot be used, so the request could not be evaluated.';

// What a PEP is told when a permit for an AI agent could not be recorded
// (#3028, STS-AGENT-0447).
const UNRECORDED_MESSAGE = 'The decision could not be recorded, so the ' +
  'request was not permitted.';

// One evaluation's result: a decision, or an error, with what was recorded.
interface ItemResult {
  status: number;
  decision: boolean;
  context?: any;
  error?: { status: number; message: string };
  code?: string;
  // A `false` because it could not be decided: Indeterminate, or a register
  // or a policy about an agent that could not be asked. For a door inside
  // this service: it is in no answer of the AuthZEN API.
  undecided?: boolean;
}

// What became of the claim on one spent approval: `ok` until a yes is given
// on it, `used`, or `unread`; and the claim, while it is this request's.
interface OnceClaim {
  state: string;
  handle: any;
}

// A decision about an AI agent on its way through an evaluation: its id,
// what decided and what was known, and the denial when it is one.
interface AgentGate {
  id: string;
  answer: { verdict: any; facts: any; approval?: any; spends?: any;
    carried?: any };
  denied: ItemResult | null;
}

interface SurfaceDeps {
  log: typeof log;
  helpers: any;
  config: any;
  audit: any;
  errorCodes: any;
  realms: any;
  applications: any;
  caller: any;
  search: any;
  // The OAuth 2.0 Token Exchange Binding (#1181).
  exchange: any;
  loadXacml(): any;
  loadMonitor(): any;
  // The embedded FGA PEP (#564, P4), for an application that enforces
  // fine-grained authorization: lazily, as the XACML surface is.
  loadFgaPep(): any;
  // The cluster's once-only claim, for a permit on a spent approval.
  claim(options: any): Promise<any>;
  // Gives a claim back, where no yes was given on it.
  release(handle: any): Promise<any>;
  // UMA 2.0's PEP, store and grant (#1196), lazily: an evaluation about a
  // registered UMA resource is decided by UMA's layers.
  loadUma(): any;
  // The authorization server's published-document signer, for
  // `signed_metadata` (#1178): required when a document is signed.
  loadOauth2(): any;
  // The Access Request and Approval Profile (#1180): the instance the root
  // built, through its facades.
  accessRequests: any;
}

/**
 * The AuthZEN Authorization API's routes over the XACML engine.
 */
// The AuthZEN resource type naming a registered UMA 2.0 resource (#1196):
// its `id` is the resource's `_id`, as the protection API answered it.
const UMA_RESOURCE_TYPE = 'uma_resource';

class AuthzenSurface {
  // A REQUESTABLE DENIAL'S BINDING TOKEN, DEFERRED (#1955 P8 follow-up):
  // where the realm's keys are in the HSM, the routes set this list around
  // their synchronous evaluations, `requestableDenial()` defers each token's
  // signature to it, and the answer is sent once `settleDenials()` has
  // signed them off the event loop. Null otherwise: a software key signs in
  // place, as it always did. One synchronous call holds it at a time.
  private denialDeferral: any[] | null = null;

  // What `claimed()` claimed for the evaluations being run, or null.
  private onceClaims: Map<string, OnceClaim> | null = null;

  /**
   * Builds the surface over its dependencies.
   *
   * @param deps - the logger, settings, audit log, error codes, realms, the
   *   application registry, the caller checks, and lazy loaders for the
   *   XACML surface and its monitor
   */
  constructor(private readonly deps: SurfaceDeps) {
    deps.log.debug("Entering AuthzenSurface.constructor().");
    deps.log.debug("Leaving AuthzenSurface.constructor().");
  }

  /**
   * The dependencies built from the real modules, as the composition root
   * passes them.
   *
   * @returns the dependencies
   */
  static defaultDeps(): SurfaceDeps {
    log.debug("Entering AuthzenSurface.defaultDeps().");
    log.debug("Leaving AuthzenSurface.defaultDeps().");
    return {
      log: log,
      helpers: helpers,
      config: require('../common/config'),
      audit: require('../common/audit'),
      errorCodes: require('../common/error_codes'),
      realms: require('../common/realms'),
      applications: require('../common/applications'),
      caller: new callers.AuthzenCaller(callers.AuthzenCaller.defaultDeps()),
      search: new search.AuthzenSearch(search.AuthzenSearch.defaultDeps()),
      exchange: new exchange.AuthzenTokenExchange(
        exchange.AuthzenTokenExchange.defaultDeps()),
      loadXacml: function (): any {
        log.debug("Entering loadXacml().");
        log.debug("Leaving loadXacml().");
        return require('../xacml/xacml');
      },
      loadMonitor: function (): any {
        log.debug("Entering loadMonitor().");
        log.debug("Leaving loadMonitor().");
        return require('../xacml/xacml_monitor');
      },
      claim: function (options: any): Promise<any> {
        log.debug("Entering claim().");
        log.debug("Leaving claim().");
        return require('../cluster/cluster_claims').claim(options);
      },
      release: function (handle: any): Promise<any> {
        log.debug("Entering release().");
        log.debug("Leaving release().");
        return require('../cluster/cluster_claims').release(handle);
      },
      loadUma: function (): any {
        log.debug("Entering loadUma().");
        log.debug("Leaving loadUma().");
        return { surface: require('../uma/uma'),
                 store: require('../uma/uma_store'),
                 pep: require('../uma/uma_pep'),
                 grant: require('../uma/uma_grant') };
      },
      loadFgaPep: function (): any {
        log.debug("Entering loadFgaPep().");
        log.debug("Leaving loadFgaPep().");
        return require('../xacml/fga_pep');
      },
      loadOauth2: function (): any {
        log.debug("Entering loadOauth2().");
        log.debug("Leaving loadOauth2().");
        return require('../oauth-oidc/oauth2');
      },
      accessRequests: accessRequests
    };
  }

  /**
   * Whether the API answers in this realm: `authzen.enabled`, and the XACML
   * engine it decides with (`xacml.enabled`).
   *
   * @returns true when both are on
   */
  enabled(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AuthzenSurface.enabled().");
    log.debug("Leaving AuthzenSurface.enabled().");
    return config.value('authzen.enabled') !== false &&
           config.value('xacml.enabled') !== false;
  }

  /**
   * The realm's resource object for this API, or null when an operator
   * removed it — which turns the API off.
   *
   * @returns the registry's view of `sts-authzen-api`, or null
   */
  apiObject(): any {
    const { log, applications } = this.deps;
    log.debug("Entering AuthzenSurface.apiObject().");
    let found = null;
    try {
      found = applications.get(API_OBJECT);
    } catch (e) {
      log.debug("Caught in AuthzenSurface.apiObject(): " +
                ((e && e.message) || e));
      found = null;
    }
    log.debug("Leaving AuthzenSurface.apiObject(). " + !!found);
    return found;
  }

  // THE ROUTES STAY REGISTERED AND ANSWER 403 when the API is off: the
  // feature being off and the URL being wrong are different sentences to a
  // PEP. 403, not the 501 XACML answers (#2208, rcbj: "Follow the spec, but
  // return 403 otherwise"): AuthZEN 1.0 prescribes no status for an API a
  // PDP has switched off — section 10.1.2 defines 400, 401, 403 and 500,
  // and section 9.1.1 says only that an endpoint absent from the metadata
  // is one the PDP "is not capable" of.
  private offCheck(res: Res): boolean {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug("Entering AuthzenSurface.offCheck().");
    if (!self.enabled()) {
      errorCodes.mark(res, 'STS-AUTHZEN-0013');
      callers.send(res, 403, 'The AuthZEN API is turned off in this realm ' +
                   '(authzen.enabled, or xacml.enabled, whose engine it ' +
                   'decides with).');
      log.debug("Leaving AuthzenSurface.offCheck(). Off.");
      return true;
    }
    if (!self.apiObject()) {
      errorCodes.mark(res, 'STS-AUTHZEN-0014');
      callers.send(res, 403, 'This realm has no ' + API_OBJECT + ' ' +
                   'application, the AuthZEN API\'s resource object, so the ' +
                   'API is off here.');
      log.debug("Leaving AuthzenSurface.offCheck(). No object.");
      return true;
    }
    log.debug("Leaving AuthzenSurface.offCheck(). On.");
    return false;
  }

  /**
   * Echoes the caller's `X-Request-ID`, when it is one this service will
   * reflect.
   *
   * @param req - the request
   * @param res - the response
   * @returns the id, or ''
   */
  requestId(req: Req, res: Res): string {
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.requestId().");
    const sent = String(req.headers['x-request-id'] || '');
    if (!REQUEST_ID.test(sent)) {
      log.debug("Leaving AuthzenSurface.requestId(). None to echo.");
      return '';
    }
    res.set('X-Request-ID', sent);
    log.debug("Leaving AuthzenSurface.requestId().");
    return sent;
  }

  /**
   * Refuses a request whose `Content-Type` is not `application/json`
   * (#936): 415, STS-AUTHZEN-0117.
   *
   * AuthZEN 1.0 section 10.1: "Requests MUST include a `Content-Type`
   * header with the value `application/json`". The section does not say
   * what a PDP answers otherwise, and RFC 9110 section 15.5.16 does: 415
   * Unsupported Media Type. A parameter (`; charset=utf-8`) is allowed, and
   * the media type is compared case-insensitively (RFC 9110 section
   * 8.3.1). An absent header is refused too, since the MUST is to include
   * it. Until #936 this API read any body as JSON whatever it was labelled
   * (`app.js`'s text parser takes every type), so a `text/plain` request
   * was answered 200, which the OpenID Foundation's
   * `*-reject-non-json-content-type` modules fail.
   *
   * The check is the TRANSPORT's, not the body's, so it is here rather
   * than in `models/authzen/authzen.tsp`, which reads members. It runs
   * after the caller is admitted, so a stranger is told 401 first, and
   * before anything reads the body.
   *
   * @param req - the request
   * @param res - the response
   * @returns true when the request was refused
   */
  notJson(req: Req, res: Res): boolean {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AuthzenSurface.notJson().");
    if (AuthzenSurface.isJsonType(req.headers['content-type'])) {
      log.debug("Leaving AuthzenSurface.notJson(). JSON.");
      return false;
    }
    errorCodes.mark(res, 'STS-AUTHZEN-0117');
    callers.send(res, 415, 'The request must carry Content-Type: ' +
                 'application/json (AuthZEN 1.0 section 10.1).');
    log.debug("Leaving AuthzenSurface.notJson(). Refused.");
    return true;
  }

  /**
   * Whether a `Content-Type` value names `application/json`, with or
   * without parameters.
   *
   * @param value - the header's value, or undefined
   * @returns true for application/json
   */
  static isJsonType(value: unknown): boolean {
    log.debug("Entering AuthzenSurface.isJsonType().");
    const type = String(value || '').split(';')[0].trim().toLowerCase();
    log.debug("Leaving AuthzenSurface.isJsonType(). " + type);
    return type === 'application/json';
  }

  /**
   * The realm's catalogue rows, read off its resource object.
   *
   * @returns the rows
   */
  rows(): any[] {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug("Entering AuthzenSurface.rows().");
    const object = self.apiObject();
    const values = object && object.fields
      ? object.fields.authzenAttribute : null;
    const read = catalogue.rowsOf(values);
    if (read.problems.length) {
      log.warn(errorCodes.tag('STS-AUTHZEN-0010') + 'authzen: ' +
               read.problems.length + ' value(s) of authzenAttribute on ' +
               API_OBJECT + ' are not used: ' +
               read.problems.slice(0, 3).join('; '));
    }
    log.debug("Leaving AuthzenSurface.rows(). " + read.rows.length);
    return read.rows;
  }

  /**
   * Parses a request body as JSON, or null when it is not JSON.
   *
   * @param req - the request
   * @returns the parsed value, or undefined when it does not parse
   */
  static bodyOf(req: Req): unknown {
    log.debug("Entering AuthzenSurface.bodyOf().");
    const raw = typeof req.body === 'string' ? req.body
      : (Buffer.isBuffer(req.body) ? req.body.toString('utf8') : '');
    try {
      log.debug("Leaving AuthzenSurface.bodyOf().");
      return JSON.parse(raw);
    } catch (e) {
      log.debug("Caught in AuthzenSurface.bodyOf(): " +
                ((e && e.message) || e));
      log.debug("Leaving AuthzenSurface.bodyOf(). Not JSON.");
      return undefined;
    }
  }

  /**
   * Whether a subject type names a directory person in this realm
   * (`authzen.resolveSubjectTypes`).
   *
   * @param type - `subject.type`
   * @returns true when the PIP is to answer for it
   */
  resolves(type: string): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AuthzenSurface.resolves().");
    const raw = config.value('authzen.resolveSubjectTypes');
    const list = (Array.isArray(raw) ? raw : String(raw || '').split(','))
      .map(function (one: unknown) {
        return String(one).trim();
      }).filter(Boolean);
    log.debug("Leaving AuthzenSurface.resolves().");
    return list.indexOf(String(type)) >= 0;
  }

  /**
   * The decision about an AI agent, or null when the subject is not one
   * (`agent_decision.ts`).
   *
   * @param evaluation - the evaluation `authzen_map.ts` read
   * @param caller - the admitted caller
   * @param application - the application asked about, where the question is
   *   about a call. An approval of an exchanged token's is looked for only
   *   then
   * @returns `{ verdict, facts }`, or null
   */
  private decideAgent(evaluation: any, caller: any,
                      application?: string, binding?: boolean): any {
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.decideAgent().");
    log.debug("Leaving AuthzenSurface.decideAgent().");
    return agentDecision.decide(evaluation, caller, application
      ? { application: application, own: this.deps.caller.ownNames(caller) }
      : null, binding);
  }

  /**
   * Which records a decision about an agent is found by, for the audit row
   * and for the answer. A name that was never learned is left out.
   *
   * @param gate - the decision, or null
   * @returns `context.sts_agent`, or null
   */
  static agentContext(gate: AgentGate | null): any {
    log.debug("Entering AuthzenSurface.agentContext().");
    if (!gate) {
      log.debug("Leaving AuthzenSurface.agentContext(). Not an agent.");
      return null;
    }
    const { verdict, facts } = gate.answer;
    // For how many seconds an enforcement point may use this answer again:
    // none, so a Permit is never held past a revocation.
    const out: any = { decision_id: gate.id, max_age: 0 };
    if (verdict.policy.id) {
      out.policy = verdict.policy.id;
    }
    if (verdict.policy.revision) {
      out.policy_revision = verdict.policy.revision;
    }
    if (facts.relationshipId) {
      out.delegation = facts.relationshipId;
    }
    if (facts.sessionId) {
      out.session = facts.sessionId;
    }
    log.debug("Leaving AuthzenSurface.agentContext().");
    return out;
  }

  /**
   * What a decision's audit row names of the agent it was about, each under
   * a name of its own: a sentence is cut at the summary's length, and an
   * auditor who follows one execution session looks it up by `sessionId`.
   *
   * @param gate - the decision, or null
   * @returns the row's detail, or undefined when it was about no agent
   */
  static agentDetail(gate: AgentGate | null): any {
    log.debug("Entering AuthzenSurface.agentDetail().");
    const context = AuthzenSurface.agentContext(gate);
    log.debug("Leaving AuthzenSurface.agentDetail().");
    return !gate || !context ? undefined : {
      sessionId: context.session || '',
      agentId: String(gate.answer.facts.agentId || ''),
      decisionId: context.decision_id, delegationId: context.delegation,
      policy: context.policy, policyRevision: context.policy_revision,
      riskAssessment: gate.answer.facts.assessmentId || undefined,
      // An approval of the agent above, carried over to its gateway's agent
      // (#3585): both agents are named.
      ...AuthzenSurface.carriedDetail(gate.answer.carried) };
  }

  /**
   * What an audit row says of an approval the answer rests on that is
   * another agent's, carried over to its gateway's agent (#3585): both
   * agents, and the approval.
   *
   * @param carried - `agent_decision.ts`'s `carried`, or null
   * @returns the members to add, none where nothing was carried
   */
  static carriedDetail(carried: any): any {
    log.debug("Entering AuthzenSurface.carriedDetail().");
    log.debug("Leaving AuthzenSurface.carriedDetail(). " + !!carried);
    return carried ? { approvalCarriedFrom: String(carried.from),
      approvalCarriedTo: String(carried.to),
      approvalId: String(carried.approvalId) } : {};
  }

  /**
   * Keeps one decision about an agent, under the id the answer names.
   *
   * @param gate - the decision, or null
   * @param outcome - what the caller is told in the end
   * @param batchId - the request id, or ''
   * @returns false when it could not be kept
   */
  private keepAgent(gate: AgentGate | null,
                    outcome: 'permit' | 'deny' | 'error',
                    batchId: string): boolean {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AuthzenSurface.keepAgent().");
    let kept = true;
    if (gate) {
      try {
        agentExplanations.record(gate.id, gate.answer.facts,
                                 gate.answer.verdict, outcome, batchId);
      } catch (e) {
        log.debug("Caught in AuthzenSurface.keepAgent(): " +
                  ((e && e.message) || e));
        log.error(errorCodes.tag('STS-AGENT-0447') + 'authzen: a decision ' +
                  'about an agent could not be kept: ' +
                  ((e && e.message) || e));
        kept = false;
      }
    }
    log.debug("Leaving AuthzenSurface.keepAgent(). " + kept);
    return kept;
  }

  /**
   * The obligation to have a person approve what an agent was denied, for a
   * caller that said it can carry one out (the Obligations Profile, whose
   * `false` may have obligations beside it). It is handed only where the
   * approval would be enough: the realm's own policy, which is asked after
   * the agent's, has to permit the same question.
   *
   * @param answer - the decision about the agent
   * @param evaluation - the evaluation
   * @param callerName - the admitted caller
   * @param application - the application asked about
   * @returns the obligations to hand, none for any other denial
   */
  private approvalAsked(answer: any, evaluation: any, callerName: string,
                        application: string): any[] {
    const { log, config } = this.deps;
    log.debug("Entering AuthzenSurface.approvalAsked().");
    const supported = evaluation.supportedObligations;
    if (!answer.approval || !Array.isArray(supported) ||
        config.value('authzen.obligationsProfile') === false) {
      log.debug("Leaving AuthzenSurface.approvalAsked(). Not said.");
      return [];
    }
    const handed = map.obligationsOf({ obligations: [answer.approval] })
      .handed.filter(function (one: any): boolean {
        return supported.indexOf(one.type) >= 0;
      });
    const after = handed.length ? this.decideEvaluation(evaluation,
      callerName, application, null, false) : null;
    const enough = !!after && !after.unusable &&
      after.outcome.decision === true;
    log.debug("Leaving AuthzenSurface.approvalAsked(). " + enough);
    return enough ? handed : [];
  }

  /**
   * AN AI AGENT IS DECIDED BEFORE THE REALM'S OWN POLICY (#3028). A denial
   * is recorded here and is the answer; a permit still has to be permitted
   * by what follows, which then records both.
   *
   * @param evaluation - the evaluation read and scoped
   * @param caller - the admitted caller
   * @param application - the application asked about
   * @param batchId - the request id, or ''
   * @param where - the endpoint, for the audit row
   * @param approvable - whether the answer may say that a person can
   *   approve this. Not for a token-exchange tuple, which has no such member:
   *   that exchange starts the approval itself
   * @returns the decision, `denied` set when it is the answer; null when
   *   the subject is not an agent
   */
  private agentGate(evaluation: any, caller: any, application: string,
                    batchId: string, where: string,
                    approvable: boolean, party?: boolean): AgentGate | null {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.agentGate().");
    // The token-exchange binding's requesting party is decided as itself:
    // this service's own token exchange decides the delegation.
    const answer = self.decideAgent(evaluation, caller,
                                    approvable ? application : '', !!party);
    if (!answer) {
      log.debug("Leaving AuthzenSurface.agentGate(). Not an agent.");
      return null;
    }
    const gate: AgentGate = { id: agentExplanations.newId(), answer: answer,
                              denied: null };
    require('../common/agent_metrics').record(
      answer.verdict.permit === true ? 'permits' : 'denies',
      evaluation.subject.id);
    if (answer.verdict.permit !== true) {
      self.deps.loadMonitor().record('authzen', { decision: 'Deny' });
      self.keepAgent(gate, 'deny', batchId);
      gate.denied = self.agentDenial(gate, evaluation, caller, application,
        batchId, where, approvable ? self.approvalAsked(answer, evaluation,
          caller.name, application) : []);
    }
    log.debug("Leaving AuthzenSurface.agentGate(). " + !gate.denied);
    return gate;
  }

  // Audits a denial about an agent, and answers it.
  private agentDenial(gate: AgentGate, evaluation: any, caller: any,
                      application: string, batchId: string, where: string,
                      obligations: any[]): ItemResult {
    const { log, audit } = this.deps;
    log.debug("Entering AuthzenSurface.agentDenial().");
    const verdict = gate.answer.verdict;
    audit.audit({
      action: 'authzen.decision',
      actor: caller.name,
      protocol: 'AuthZEN',
      errorCode: verdict.code,
      summary: where + ' decided false (an agent denial) for a ' +
        evaluation.subject.type + ' to ' + evaluation.action.name +
        ' a ' + evaluation.resource.type + ', application "' +
        application + '"' + (batchId ? ', request ' + batchId : '') +
        (obligations.length ? '; the caller was told that a person can ' +
          'approve it' : '') + '.',
      detail: AuthzenSurface.agentDetail(gate)
    });
    log.debug("Leaving AuthzenSurface.agentDenial().");
    return { status: HttpStatus.OK, decision: false,
      undecided: verdict.undecided === true,
      context: Object.assign({ sts_agent: AuthzenSurface.agentContext(
        gate) }, obligations.length ? { obligations: obligations } : {}) };
  }

  // A yes on a spent approval counts once, so it needs the claim `claimed()`
  // made for this request. Without it the agent's answer becomes a refusal:
  // the approval was used before, or whether it was could not be read.
  // Asked last, once every policy has said yes.
  private heldOnce(gate: AgentGate | null): boolean {
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.heldOnce().");
    const answer = gate ? gate.answer : null;
    if (!answer || !answer.spends) {
      log.debug("Leaving AuthzenSurface.heldOnce(). Nothing spent.");
      return true;
    }
    const held = (this.onceClaims || new Map())
      .get(String(answer.spends.approvalId));
    const state = held ? held.state : 'unread';
    if (state !== 'ok') {
      const used = state === 'used';
      answer.verdict = Object.assign({}, answer.verdict, { permit: false,
        code: used ? 'STS-AUTHZEN-0201' : 'STS-AUTHZEN-0202',
        undecided: !used, why: used
          ? 'the approved call was already permitted once'
          : 'whether the approved call was already permitted could not be ' +
            'read' });
      answer.approval = null;
      answer.spends = null;
    }
    log.debug("Leaving AuthzenSurface.heldOnce(). " + state);
    return state === 'ok';
  }

  // A yes was given on a spent approval: its claim is kept, and a second item
  // of the batch is a second yes.
  private spentOnce(gate: AgentGate | null): void {
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.spentOnce().");
    const id = gate && gate.answer.spends
      ? String(gate.answer.spends.approvalId) : '';
    if (id && this.onceClaims) {
      this.onceClaims.set(id, { state: 'used', handle: null });
    }
    log.debug("Leaving AuthzenSurface.spentOnce(). " + !!id);
  }

  // The spent approval a question would be answered yes on, or null: the
  // agent's policies and the realm's own both say yes. Nothing is recorded.
  private wouldSpend(body: unknown, caller: any): any {
    const self = this;
    const { log } = this.deps;
    const ar = this.deps.accessRequests;
    log.debug("Entering AuthzenSurface.wouldSpend().");
    const read = map.read(body, self.rows());
    const evaluation = read.refusal ? null : read.evaluation;
    const application = evaluation ? self.deps.caller.applicationOf(caller,
      evaluation.application).application : '';
    const answer = application
      ? self.decideAgent(evaluation, caller, application) : null;
    const spends = answer && answer.verdict.permit === true
      ? answer.spends : null;
    let yes = false;
    if (spends) {
      const presented = evaluation.approval && ar.enabled()
        ? ar.verify(evaluation.approval, body, caller.name, application)
        : null;
      const decided = self.decideEvaluation(evaluation, caller.name,
        application, accessRequests.factsOf(presented), false);
      yes = !decided.unusable && !decided.outcome.fault &&
        decided.outcome.decision === true;
    }
    log.debug("Leaving AuthzenSurface.wouldSpend(). " + yes);
    return yes ? spends : null;
  }

  /**
   * Claims the spent approvals that evaluations will be answered yes on. An
   * approval found by its transaction is of a token a gateway exchanged, and
   * such tokens can be many, so the approval and not the token is what counts
   * once. A question that any policy refuses claims nothing.
   *
   * @param bodies - the evaluations asked
   * @param caller - the admitted caller
   * @param scope - whose yes it is: a service's, or a gateway's that asks by
   *   external authorization, which leaves the service's own to it
   * @returns a promise of what became of each, by the approval's id
   */
  private async claimed(bodies: unknown[], caller: any, scope: string,
      checks?: Map<string, boolean> | null):
      Promise<Map<string, OnceClaim>> {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.claimed().");
    const out = new Map<string, OnceClaim>();
    for (const body of bodies) {
      let spends: any = null;
      try {
        // Under the same spends the evaluation reads (#3730), so a check by
        // the approved token, which spends nothing, claims nothing either.
        spends = checks ? agentDecision.withHeldSpends(checks,
          function (): any {
            return self.wouldSpend(body, caller);
          }) : self.wouldSpend(body, caller);
      } catch (e) {
        // The evaluation meets the same fault, and answers it.
        log.debug("Caught in AuthzenSurface.claimed(): " +
                  ((e && e.message) || e));
      }
      if (!spends || out.has(spends.approvalId)) {
        continue;
      }
      let held: OnceClaim = { state: 'unread', handle: null };
      try {
        const got = await self.deps.claim({
          scope: scope,
          value: JSON.stringify(['approval', spends.approvalId]),
          ttlMs: spends.goodUntil - Date.now() +
            AuthzenProperties.EXT_AUTHZ_CLAIM_SLACK_S * 1000 });
        held = got.ok === true ? { state: 'ok', handle: got.handle }
          : { state: got.reason === 'used' ? 'used' : 'unread',
              handle: null };
      } catch (e) {
        log.debug("Caught in AuthzenSurface.claimed(): " +
                  ((e && e.message) || e));
      }
      out.set(spends.approvalId, held);
    }
    log.debug("Leaving AuthzenSurface.claimed(). " + out.size);
    return out;
  }

  // Gives back each claim no yes was given on: an item a batch did not
  // reach, a policy that changed meanwhile, an answer that was not recorded.
  // One that cannot be given back stays used, and is never a second yes.
  private async returned(claims: Map<string, OnceClaim>): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.returned().");
    for (const held of claims.values()) {
      if (held.state === 'ok') {
        try {
          await this.deps.release(held.handle);
        } catch (e) {
          log.debug("Caught in AuthzenSurface.returned(): " +
                    ((e && e.message) || e));
        }
      }
    }
    log.debug("Leaving AuthzenSurface.returned().");
  }

  // Runs evaluations at once with what was claimed for them.
  private withClaims(claims: Map<string, OnceClaim> | null,
                     run: () => unknown): unknown {
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.withClaims().");
    this.onceClaims = claims;
    try {
      const out = run();
      log.debug("Leaving AuthzenSurface.withClaims().");
      return out;
    } finally {
      this.onceClaims = null;
    }
  }

  /**
   * Whether the spend of each approval these tokens were spent on still
   * stands in the claim store (#3730), by the approval row's key. A `jti`
   * no row on this node names reads nothing, and its question finds no
   * approval. A store that cannot be asked reads false.
   *
   * @param jtis - the `context.sts_agent.jti` of the questions
   * @returns a promise of the spends, by the row's key
   */
  private async heldSpends(jtis: string[]): Promise<Map<string, boolean>> {
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.heldSpends(). " + jtis.length);
    const approvals = require('../common/agent_approvals');
    const out = new Map<string, boolean>();
    for (const jti of jtis) {
      const key = approvals.tokenKey(jti);
      if (key && !out.has(key)) {
        out.set(key, await approvals.spendHeld(key) === true);
      }
    }
    log.debug("Leaving AuthzenSurface.heldSpends(). " + out.size);
    return out;
  }

  /**
   * Runs an evaluation, after the policy repository has numbered a change
   * still waiting for its revision when the question may be about an agent:
   * what is recorded then names the revision that decided. Every other
   * question runs at once. One that names a transaction a person approved
   * is claimed first (`claimed()`).
   *
   * @param bodies - the evaluations asked
   * @param caller - the admitted caller
   * @param run - evaluates and answers them
   * @param scope - the claim's, `claimed()`'s; a service's when absent
   * @returns what `run` returned, or a promise of it
   */
  private numbered(bodies: unknown[], caller: any, run: () => unknown,
                   scope: string = AuthzenProperties.APPROVED_CALL_SCOPE):
      unknown {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.numbered().");
    const naming = bodies.filter(function (one: any): boolean {
      const said = one && one.context && one.context.sts_agent;
      return !!said && !!said.transaction &&
        agentDecision.names(one.subject, said);
    });
    // A question naming the token an approval was spent on (#3730) is
    // answered on that approval only while its spend's claim stands, which
    // the claim store says asynchronously: read first, then held for the
    // synchronous run.
    const tokened = bodies.filter(function (one: any): boolean {
      const said = one && one.context && one.context.sts_agent;
      return !!said && typeof said.jti === 'string' && said.jti !== '' &&
        typeof said.ath === 'string' && said.ath !== '' &&
        agentDecision.names(one.subject, said);
    }).map(function (one: any): string {
      return String(one.context.sts_agent.jti);
    });
    const start = function (inner: () => unknown,
        checks: Map<string, boolean> | null): unknown {
      return !naming.length ? inner()
        : self.claimed(naming, caller, scope, checks).then(
          async function (claims): Promise<unknown> {
            try {
              return await self.withClaims(claims, inner);
            } finally {
              await self.returned(claims);
            }
          });
    };
    const once = function (): unknown {
      if (!tokened.length) {
        return start(run, null);
      }
      return self.heldSpends(tokened).then(function (spends): unknown {
        return start(function (): unknown {
          return agentDecision.withHeldSpends(spends, run);
        }, spends);
      });
    };
    const store = require('../xacml/xacml_store');
    const waits = store.revisionState().pending &&
      bodies.some(function (one: any): boolean {
        return agentDecision.names(one && one.subject,
          one && one.context && one.context.sts_agent);
      });
    if (!waits) {
      log.debug("Leaving AuthzenSurface.numbered(). At once.");
      return once();
    }
    log.debug("Leaving AuthzenSurface.numbered(). Waiting.");
    return store.settleForAnswer().then(once, function (e: any): unknown {
      // Not numbered in time: the record then carries the document's digest
      // and no revision.
      log.debug("Caught in AuthzenSurface.numbered(): " +
                ((e && e.message) || e));
      return once();
    });
  }

  /**
   * Evaluates one access evaluation request for an admitted caller, and
   * records it: the audit row and the monitor's count.
   *
   * @param body - the evaluation, as JSON
   * @param caller - the authenticated, admitted caller
   * @param rows - the realm's catalogue
   * @param batchId - the request id, or the batch's, for the audit row
   * @param where - the endpoint, for the audit row
   * @param plan - the token-exchange binding's plan of the request (#1181),
   *   or none: the item is then planned alone
   * @param index - the item's place in that plan
   * @param req - the request, for the base a requestable denial's endpoint
   *   and binding name (#1180); without it no denial is requestable
   * @returns the item's result
   */
  evaluateOne(body: unknown, caller: any, rows: any[], batchId: string,
              where: string, plan?: any, index?: number,
              req?: Req): ItemResult {
    const self = this;
    const { log, config, audit, errorCodes } = this.deps;
    const ar = this.deps.accessRequests;
    log.debug("Entering AuthzenSurface.evaluateOne().");
    const failed = function (status: number, code: string,
                             message: string): ItemResult {
      log.debug("Entering failed(). " + code);
      log.debug("Leaving failed().");
      return { status: status, decision: false, code: code,
               error: { status: status, message: message } };
    };
    // THE TOKEN-EXCHANGE BINDING'S TUPLES (#1181) are answered by its fixed
    // conversion, never by the root policy; everything else is the API as
    // it was, less a context member only those tuples may carry.
    const planned = plan || self.planOf([body], req);
    const entry = planned.entries[index || 0] || { kind: '' };
    if (entry.kind) {
      const bound = self.evaluateBinding(body, caller, rows, batchId, where,
                                         planned, entry);
      log.debug("Leaving AuthzenSurface.evaluateOne(). The binding's.");
      return bound;
    }
    const stray = exchange.strayContext(body, self.deps.exchange.enabled());
    if (stray) {
      log.debug("Leaving AuthzenSurface.evaluateOne(). A binding member.");
      return failed(400, 'STS-AUTHZEN-0101', stray);
    }
    const read = map.read(body, rows);
    if (read.refusal) {
      log.debug("Leaving AuthzenSurface.evaluateOne(). " +
                read.refusal.code);
      return failed(read.refusal.status, read.refusal.code,
                    read.refusal.message);
    }
    const evaluation = read.evaluation;
    const scoped = self.deps.caller.applicationOf(caller,
                                                  evaluation.application);
    if (!scoped.application) {
      log.debug("Leaving AuthzenSurface.evaluateOne(). " + scoped.code);
      return failed(scoped.status, scoped.code, scoped.message);
    }
    const agent = self.agentGate(evaluation, caller, scoped.application,
                                 batchId, where, true);
    if (agent && agent.denied) {
      log.debug("Leaving AuthzenSurface.evaluateOne(). An agent denial.");
      return agent.denied;
    }
    // A PRESENTED APPROVAL (#1180) IS VERIFIED BEFORE ANYTHING IS DECIDED,
    // and reaches the request only as trusted facts once it is: an
    // approval never turns a denial into a Permit by itself — the root
    // policy decides, reading those facts or not.
    const verdict = evaluation.approval
      ? (ar.enabled()
        ? ar.verify(evaluation.approval, body, caller.name,
                    scoped.application)
        : { ok: false, reason: 'approval_unverifiable' })
      : null;
    const decided = self.decideEvaluation(evaluation, caller.name,
                                          scoped.application,
                                          accessRequests.factsOf(verdict));
    if (decided.unusable) {
      // AN ERROR, NEVER `false` (#564, decision 8): the application enforces
      // fine-grained authorization and there is nothing to decide with — no
      // reference, a policy that is missing, not its own, disabled or will
      // not parse (STS-FGA-0003 to 0007), no such application (0009), or a
      // throw or an unreadable registry (0015). Not counted on the monitor:
      // no engine decided anything, and no access request can be built from
      // a decision nobody made (#1180).
      self.keepAgent(agent, 'error', batchId);
      self.recordUnusable(caller, evaluation, scoped.application, batchId,
                          where, decided.unusable.code,
                          decided.unusable.policy);
      log.debug("Leaving AuthzenSurface.evaluateOne(). " +
                decided.unusable.code);
      return failed(500, 'STS-AUTHZEN-0046', UNUSABLE_MESSAGE);
    }
    const outcome = decided.outcome;
    const faultCode = decided.faultCode;
    const decidedBy = decided.decidedBy;
    if (agent && outcome.decision && !outcome.fault &&
        !self.heldOnce(agent)) {
      self.keepAgent(agent, 'deny', batchId);
      log.debug("Leaving AuthzenSurface.evaluateOne(). Used before.");
      return self.agentDenial(agent, evaluation, caller, scoped.application,
                              batchId, where, []);
    }
    if (!self.keepAgent(agent, outcome.fault ? 'error'
      : (outcome.decision ? 'permit' : 'deny'), batchId) &&
        outcome.decision) {
      log.debug("Leaving AuthzenSurface.evaluateOne(). Not recorded.");
      return failed(500, 'STS-AGENT-0447', UNRECORDED_MESSAGE);
    }
    if (outcome.decision && !outcome.fault) {
      self.spentOnce(agent);
    }
    const approvalCodes: any = { approval_unverifiable: 'STS-AUTHZEN-0084',
                                 approval_expired: 'STS-AUTHZEN-0085',
                                 out_of_scope: 'STS-AUTHZEN-0086' };
    const recorded = outcome.fault
      ? (faultCode || 'STS-AUTHZEN-0028')
      : (outcome.obligationProblems.length ? 'STS-AUTHZEN-0041'
        : (outcome.undischargeable.length ? 'STS-AUTHZEN-0029'
          : (verdict && !verdict.ok ? approvalCodes[verdict.reason] : '')));
    // A REQUESTABLE DENIAL (#1180): a Deny whose answer carries the
    // access-request advice, while the profile is on. Built before the
    // audit row so the row can say so.
    const xacmlDenied = outcome.xacmlDecision === 'Deny' ||
                        outcome.xacmlDecision === 'NotApplicable';
    const denial = !outcome.fault && !outcome.decision && xacmlDenied && req
      ? ar.requestableDenial(req, body,
                             accessRequests.termsOf(outcome.advice),
                             caller.name, scoped.application,
                             self.denialDeferral || undefined)
      : null;
    // WHAT THE ROW CARRIES: who asked, about which application, the two
    // types and the action, the request id, the decision — and NO property
    // value and no credential (decision 9). Since #564, the application's
    // fine-grained policy, its PolicyId and version, when it decided.
    audit.audit({
      action: 'authzen.decision',
      actor: caller.name,
      protocol: 'AuthZEN',
      errorCode: recorded || undefined,
      detail: AuthzenSurface.agentDetail(agent),
      summary: where + ' decided ' + (outcome.fault ? 'nothing (a fault)'
        : String(outcome.decision) + ' (XACML ' + outcome.xacmlDecision +
          ')') + ' for a ' + evaluation.subject.type + ' to ' +
        evaluation.action.name + ' a ' + evaluation.resource.type +
        ', application "' + scoped.application + '"' +
        AuthzenSurface.decidedByText(decidedBy) +
        (batchId ? ', request ' + batchId : '') +
        (outcome.discharged.length ? '; discharged ' +
          outcome.discharged.join(', ') : '') +
        (outcome.undischargeable.length ? '; refused for the obligation ' +
          outcome.undischargeable.join(', ') : '') +
        (outcome.obligations.length ? '; handed the obligation type(s) ' +
          outcome.obligations.map(function (one: any) {
            return one.type;
          }).join(', ') : '') +
        (outcome.obligationProblems.length ? '; ' +
          outcome.obligationProblems.join('; ') : '') +
        (verdict ? '; an approval was presented and ' + (verdict.ok
          ? 'verified (' + verdict.task.id + ')'
          : 'not used: ' + verdict.reason) : '') +
        (denial ? '; the denial is requestable (' + denial.evaluation_id +
          ')' : '') + '.'
    });
    if (outcome.fault) {
      log.error(errorCodes.tag('STS-AUTHZEN-0028') + 'authzen: the PDP ' +
                'could not evaluate a request: ' + outcome.why);
      log.debug("Leaving AuthzenSurface.evaluateOne(). A fault.");
      return failed(500, 'STS-AUTHZEN-0028',
                    'The PDP could not evaluate the request.');
    }
    const out: ItemResult = { status: HttpStatus.OK, decision: outcome
      .decision, undecided: !outcome.decision &&
      outcome.xacmlDecision === 'Indeterminate' };
    if (config.value('authzen.returnReasons') === true) {
      out.context = map.reasons(outcome);
    }
    // `context.obligations` (#1177): the reserved key the profile names, in
    // the same context as any reasons.
    if (outcome.obligations.length) {
      out.context = Object.assign(out.context || {},
                                  { obligations: outcome.obligations });
    }
    if (agent) {
      out.context = Object.assign(out.context || {},
        { sts_agent: AuthzenSurface.agentContext(agent) });
    }
    // The context as it stands before a requestable denial's members, kept
    // for a deferred denial whose token cannot be signed (#1955 P8
    // follow-up): `settleDenials()` answers it as the synchronous door
    // answers a denial that came back null.
    const beforeDenial = out.context ? Object.assign({}, out.context)
                                     : undefined;
    // The profile's Decision Context members (#1180): a requestable
    // denial's, and a re-evaluation's next step or approval.
    if (denial) {
      out.context = Object.assign(out.context || {}, denial);
    }
    if (verdict) {
      out.context = Object.assign(out.context || {},
        accessRequests.reevaluation(verdict, outcome.decision, denial));
    }
    // A deferred token's denial is told which result carries it, so one
    // that cannot be signed is taken back out (`settleDenials()`).
    const deferral = self.denialDeferral;
    if (denial && deferral && deferral.length &&
        deferral[deferral.length - 1].denial === denial) {
      deferral[deferral.length - 1].result = out;
      deferral[deferral.length - 1].before = beforeDenial;
      deferral[deferral.length - 1].verdict = verdict || null;
      deferral[deferral.length - 1].decision = outcome.decision;
    }
    log.debug("Leaving AuthzenSurface.evaluateOne(). " + outcome.decision);
    return out;
  }

  /**
   * Evaluates one access evaluation asked from inside this service, for a
   * caller already admitted: the external authorization door's (#3257). It is
   * `evaluateOne()` as `POST /access/v1/evaluation` calls it, less the
   * members of a requestable denial, which that door cannot hand on.
   *
   * @param body - the evaluation
   * @param caller - the authenticated, admitted caller
   * @param id - the request id, or ''
   * @param where - the door, for the audit row
   * @returns a promise of the result
   */
  async evaluateInside(body: unknown, caller: any, id: string,
                       where: string): Promise<ItemResult> {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.evaluateInside().");
    const out = await self.numbered([body], caller, function (): unknown {
      return self.evaluateOne(body, caller, self.rows(), id, where);
    }, AuthzenProperties.GATEWAY_CALL_SCOPE);
    log.debug("Leaving AuthzenSurface.evaluateInside().");
    return out as ItemResult;
  }

  // Runs synchronous evaluations with the denial deferral set where the
  // realm's keys are in the HSM (#1955 P8 follow-up), and answers the list.
  private deferringDenials(run: () => void): any[] | null {
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.deferringDenials().");
    const deferral = helpers.keysInHsm() ? [] : null;
    this.denialDeferral = deferral;
    try {
      run();
    } finally {
      this.denialDeferral = null;
    }
    log.debug("Leaving AuthzenSurface.deferringDenials(). " +
              (deferral ? deferral.length : 'none') + ".");
    return deferral && deferral.length ? deferral : null;
  }

  // Signs the deferred tokens off the event loop; a denial whose token was
  // not signed is an ordinary `false` again, as the synchronous door
  // answers one (no `access_request` without verifiable binding material).
  private async settleDenials(deferral: any[]): Promise<void> {
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.settleDenials().");
    const unsigned = await this.deps.accessRequests
      .signDeferredDenials(deferral);
    // REBUILT, not edited: the context the item had before the denial's
    // members, and a re-evaluation's answer asked again with no denial —
    // exactly what `evaluateOne()` makes when `requestableDenial()` answers
    // null, so a member that shares a name with a denial's (a reason) is
    // never lost.
    const ar = this.deps.accessRequests;
    deferral.forEach(function (one: any) {
      if (unsigned.indexOf(String(one.denial.evaluation_id)) < 0 ||
          !one.result) {
        return;
      }
      let context = one.before ? Object.assign({}, one.before) : undefined;
      if (one.verdict) {
        context = Object.assign(context || {},
          ar.reevaluation(one.verdict, one.decision, null));
      }
      if (context && Object.keys(context).length) {
        one.result.context = context;
      } else {
        delete one.result.context;
      }
    });
    log.debug("Leaving AuthzenSurface.settleDenials(). " + unsigned.length +
              " unsigned.");
  }

  /**
   * Plans a request's items for the token-exchange binding (#1181): which
   * are its gate and scope tuples, and how they group. Every item is the
   * API's own while `authzen.tokenExchange` is off.
   *
   * @param bodies - the items, defaults merged
   * @param req - the request, for the authorization server's base a
   *   subject token issued here names (#1201's review); none leaves it
   *   unknown
   * @returns the plan
   */
  planOf(bodies: unknown[], req?: Req): any {
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.planOf().");
    const plan = this.deps.exchange.plan(bodies);
    exchange.AuthzenTokenExchange.noteScopes(plan, bodies);
    if (req) {
      try {
        plan.asBase = String(this.deps.helpers.baseUrlOf(req, 'oauth-oidc') ||
                             '');
      } catch (e) {
        // No base is no issuer: a subject token is then not issued here,
        // the safe direction for the bound it decides.
        log.debug("Caught in AuthzenSurface.planOf(): " +
                  ((e && e.message) || e));
        plan.asBase = '';
      }
    }
    log.debug("Leaving AuthzenSurface.planOf().");
    return plan;
  }

  /**
   * Answers one of the token-exchange binding's tuples (#1181): its fixed
   * context read, the rest through the catalogue as any request's, the
   * caller's application scope, and the answer from the questions a local
   * exchange asks — recorded as every evaluation is, on one audit row and
   * the monitor's count.
   *
   * @param body - the item, defaults merged
   * @param caller - the admitted caller
   * @param rows - the realm's catalogue
   * @param batchId - the request id, for the audit row
   * @param where - the endpoint, for the audit row
   * @param plan - the request's plan
   * @param entry - the item's entry in it
   * @returns the item's result
   */
  evaluateBinding(body: unknown, caller: any, rows: any[], batchId: string,
                  where: string, plan: any, entry: any): ItemResult {
    const self = this;
    const { log, config, audit } = this.deps;
    log.debug("Entering AuthzenSurface.evaluateBinding(). " + entry.kind);
    const failed = function (status: number, code: string,
                             message: string): ItemResult {
      log.debug("Entering failed(). " + code);
      log.debug("Leaving failed().");
      return { status: status, decision: false, code: code,
               error: { status: status, message: message } };
    };
    const given: any = body;
    const context = exchange.readContext(body);
    if (context.refusal) {
      log.debug("Leaving AuthzenSurface.evaluateBinding(). The context.");
      return failed(400, 'STS-AUTHZEN-0100', context.refusal);
    }
    const typed = ['other-gate', 'unregistered-gate'].indexOf(entry.kind) < 0;
    const subjectType = given && given.subject &&
      typeof given.subject === 'object' ? given.subject.type : undefined;
    if (typed && subjectType !== undefined &&
        exchange.SUBJECT_TYPES.indexOf(subjectType) < 0) {
      log.debug("Leaving AuthzenSurface.evaluateBinding(). subject.type.");
      return failed(400, 'STS-AUTHZEN-0102', 'subject.type of a token-' +
        'exchange tuple is one of ' + exchange.SUBJECT_TYPES.join(', ') +
        ' (the Token Issuance Profile\'s registry).');
    }
    const read = map.read(context.rest, rows);
    if (read.refusal) {
      log.debug("Leaving AuthzenSurface.evaluateBinding(). " +
                read.refusal.code);
      return failed(read.refusal.status, read.refusal.code,
                    read.refusal.message);
    }
    const evaluation = read.evaluation;
    const scoped = self.deps.caller.applicationOf(caller,
                                                  evaluation.application);
    if (!scoped.application) {
      log.debug("Leaving AuthzenSurface.evaluateBinding(). " + scoped.code);
      return failed(scoped.status, scoped.code, scoped.message);
    }
    // A party tuple's subject is the requesting party; a subject tuple's is
    // decided as at any evaluation.
    const party = entry.kind === 'party-gate' || entry.kind === 'party-scope';
    const agent = self.agentGate(evaluation, caller, scoped.application,
                                 batchId, where, false, party);
    if (agent && agent.denied) {
      log.debug("Leaving AuthzenSurface.evaluateBinding(). " +
                "An agent denial.");
      return agent.denied;
    }
    const answer = self.deps.exchange.answer(plan, entry, body,
      context.fixed, evaluation,
      { caller: caller.name, application: scoped.application });
    if (!self.keepAgent(agent, answer.fault ? 'error'
      : (answer.decision ? 'permit' : 'deny'), batchId) && answer.decision) {
      log.debug("Leaving AuthzenSurface.evaluateBinding(). Not recorded.");
      return failed(500, 'STS-AGENT-0447', UNRECORDED_MESSAGE);
    }
    // THE ROW: the evaluation's own, and what the exchange question
    // answered — the kind of tuple, the token type, the semantics and who
    // decided — never a claim, a property value or a credential.
    audit.audit({
      action: 'authzen.decision',
      actor: caller.name,
      protocol: 'AuthZEN',
      // A detail-cell fault records the STS-FGA code. The HTTP result
      // below is STS-AUTHZEN-0046, the same split as an unusable policy.
      errorCode: answer.code || undefined,
      detail: AuthzenSurface.agentDetail(agent),
      summary: where + ' decided ' + (answer.fault ? 'nothing (a fault)'
        : String(answer.decision)) + ' for a ' +
        evaluation.subject.type + ' to ' + evaluation.action.name + ' a ' +
        evaluation.resource.type + ', application "' + scoped.application +
        '"' + (batchId ? ', request ' + batchId : '') + '; ' +
        exchange.AuthzenTokenExchange.describe(entry, answer) + '.'
    });
    if (answer.fault) {
      log.debug("Leaving AuthzenSurface.evaluateBinding(). A fault.");
      return failed(500, 'STS-AUTHZEN-0046', UNUSABLE_MESSAGE);
    }
    self.deps.loadMonitor().record('authzen',
      { decision: answer.xacmlDecision || (answer.decision ? 'Permit'
                                                           : 'Deny') });
    // The code goes with the result for the caller's record, never into the
    // answer (`common/error_codes.js`: recorded, never sent).
    const out: ItemResult = { status: HttpStatus.OK, decision: answer.decision,
                              code: answer.code || undefined };
    // `context.issuance` (the Token Issuance Profile's envelope) is the
    // answer's, not an explanation, so it is sent whatever
    // `authzen.returnReasons` says; the reasons are sent only when asked.
    if (answer.issuance) {
      out.context = { issuance: answer.issuance };
    }
    if (agent) {
      out.context = Object.assign(out.context || {},
        { sts_agent: AuthzenSurface.agentContext(agent) });
    }
    if (config.value('authzen.returnReasons') === true) {
      out.context = Object.assign(out.context || {}, {
        xacml_decision: answer.xacmlDecision,
        reason_admin: { en: answer.why }
      }, answer.semantics ? { exchange_semantics: answer.semantics } : {});
    }
    log.debug("Leaving AuthzenSurface.evaluateBinding(). " +
              answer.decision);
    return out;
  }

  /**
   * Decides one evaluation that has been read and scoped: the XACML request
   * built, the policy asked, the answer enforced and mapped back, and the
   * decision counted. The one place a question is put to a policy, for an
   * evaluation, a batch item and every candidate of a search.
   *
   * WHICH POLICY DECIDES (#564, P4; rcbj's decision 4, which amends #563's
   * decision 7). An application that ENFORCES fine-grained authorization
   * (`appFgaEnforced`, read from the registry — no XACML is needed to ask)
   * is decided against ITS OWN policy alone, through the embedded FGA PEP's
   * `decideAccess()`: the same resolve and the same `decidePolicy()` an
   * issuance question uses, so the two can never disagree about which
   * policy is the application's. Every other application — FGA off, or no
   * such entry — is decided against the realm ROOT exactly as before. Being
   * here, the routing holds for a search's candidates as for an evaluation
   * (#1175 decides each candidate through this method).
   *
   * A registry that cannot be read is NOT read as "not enforced": that
   * would route an enforcing application's question to the root, which is
   * the restriction silently not applying. It is `unusable`, as a policy
   * that cannot be used is, and the caller answers an error.
   *
   * @param evaluation - the evaluation `authzen_map.ts` read
   * @param callerName - the trusted caller
   * @param application - the trusted application
   * @param approval - a verified approval's trusted facts (#1180), or null
   * @param counted - whether the monitor counts it; not a question asked
   *   only to know what another answer may say
   * @returns `{ outcome, faultCode, decidedBy, unusable }`: `unusable` is
   *   `{ code, policy }` (nothing else set) when the application enforces
   *   and its policy cannot be used; `decidedBy` is `decideAccess()`'s
   *   answer when the application's policy decided, else null
   */
  decideEvaluation(evaluation: any, callerName: string,
                   application: string, approval?: any,
                   counted: boolean = true): any {
    const self = this;
    const { log, config, errorCodes, realms } = this.deps;
    log.debug("Entering AuthzenSurface.decideEvaluation().");
    // A REGISTERED UMA RESOURCE (#1196, rcbj 2026-10-30) is decided by UMA's
    // layers, not the root or the FGA policy: the resource server asking at
    // access time gets the CURRENT answer — the realm's uma-authorization
    // policy and the owner's own document as they are now — which is what
    // #1168's design point 11 sends it here for. An owner's revocation is
    // therefore false here at once, as well as an inactive RPT.
    if (String(evaluation.resource && evaluation.resource.type) ===
        UMA_RESOURCE_TYPE) {
      const uma = self.decideUma(evaluation, application);
      log.debug("Leaving AuthzenSurface.decideEvaluation(). UMA's.");
      return uma;
    }
    let fgaEnforced = false;
    try {
      fgaEnforced = !!self.deps.applications.fgaStateOf(
        application).enforced;
    } catch (e) {
      log.debug("Caught in AuthzenSurface.decideEvaluation(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-AUTHZEN-0046') + 'authzen: whether "' +
                application + '" enforces fine-grained ' +
                'authorization could not be read: ' +
                ((e && e.message) || e));
      log.debug("Leaving AuthzenSurface.decideEvaluation(). FGA unreadable.");
      return { unusable: { code: 'STS-FGA-0015', policy: '' } };
    }
    const request = map.request(evaluation, {
      realm: String(realms.currentId() || ''),
      caller: callerName,
      application: application,
      fga: fgaEnforced,
      approval: approval || null
    });
    const xacml = self.deps.loadXacml();
    const resolve = self.resolves(evaluation.subject.type);
    let answer: any;
    let decidedBy: any = null;
    if (fgaEnforced) {
      const routed = self.deps.loadFgaPep().decideAccess(
        application, request, { resolve: resolve });
      if (!routed || !routed.ok) {
        const code = String((routed && routed.code) || 'STS-FGA-0015');
        log.warn(errorCodes.tag('STS-AUTHZEN-0046') + 'authzen: "' +
                 application + '" enforces fine-grained ' +
                 'authorization and its policy cannot be used (' + code +
                 '); the evaluation is an error.');
        log.debug("Leaving AuthzenSurface.decideEvaluation(). " + code);
        return { unusable: { code: code,
                             policy: String((routed && routed.policy) ||
                                            '') } };
      }
      answer = routed.answer;
      decidedBy = routed;
    } else {
      answer = xacml.decide(request, { resolve: resolve });
    }
    const faultCode = String(errorCodes.codeOf(answer) || '');
    const enforcement = xacml.enforce(answer, 'deny-biased');
    // THE OBLIGATIONS PROFILE (#1177), while `authzen.obligationsProfile`
    // is on: the PEP's declaration decides what is handed (`outcome()`),
    // whichever policy decided.
    const profile = config.value('authzen.obligationsProfile') !== false;
    const outcome = map.outcome(answer, enforcement, faultCode,
      profile ? evaluation.supportedObligations : null);
    // COUNTED AS A DECISION AND NOT AN ENFORCEMENT, the PDP endpoint's
    // reason: the caller enforced it, in its own process. ON THIS ROW
    // WHICHEVER POLICY DECIDED (#564): the monitor's rows are per ASKER, and
    // the asker is an AuthZEN PEP; the `fga` row counts what this process
    // ENFORCES at issuance, and counting this there would claim an
    // enforcement nobody here made — and counting it on both, one decision
    // twice. The audit row says which policy decided.
    if (counted) {
      self.deps.loadMonitor().record('authzen',
                                     { decision: answer.decision });
    }
    log.debug("Leaving AuthzenSurface.decideEvaluation().");
    return { outcome: outcome, faultCode: faultCode, decidedBy: decidedBy,
             unusable: null };
  }

  /**
   * Decides an evaluation about a registered UMA resource (#1196): the
   * resource is `{ type: 'uma_resource', id: <its _id> }`, the action's
   * name one of its scopes, the subject a person by username or subject,
   * and the application the resource server it is registered with. The UMA
   * PEP's own `decide()` is asked as a dry run — the token endpoint's
   * question at stage `assess`, with the client's grant taken as declared,
   * since nobody is asking for a token — and the answer is mapped as
   * AuthZEN's outcome. Anything that does not name a resource of that
   * resource server, or a scope it was registered with, is false.
   *
   * @param evaluation - the evaluation read
   * @param application - the trusted application, the resource server
   * @returns `{ outcome, faultCode, decidedBy, unusable }`
   */
  decideUma(evaluation: any, application: string): any {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.decideUma().");
    const no = function (why: string): any {
      log.debug("Entering no().");
      log.debug("Leaving no().");
      return { fault: false, decision: false, xacmlDecision: 'NotApplicable',
               why: why, undischargeable: [], discharged: [], advice: [],
               obligations: [], obligationProblems: [] };
    };
    const uma = self.deps.loadUma();
    let outcome: any;
    let faultCode = '';
    const resource = uma.surface.enabled()
      ? uma.store.resource(String(evaluation.resource.id || '')) : null;
    const scope = String((evaluation.action && evaluation.action.name) || '');
    if (!resource || String(resource.resourceServer) !== application) {
      outcome = no('no such UMA resource of this resource server');
    } else if ([].concat(resource.resource_scopes || []).map(String)
                 .indexOf(scope) < 0) {
      outcome = no('not a scope the resource was registered with');
    } else {
      const id = String((evaluation.subject && evaluation.subject.id) || '');
      const sub = /^urn:uuid:/i.test(id) ? id : helpers.subjectForName(id);
      const party = sub ? uma.grant.partyOf(sub, 'authzen') : null;
      const verdict = uma.pep.decide({
        resource: resource, scope: scope,
        requestingParty: party || { known: false },
        clientId: '', clientGrantDeclared: true, claims: {}, ticketAgeS: 0,
        rptPresented: false, stage: 'assess', dryRun: true });
      if (verdict.outcome === 'fault') {
        faultCode = String(verdict.code || 'STS-AUTHZEN-0028');
        outcome = Object.assign(no(String(verdict.why || '')),
                                { fault: true, xacmlDecision: 'Indeterminate' });
      } else {
        outcome = Object.assign(no(String(verdict.why || '')), {
          decision: verdict.outcome === 'permit',
          xacmlDecision: verdict.outcome === 'permit' ? 'Permit' : 'Deny' });
      }
    }
    self.deps.loadMonitor().record('authzen',
      { decision: outcome.fault ? 'Indeterminate' : outcome.xacmlDecision });
    log.debug("Leaving AuthzenSurface.decideUma(). " + outcome.decision);
    return { outcome: outcome, faultCode: faultCode, decidedBy: null,
             unusable: null };
  }

  /**
   * Whether the search endpoints answer in this realm
   * (`authzen.searchEnabled`).
   *
   * @returns true unless switched off
   */
  searchEnabled(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AuthzenSurface.searchEnabled().");
    log.debug("Leaving AuthzenSurface.searchEnabled().");
    return config.value('authzen.searchEnabled') !== false;
  }

  /**
   * Runs one search (section 8) for a caller: the request read, its
   * candidates each decided as an evaluation, the permitted ones paged.
   * One audit row per search. Shared by the three routes and the reports
   * application's sources (#1176), whose caller is the signed-in person.
   *
   * @param kind - subject, resource or action
   * @param given - the request
   * @param caller - the caller, `{ name }` with the scope checks applied by
   *   `applicationOf()` when `checkScope` is true
   * @param options - `checkScope` (false for a caller whose application is
   *   given), `application` (the application then), `where` and `id`
   * @returns `{ status, body }` or `{ status, code, error }`
   */
  runSearch(kind: string, given: unknown, caller: any, options: any): any {
    const self = this;
    const { log, config, audit } = this.deps;
    log.debug("Entering AuthzenSurface.runSearch(). " + kind);
    const opts = options || {};
    const failed = function (status: number, code: string,
                             message: string): any {
      log.debug("Entering failed(). " + code);
      log.debug("Leaving failed().");
      return { status: status, code: code,
               error: { status: status, message: message } };
    };
    const asked = self.deps.search.read(kind, given);
    if (asked.refusal) {
      log.debug("Leaving AuthzenSurface.runSearch(). " + asked.refusal.code);
      return failed(asked.refusal.status, asked.refusal.code,
                    asked.refusal.message);
    }
    const read = map.read(asked.body, self.rows());
    if (read.refusal) {
      log.debug("Leaving AuthzenSurface.runSearch(). " + read.refusal.code);
      return failed(read.refusal.status, read.refusal.code,
                    read.refusal.message);
    }
    const evaluation = read.evaluation;
    let application = String(opts.application || '');
    if (opts.checkScope !== false) {
      const scoped = self.deps.caller.applicationOf(caller,
                                                    evaluation.application);
      if (!scoped.application) {
        log.debug("Leaving AuthzenSurface.runSearch(). " + scoped.code);
        return failed(scoped.status, scoped.code, scoped.message);
      }
      application = scoped.application;
    }
    const offset = self.deps.search.offsetOf(asked.page.token,
                                             asked.fingerprint);
    if (offset < 0) {
      log.debug("Leaving AuthzenSurface.runSearch(). A foreign token.");
      return failed(400, 'STS-AUTHZEN-0043', 'page.token is not one this ' +
                    'search issued, or the request changed since it was ' +
                    'issued; a continued request must repeat every entity ' +
                    'and the limit unchanged (section 8.2).');
    }
    const most = Number(config.value('authzen.searchMaxCandidates'));
    const named = self.deps.search.candidates(kind, evaluation,
      self.resolves(evaluation.subject.type), most);
    const permitted: string[] = [];
    let faults = 0;
    let unusable: any = null;
    named.values.forEach(function (candidate: string) {
      if (unusable) {
        return;
      }
      const one = JSON.parse(JSON.stringify(evaluation));
      if (kind === 'subject') {
        one.subject.id = candidate;
      } else if (kind === 'resource') {
        one.resource.id = candidate;
      } else {
        one.action.name = candidate;
      }
      // No application is given: a yes on an exchanged token's approval is
      // given once, and a search claims nothing, so it does not list one.
      const agent = self.decideAgent(one, caller);
      if (agent && agent.verdict.permit !== true) {
        return;
      }
      const decided = self.decideEvaluation(one, caller.name, application);
      if (decided.unusable) {
        unusable = decided.unusable;
      } else if (decided.outcome.fault) {
        faults += 1;
      } else if (decided.outcome.decision === true) {
        permitted.push(candidate);
      }
    });
    // AN APPLICATION WHOSE FINE-GRAINED POLICY CANNOT BE USED (#564): the
    // whole search is an error, never an empty or partial answer and never
    // the root's — every candidate would meet the same policy, so a result
    // without them would be the restriction answering "nobody" by accident.
    // The row carries the STS-FGA code that says why.
    if (unusable) {
      audit.audit({
        action: 'authzen.search',
        actor: caller.name,
        protocol: 'AuthZEN',
        errorCode: unusable.code,
        detail: String(opts.where || 'search') + ' searched ' + kind +
          's and decided nothing (the fine-grained authorization policy' +
          (unusable.policy ? ' "' + unusable.policy + '"' : '') +
          ' of application "' + application + '" cannot be used, ' +
          unusable.code + ')' + (opts.id ? ', request ' + opts.id : '') + '.'
      });
      log.debug("Leaving AuthzenSurface.runSearch(). " + unusable.code);
      return failed(500, 'STS-AUTHZEN-0046', UNUSABLE_MESSAGE);
    }
    const limit = asked.page.limit === null
      ? Number(config.value('authzen.searchPageSize')) : asked.page.limit;
    const shown = permitted.slice(offset, offset + limit);
    const results = shown.map(function (candidate: string) {
      return kind === 'action' ? { name: candidate }
        : { type: kind === 'subject' ? evaluation.subject.type
                                     : evaluation.resource.type,
            id: candidate };
    });
    const out: any = {};
    // THE PAGE FIRST, as section 8.3 RECOMMENDS, so a PEP reads the count
    // before the results.
    out.page = { next_token: search.nextToken(offset + shown.length,
                                              permitted.length,
                                              asked.fingerprint),
                 count: shown.length, total: permitted.length };
    out.results = results;
    // AN INCOMPLETE RESULT IS SAID SO: candidates past the cap were not
    // decided, and a candidate the PDP could not decide is not a result.
    if (named.truncated || faults) {
      out.context = { incomplete: true,
        reason_admin: { en: (named.truncated
          ? 'More than authzen.searchMaxCandidates (' + most + ') ' +
            'candidates; only the first were decided. ' : '') +
          (faults ? faults + ' candidate(s) could not be decided.' : '') } };
    }
    audit.audit({
      action: 'authzen.search',
      actor: caller.name,
      protocol: 'AuthZEN',
      errorCode: named.truncated ? 'STS-AUTHZEN-0045'
        : (faults ? 'STS-AUTHZEN-0028' : undefined),
      detail: String(opts.where || 'search') + ' searched ' + kind +
        's: ' + named.values.length + ' candidate(s) decided, ' +
        permitted.length + ' permitted' + (named.truncated
          ? ', more not decided' : '') + ', application "' + application +
        '"' + (opts.id ? ', request ' + opts.id : '') + '.'
    });
    log.debug("Leaving AuthzenSurface.runSearch(). " + permitted.length +
              " permitted.");
    return { status: HttpStatus.OK, body: out };
  }

  /**
   * The audit row's words naming the fine-grained policy that decided, or
   * '' when the realm root did.
   *
   * @param decidedBy - `decideAccess()`'s answer, or null
   * @returns the words
   */
  static decidedByText(decidedBy: any): string {
    log.debug("Entering AuthzenSurface.decidedByText().");
    if (!decidedBy) {
      log.debug("Leaving AuthzenSurface.decidedByText(). The root.");
      return '';
    }
    log.debug("Leaving AuthzenSurface.decidedByText().");
    return ', decided by its fine-grained authorization policy "' +
      String(decidedBy.policy || '') + '" (PolicyId ' +
      String(decidedBy.policyId || '-') + ', version ' +
      String(decidedBy.version || '-') + ')';
  }

  // THE ROW OF AN EVALUATION NO POLICY COULD DECIDE (#564, P4): an
  // application that enforces fine-grained authorization whose policy
  // cannot be used. The row carries the STS-FGA code that says WHY — the
  // response is marked STS-AUTHZEN-0046, which says only that it happened —
  // and the policy entry when one was named. No property value (decision 9).
  private recordUnusable(caller: any, evaluation: any, application: string,
                         batchId: string, where: string, code: string,
                         policy: string): void {
    const { log, audit } = this.deps;
    log.debug("Entering AuthzenSurface.recordUnusable(). " + code);
    audit.audit({
      action: 'authzen.decision',
      actor: caller.name,
      protocol: 'AuthZEN',
      errorCode: code,
      detail: where + ' decided nothing (the fine-grained authorization ' +
        'policy' + (policy ? ' "' + policy + '"' : '') + ' of application "' +
        application + '" cannot be used, ' + code + ') for a ' +
        evaluation.subject.type + ' to ' + evaluation.action.name + ' a ' +
        evaluation.resource.type + (batchId ? ', request ' + batchId : '') +
        '.'
    });
    log.debug("Leaving AuthzenSurface.recordUnusable().");
  }

  /**
   * Admits a caller: authentication by the realm's door, then the policy.
   *
   * @param req - the request
   * @param res - the response, written on a refusal
   * @returns the caller, or null when a refusal was written
   */
  admit(req: Req, res: Res): any {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.admit().");
    const caller = self.deps.caller.authenticate(req, res);
    if (!caller) {
      log.debug("Leaving AuthzenSurface.admit(). Not authenticated.");
      return null;
    }
    if (!self.deps.caller.mayAsk(req, res, caller)) {
      log.debug("Leaving AuthzenSurface.admit(). The policy refused.");
      return null;
    }
    log.debug("Leaving AuthzenSurface.admit().");
    return caller;
  }

  /**
   * Whether the batch endpoint answers in this realm
   * (`authzen.batchEnabled`).
   *
   * @returns true unless switched off
   */
  batchEnabled(): boolean {
    const { log, config } = this.deps;
    log.debug("Entering AuthzenSurface.batchEnabled().");
    log.debug("Leaving AuthzenSurface.batchEnabled().");
    return config.value('authzen.batchEnabled') !== false;
  }

  /**
   * The PDP's metadata document (section 9), for the realm the request is
   * answered in. It names ONLY what answers here: the single endpoint, and
   * the batch one while `authzen.batchEnabled` is on, the three searches
   * while `authzen.searchEnabled` is on (#1175), the token issuance
   * capability while `authzen.tokenExchange` is on (#1181), the access
   * request endpoint, `jwks_uri` and the access-request capability while
   * `authzen.accessRequests` is on (#1180) — and, while
   * `authzen.signedMetadata` is on, `signed_metadata` (#1178).
   *
   * @param req - the request
   * @returns the document
   */
  metadata(req: Req): any {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.metadata().");
    const out = self.unsignedMetadata(req);
    const signed = self.signedMetadata(out);
    if (signed) {
      out.signed_metadata = signed;
    }
    log.debug("Leaving AuthzenSurface.metadata().");
    return out;
  }

  /**
   * `metadata()`, its `signed_metadata` signed off the event loop for a
   * realm key in the HSM (#1955 P8 follow-up); the route awaits this one.
   *
   * @param req - the request
   * @returns a promise of the document
   */
  async metadataAsync(req: Req): Promise<any> {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.metadataAsync().");
    const out = self.unsignedMetadata(req);
    const signed = await self.signedMetadataAsync(out);
    if (signed) {
      out.signed_metadata = signed;
    }
    log.debug("Leaving AuthzenSurface.metadataAsync().");
    return out;
  }

  // The document's members, before `signed_metadata`.
  private unsignedMetadata(req: Req): any {
    const self = this;
    const { log, helpers } = this.deps;
    log.debug("Entering AuthzenSurface.unsignedMetadata().");
    // THE IDENTIFIER IS THE BASE THE API IS ADVERTISED UNDER, realm prefix
    // included: section 9.2.3 has a PEP refuse a document whose
    // `policy_decision_point` is not the one it built the URL from.
    const base = String(helpers.baseUrlOf(req, 'authzen') || '');
    // EVERY DECISION ENDPOINT MOVES TO THE DIRECT NAME WHEN ITS CALLER MUST
    // PRESENT A CERTIFICATE (#1342, #2478). A CDN that ends TLS on the
    // public name never forwards the viewer's certificate, so under `mtls`
    // (the default) and `mtls+bearer` — which binds the token to the
    // certificate and so needs one on the connection as well — a PEP that
    // followed a public URL would be refused at every one of them. The
    // single, batch and three search endpoints are one door
    // (`authenticate()` asks the same question at each), so they move
    // together; moving one and not the others was #2478's defect. A
    // `bearer` caller presents no certificate and needs no door that asks
    // for one, so it stays on the public name the CDN serves.
    // `policy_decision_point` is the identifier, not an endpoint, and stays
    // the public base: section 9.2.3 has a PEP compare it with the URL it
    // fetched the document from.
    const asked = String(
      self.deps.config.value('authzen.callerAuthentication') || '');
    const direct = String(self.deps.config.value('global.mtlsBaseUrl') || '')
      .trim().replace(/\/+$/, '');
    const evalBase = (asked !== 'bearer' && direct) ?
      direct + realms.currentPrefix() : base;
    const out: any = {
      policy_decision_point: base,
      access_evaluation_endpoint: evalBase + EVALUATION_PATH
    };
    if (self.batchEnabled()) {
      out.access_evaluations_endpoint = evalBase + EVALUATIONS_PATH;
    }
    if (self.searchEnabled()) {
      out.search_subject_endpoint = evalBase + SEARCH_PATH + 'subject';
      out.search_resource_endpoint = evalBase + SEARCH_PATH + 'resource';
      out.search_action_endpoint = evalBase + SEARCH_PATH + 'action';
    }
    // The Obligations Profile's member (its section 6), while it is on.
    if (self.deps.config.value('authzen.obligationsProfile') !== false) {
      out.supported_obligations = map.supportedObligationTypes();
    }
    // THE CAPABILITIES, each only while its profile answers. The token
    // issuance capability (#1181): the binding registers no URN of its own
    // and has the PDP advertise the profile's. It is a commitment to decide
    // every registered gate action — this PDP answers one of another grant
    // false, which is a decision — never a statement about the policy.
    const capabilities: string[] = [];
    if (self.deps.exchange.enabled()) {
      capabilities.push(exchange.CAPABILITY);
    }
    // The Access Request and Approval Profile's members (#1180): the
    // endpoint, the realm's JWKS that verifies a binding_token, and the
    // capability.
    const requests = self.deps.accessRequests.metadata(req);
    if (requests) {
      out.access_request_endpoint = requests.access_request_endpoint;
      out.jwks_uri = requests.jwks_uri;
      capabilities.push(requests.capability);
    }
    if (capabilities.length) {
      out.capabilities = capabilities;
    }
    log.debug("Leaving AuthzenSurface.unsignedMetadata().");
    return out;
  }

  // ---------------------------------------------------------------------------
  // `signed_metadata` (section 9.1, #1178): a JWT whose claims are the
  // document's own members and whose `iss` is the PDP identifier, signed by
  // the realm the way RFC 8414's document is — `oauth2.ts`'s
  // `signPublishedDocument()`, the one signer of a published document here,
  // under the `oauth-signed-metadata` use case, so `oauth2.signedMetadata*`'s
  // algorithm and certificate header apply and the realm's JWKS verifies it.
  // A PEP that supports it takes ITS values over the plain ones, so it is
  // signed from the very object it is answered beside, and the two cannot
  // disagree. Signed per fetch: the document is fetched once per PEP start,
  // and a cache would be a store of its own to make per realm.
  // ---------------------------------------------------------------------------
  /**
   * Signs the metadata document as its own `signed_metadata`, while
   * `authzen.signedMetadata` is on.
   *
   * @param document - the document's members
   * @returns the JWT, or '' when it is off or the signing failed
   */
  signedMetadata(document: any): string {
    const { log, config, errorCodes } = this.deps;
    log.debug("Entering AuthzenSurface.signedMetadata().");
    if (config.value('authzen.signedMetadata') === false) {
      log.debug("Leaving AuthzenSurface.signedMetadata(). Off.");
      return '';
    }
    try {
      const signed = String(this.deps.loadOauth2().signPublishedDocument(
        Object.assign({}, document, { sub: document.policy_decision_point }),
        document.policy_decision_point, 3600, 'oauth-signed-metadata') || '');
      log.debug("Leaving AuthzenSurface.signedMetadata().");
      return signed;
    } catch (e) {
      // Left out rather than failing the document: the plain members are
      // the metadata, and signed_metadata is OPTIONAL.
      log.error(errorCodes.tag('STS-AUTHZEN-0040') + 'authzen: the ' +
                'metadata could not be signed: ' + ((e && e.message) || e));
      log.debug("Leaving AuthzenSurface.signedMetadata(). Not signed.");
      return '';
    }
  }

  // `signedMetadata()` off the event loop (#1955 P8 follow-up): the same
  // setting, the same claims, the same answer to a failure.
  private async signedMetadataAsync(document: any): Promise<string> {
    const { log, config, errorCodes } = this.deps;
    log.debug("Entering AuthzenSurface.signedMetadataAsync().");
    if (config.value('authzen.signedMetadata') === false) {
      log.debug("Leaving AuthzenSurface.signedMetadataAsync(). Off.");
      return '';
    }
    try {
      const signed = String(await this.deps.loadOauth2()
        .signPublishedDocumentAsync(Object.assign({}, document,
          { sub: document.policy_decision_point }),
        document.policy_decision_point, 3600, 'oauth-signed-metadata') ||
        '');
      log.debug("Leaving AuthzenSurface.signedMetadataAsync().");
      return signed;
    } catch (e) {
      log.debug("Caught in AuthzenSurface.signedMetadataAsync(): " +
                ((e && e.message) || e));
      log.error(errorCodes.tag('STS-AUTHZEN-0040') + 'authzen: the ' +
                'metadata could not be signed: ' + ((e && e.message) || e));
      log.debug("Leaving AuthzenSurface.signedMetadataAsync(). Not signed.");
      return '';
    }
  }

  // Answers the metadata in the realm the request is in, or 403 while the
  // API is off there (the document would advertise an endpoint that does
  // not answer).
  // Signed off the event loop for an HSM key (#1955 P8 follow-up), so the
  // answer is a promise the route returns.
  private async sendMetadata(req: Req, res: Res): Promise<void> {
    const self = this;
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.sendMetadata().");
    if (self.offCheck(res)) {
      log.debug("Leaving AuthzenSurface.sendMetadata(). Off.");
      return;
    }
    const document = await self.metadataAsync(req);
    res.status(HttpStatus.OK).type('application/json').set('Cache-Control',
                                                           'no-store')
       .send(JSON.stringify(authzenModel.held('metadata', document,
                                              METADATA_PATH), null, 2));
    log.debug("Leaving AuthzenSurface.sendMetadata().");
  }

  /**
   * One batch item's request: the top-level defaults, each overridden whole
   * by the item's own member (section 7.1.1).
   *
   * @param defaults - the batch request
   * @param item - one member of `evaluations`
   * @returns the evaluation request, or null when the item is not an object
   */
  static merged(defaults: any, item: unknown): any {
    log.debug("Entering AuthzenSurface.merged().");
    if (authzenModel.item('evaluations', 'evaluations', item)) {
      log.debug("Leaving AuthzenSurface.merged(). Not an object.");
      return null;
    }
    const given: any = item;
    const out: any = {};
    ITEM_MEMBERS.forEach(function (key: string) {
      const value = given[key] !== undefined ? given[key] : defaults[key];
      if (value !== undefined) {
        out[key] = value;
      }
    });
    // A member the item carries beyond the four is the item's own mistake,
    // and the mapping refuses it for that item alone.
    Object.keys(given).forEach(function (key: string) {
      if (out[key] === undefined && ITEM_MEMBERS.indexOf(key) < 0) {
        out[key] = given[key];
      }
    });
    log.debug("Leaving AuthzenSurface.merged().");
    return out;
  }

  /**
   * A batch item that is not an evaluation's object, refused alone with
   * the model's sentence (section 7.2).
   *
   * @param item - the item
   * @returns the item's result
   */
  static itemRefused(item: unknown): ItemResult {
    log.debug("Entering AuthzenSurface.itemRefused().");
    const refusal = authzenModel.item('evaluations', 'evaluations', item) ||
      { status: HttpStatus.BAD_REQUEST, code: 'STS-AUTHZEN-0001', message: '' };
    log.debug("Leaving AuthzenSurface.itemRefused().");
    return { status: refusal.status, decision: false, code: refusal.code,
             error: { status: refusal.status, message: refusal.message } };
  }

  /**
   * Answers one batch (section 7): its bounds, its semantic, each item
   * evaluated in order and answered in order.
   *
   * @param req - the request
   * @param res - the response
   * @param caller - the admitted caller
   * @param id - the request id, or ''
   */
  batch(req: Req, res: Res, caller: any, id: string): any {
    const self = this;
    const { log, config, errorCodes } = this.deps;
    log.debug("Entering AuthzenSurface.batch().");
    const refuse = function (code: string, message: string): void {
      log.debug("Entering refuse(). " + code);
      errorCodes.mark(res, code);
      // error-code: none — marked on the line above.
      callers.send(res, 400, message);
      log.debug("Leaving refuse().");
    };
    // THE BODY'S SIZE FIRST: a bound has to hold before the body is read.
    // The bytes on the wire where body-parser kept them (`app.js`), else
    // the body as it was read.
    const raw: any = (req as any).rawBody || req.body || '';
    const size = Buffer.isBuffer(raw) ? raw.length
      : Buffer.byteLength(String(raw));
    const cap = Number(config.value('authzen.maxBodyBytes'));
    if (size > cap) {
      refuse('STS-AUTHZEN-0037', 'The request is larger than this realm\'s ' +
             'authzen.maxBodyBytes (' + cap + ' bytes).');
      log.debug("Leaving AuthzenSurface.batch(). Too large.");
      return;
    }
    // THE SHAPE IS THE MODEL'S (#1579): `EvaluationsRequest`, its members,
    // `evaluations` an array and `options` an object whose semantic is one
    // of its values.
    const body: any = AuthzenSurface.bodyOf(req);
    const shape = authzenModel.read('evaluations', body);
    if (shape) {
      refuse(shape.code, shape.message);
      log.debug("Leaving AuthzenSurface.batch(). " + shape.code);
      return;
    }
    const options = body.options || {};
    const semantic = options.evaluations_semantic === undefined
      ? SEMANTIC_FIELD.default : String(options.evaluations_semantic);
    const items = body.evaluations || [];
    const most = Number(config.value('authzen.maxEvaluations'));
    if (items.length > most) {
      refuse('STS-AUTHZEN-0038', 'The request carries ' + items.length +
             ' evaluations, and this realm answers at most ' + most +
             ' in one (authzen.maxEvaluations).');
      log.debug("Leaving AuthzenSurface.batch(). Too many.");
      return;
    }
    const rows = self.rows();
    const where = 'POST ' + EVALUATIONS_PATH;
    // NO ITEMS IS ONE EVALUATION, answered as `/access/v1/evaluation` would
    // answer it (section 7.1: "backwards-compatible").
    if (!items.length) {
      const single = AuthzenSurface.merged(body, {});
      log.debug("Leaving AuthzenSurface.batch(). One.");
      return self.numbered([single], caller, function (): unknown {
        let one: any = null;
        const deferredOne = self.deferringDenials(function (): void {
          one = self.evaluateOne(single, caller, rows, id, where,
                                 self.planOf([single], req), 0, req);
        });
        if (deferredOne) {
          // Its token is signed off the event loop.
          return self.settleDenials(deferredOne).then(function (): void {
            self.sendBatchOne(res, one);
          });
        }
        return self.sendBatchOne(res, one);
      });
    }
    // THE BATCH ID ON EVERY ROW: the caller's, or one made here, so the rows
    // of one batch are found together (decision 9).
    const batchId = id || ('authzen-' +
                           self.deps.helpers.randomId(12));
    const out: any[] = [];
    const results: any[] = [];
    // EVERY ITEM MERGED FIRST, and planned together: the token-exchange
    // binding's two gates and its scope tuples are one exchange (#1181),
    // so which gate an item is, and whose scope, is known only from the
    // whole batch.
    const requests = items.map(function (item: unknown) {
      return AuthzenSurface.merged(body, item);
    });
    const evaluate = function (): unknown {
      log.debug("Entering evaluate().");
      const plan = self.planOf(requests, req);
      const deferred = self.deferringDenials(function (): void {
        for (let i = 0; i < items.length; i += 1) {
          const request = requests[i];
          const one = request === null
            ? AuthzenSurface.itemRefused(items[i])
            : self.evaluateOne(request, caller, rows,
                               batchId + '#' + i, where, plan, i, req);
          results.push(one);
          const denied = !!one.error || one.decision === false;
          if ((semantic === 'deny_on_first_deny' && denied) ||
              (semantic === 'permit_on_first_permit' && !one.error &&
               one.decision === true)) {
            break;
          }
        }
      });
      const finish = function (): void {
        log.debug("Entering finish().");
        results.forEach(function (one: any) {
          // AN ITEM'S FAILURE IS ITS OWN, said in its own context.error and
          // never hidden by the batch's 200 (section 7.2). It is still
          // false, which is the fail-closed reading of an item nobody could
          // decide.
          if (one.error) {
            out.push({ decision: false, context: { error: one.error } });
          } else {
            out.push(one.context ? { decision: one.decision,
                                     context: one.context }
                                 : { decision: one.decision });
          }
        });
        res.status(HttpStatus.OK).type('application/json')
           .set('Cache-Control', 'no-store')
           .send(JSON.stringify(authzenModel.held('evaluations-response',
             { evaluations: out }, EVALUATIONS_PATH)));
        log.debug("Leaving finish().");
      };
      if (deferred) {
        log.debug("Leaving evaluate(). Its tokens are signed off the " +
                  "event loop.");
        return self.settleDenials(deferred).then(finish);
      }
      finish();
      log.debug("Leaving evaluate(). " + out.length + " of " + items.length +
                " answered.");
      return undefined;
    };
    log.debug("Leaving AuthzenSurface.batch().");
    return self.numbered(requests, caller, evaluate);
  }

  // The answer to a batch of no items: one evaluation's.
  private sendBatchOne(res: Res, one: any): void {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AuthzenSurface.sendBatchOne().");
    if (one.error) {
      errorCodes.mark(res, one.code);
      // error-code: none — marked on the line above with the item's code.
      callers.send(res, one.status, one.error.message);
      log.debug("Leaving AuthzenSurface.sendBatchOne(). Refused.");
      return;
    }
    res.status(HttpStatus.OK).type('application/json')
       .set('Cache-Control', 'no-store')
       .send(JSON.stringify(authzenModel.held('evaluation-response',
         one.context ? { decision: one.decision, context: one.context }
                     : { decision: one.decision }, EVALUATIONS_PATH)));
    log.debug("Leaving AuthzenSurface.sendBatchOne().");
  }

  /**
   * Runs an evaluation once the home cells of the people behind an agent it
   * names were asked whether they stand (#3259). In a service of one cell it
   * runs at once.
   *
   * @param body - the request's body
   * @param run - the evaluation
   * @returns what it returns, or a promise of it
   */
  private homesAsked(body: unknown, run: () => any): any {
    const { log } = this.deps;
    log.debug("Entering AuthzenSurface.homesAsked().");
    log.debug("Leaving AuthzenSurface.homesAsked().");
    return cellPeople.asking()
      ? cellPeople.prepare(cellPeople.aboutOf(body)).then(run) : run();
  }

  /**
   * Registers the routes on the shared app.
   *
   * @param app - the express app
   */
  registerRoutes(app: RouteTable): void {
    const self = this;
    const { log, errorCodes } = this.deps;
    log.debug("Entering AuthzenSurface.registerRoutes().");

    // -----------------------------------------------------------------------
    // POST /access/v1/evaluation — one access evaluation (section 6).
    // -----------------------------------------------------------------------
    app.post(EVALUATION_PATH, function (req, res) {
      log.debug('Entering POST ' + EVALUATION_PATH + '.');
      const id = self.requestId(req, res);
      if (self.offCheck(res)) {
        log.debug('Leaving POST ' + EVALUATION_PATH + '. Off.');
        return;
      }
      const caller = self.admit(req, res);
      if (!caller) {
        log.debug('Leaving POST ' + EVALUATION_PATH + '. Not admitted.');
        return;
      }
      if (self.notJson(req, res)) {
        log.debug('Leaving POST ' + EVALUATION_PATH + '. Not JSON.');
        return;
      }
      const body = AuthzenSurface.bodyOf(req);
      const evaluate = function (): unknown {
        log.debug("Entering evaluate().");
        let result: any = null;
        const deferred = self.deferringDenials(function (): void {
          result = self.evaluateOne(body === undefined ? null : body,
                                    caller, self.rows(), id,
                                    'POST ' + EVALUATION_PATH, undefined,
                                    undefined, req);
        });
        const send = function (): void {
          log.debug("Entering send().");
          if (result.error) {
            errorCodes.mark(res, result.code);
            callers.send(res, result.status, result.error.message);
            log.debug('Leaving send(). ' + result.code);
            return;
          }
          const answer: any = { decision: result.decision };
          if (result.context) {
            answer.context = result.context;
          }
          res.status(HttpStatus.OK).type('application/json')
             .set('Cache-Control', 'no-store')
             .send(JSON.stringify(authzenModel.held('evaluation-response',
                                                    answer, EVALUATION_PATH)));
          log.debug('Leaving send(). ' + result.decision);
        };
        // A requestable denial's token signed off the event loop first, where
        // the realm's keys are in the HSM (#1955 P8 follow-up).
        if (deferred) {
          log.debug('Leaving evaluate(). Signing.');
          return self.settleDenials(deferred).then(send);
        }
        send();
        log.debug("Leaving evaluate().");
        return undefined;
      };
      log.debug('Leaving POST ' + EVALUATION_PATH + '.');
      return self.homesAsked(body, function () {
        return self.numbered([body], caller, evaluate);
      });
    });

    // -----------------------------------------------------------------------
    // POST /access/v1/evaluations — a batch (section 7).
    // -----------------------------------------------------------------------
    app.post(EVALUATIONS_PATH, function (req, res) {
      log.debug('Entering POST ' + EVALUATIONS_PATH + '.');
      const id = self.requestId(req, res);
      if (self.offCheck(res)) {
        log.debug('Leaving POST ' + EVALUATIONS_PATH + '. Off.');
        return;
      }
      if (!self.batchEnabled()) {
        errorCodes.mark(res, 'STS-AUTHZEN-0039');
        // 403, as every switched-off part of this API (#2208): the
        // metadata leaves the endpoint out, which is all the spec says.
        callers.send(res, 403, 'The batch endpoint is turned off in this ' +
                     'realm (authzen.batchEnabled); ' + EVALUATION_PATH +
                     ' still answers.');
        log.debug('Leaving POST ' + EVALUATIONS_PATH + '. Batch off.');
        return;
      }
      const caller = self.admit(req, res);
      if (!caller) {
        log.debug('Leaving POST ' + EVALUATIONS_PATH + '. Not admitted.');
        return;
      }
      if (self.notJson(req, res)) {
        log.debug('Leaving POST ' + EVALUATIONS_PATH + '. Not JSON.');
        return;
      }
      // RETURNED (#1955 P8 follow-up): a deferred denial's token makes the
      // answer a promise.
      const answered = self.homesAsked(AuthzenSurface.bodyOf(req),
        function () {
          return self.batch(req, res, caller, id);
        });
      log.debug('Leaving POST ' + EVALUATIONS_PATH + '.');
      return answered;
    });

    // -----------------------------------------------------------------------
    // POST /access/v1/search/{subject,resource,action} — section 8 (#1175).
    // -----------------------------------------------------------------------
    search.KINDS.forEach(function (kind: string) {
      const path = SEARCH_PATH + kind;
      app.post(path, function (req, res) {
        log.debug('Entering POST ' + path + '.');
        const id = self.requestId(req, res);
        if (self.offCheck(res)) {
          log.debug('Leaving POST ' + path + '. Off.');
          return;
        }
        if (!self.searchEnabled()) {
          errorCodes.mark(res, 'STS-AUTHZEN-0044');
          callers.send(res, 403, 'The search endpoints are turned off in ' +
                       'this realm (authzen.searchEnabled).');
          log.debug('Leaving POST ' + path + '. Search off.');
          return;
        }
        const caller = self.admit(req, res);
        if (!caller) {
          log.debug('Leaving POST ' + path + '. Not admitted.');
          return;
        }
        if (self.notJson(req, res)) {
          log.debug('Leaving POST ' + path + '. Not JSON.');
          return;
        }
        const body = AuthzenSurface.bodyOf(req);
        const result = self.runSearch(kind, body === undefined ? null : body,
                                      caller, { where: 'POST ' + path,
                                                id: id });
        if (result.error) {
          errorCodes.mark(res, result.code);
          // error-code: none — marked on the line above with its code.
          callers.send(res, result.status, result.error.message);
          log.debug('Leaving POST ' + path + '. ' + result.code);
          return;
        }
        res.status(HttpStatus.OK).type('application/json')
           .set('Cache-Control', 'no-store')
           .send(JSON.stringify(authzenModel.held('search-response',
             result.body, path)));
        log.debug('Leaving POST ' + path + '.');
      });
    });

    // -----------------------------------------------------------------------
    // THE ACCESS REQUEST AND APPROVAL PROFILE (#1180): the submission, the
    // task status and the cancellation, behind the same door as every
    // other AuthZEN endpoint (the profile: these are protected APIs, and
    // the caller is authenticated before anything is read). Every refusal
    // is RFC 9457 problem+json, the profile's error responses.
    // -----------------------------------------------------------------------
    const REQUESTS = accessRequests.REQUESTS_PATH;
    const ar = self.deps.accessRequests;
    const requestsOpen = function (req: Req, res: Res, where: string): any {
      log.debug('Entering requestsOpen(). ' + where);
      self.requestId(req, res);
      if (self.offCheck(res)) {
        log.debug('Leaving requestsOpen(). Off.');
        return null;
      }
      if (!ar.enabled()) {
        // 403 (#2208): the profile prescribes no status for a PDP that
        // does not support it, and publishes no access_request_endpoint
        // while it is off.
        ar.problem(res, 403, '', 'STS-AUTHZEN-0070', 'The Access Request ' +
                   'and Approval Profile is turned off in this realm ' +
                   '(authzen.accessRequests).');
        log.debug('Leaving requestsOpen(). The profile is off.');
        return null;
      }
      const caller = self.admit(req, res);
      log.debug('Leaving requestsOpen(). ' + (caller ? 'Admitted.'
                                                     : 'Not admitted.'));
      return caller;
    };
    app.post(REQUESTS, function (req: Req, res: Res, next: any):
      Promise<void> | undefined {
      log.debug('Entering POST ' + REQUESTS + '.');
      const caller = requestsOpen(req, res, 'POST ' + REQUESTS);
      if (!caller) {
        log.debug('Leaving POST ' + REQUESTS + '. Refused.');
        return undefined;
      }
      // SECTION 10.1'S MUST, as `notJson()` holds it for the evaluation,
      // batch and search endpoints (#936), in the profile's own error
      // shape: after the caller is admitted, before the body is read. The
      // status and the cancellation read no body that has to be JSON (a
      // DELETE carries none), so they are not held to it.
      if (!AuthzenSurface.isJsonType(req.headers['content-type'])) {
        ar.problem(res, 415, '', 'STS-AUTHZEN-0122', 'The request must ' +
                   'carry Content-Type: application/json (AuthZEN 1.0 ' +
                   'section 10.1).');
        log.debug('Leaving POST ' + REQUESTS + '. Not JSON.');
        return undefined;
      }
      // AN ACTOR ASSERTION (#2022) is verified and spent first, which is
      // asynchronous; the submission itself is not. A throw goes down
      // Express's error path rather than leaving the request unanswered.
      const body = AuthzenSurface.bodyOf(req);
      const answered = ar.actorAssertionOf(req, caller, body)
        .then(function (read: any): void {
          if (read.problem) {
            // error-code: none — actorAssertionOf()'s own code.
            ar.problem(res, read.status, '', read.code, read.problem);
            return;
          }
          ar.submit(req, res, read.caller, body,
                    function (who: any, application: string): any {
                      return self.deps.caller.applicationOf(who,
                                                            application);
                    });
        })
        .catch(function (e: any) {
          log.debug('Caught in POST ' + REQUESTS + ': ' +
                    ((e && e.message) || e));
          next(e);
        });
      log.debug('Leaving POST ' + REQUESTS + '.');
      return answered;
    });
    // THE SUBMISSION SCHEMA (#1204), registered before `/:id` so Express
    // does not read "schema" as a task id. Public, as the metadata is:
    // the document names no secret, and an autonomous PEP checks that
    // its origin is the access request endpoint's before fetching (the
    // profile's section 11.2). It answers 403 while the API or the
    // profile is off, rather than describing an endpoint that does not
    // answer. It is not held to the AuthZEN model: it is a JSON Schema.
    app.get(accessRequests.SCHEMA_PATH, function (req, res) {
      log.debug('Entering GET ' + accessRequests.SCHEMA_PATH + '.');
      self.requestId(req, res);
      if (self.offCheck(res)) {
        log.debug('Leaving GET ' + accessRequests.SCHEMA_PATH + '. Off.');
        return;
      }
      if (!ar.enabled()) {
        ar.problem(res, 403, '', 'STS-AUTHZEN-0070', 'The Access Request ' +
                   'and Approval Profile is turned off in this realm ' +
                   '(authzen.accessRequests).');
        log.debug('Leaving GET ' + accessRequests.SCHEMA_PATH +
                  '. The profile is off.');
        return;
      }
      const url = ar.baseOf(req) + accessRequests.SCHEMA_PATH;
      res.status(HttpStatus.OK).type('application/json')
         .set('Cache-Control', 'no-store')
         .send(JSON.stringify(ar.submissionSchema(url, ar.catalogsOn(),
                                                  ar.catalogScopesOn())));
      log.debug('Leaving GET ' + accessRequests.SCHEMA_PATH + '.');
    });
    // THE CATALOG COMPANION (#1204): a denial's Catalogs Document and its
    // one Catalog Endpoint, behind the same door as a submission (its
    // section 11: the same caller credentials, the same origin), and
    // answered only to the caller the denial was answered to. Registered
    // before `/:id` for the schema's reason.
    const CATALOGS = accessRequests.CATALOGS_PATH;
    const scopeOf = function (who: any, application: string): any {
      log.debug('Entering scopeOf().');
      log.debug('Leaving scopeOf().');
      return self.deps.caller.applicationOf(who, application);
    };
    app.get(CATALOGS + '/:evaluation', function (req, res) {
      log.debug('Entering GET ' + CATALOGS + '/:evaluation.');
      const caller = requestsOpen(req, res, 'GET ' + CATALOGS);
      if (!caller) {
        log.debug('Leaving GET ' + CATALOGS + '/:evaluation. Refused.');
        return;
      }
      ar.catalogsDocument(req, res, caller,
                          String(req.params.evaluation || ''), scopeOf);
      log.debug('Leaving GET ' + CATALOGS + '/:evaluation.');
    });
    app.get(CATALOGS + '/:evaluation/entitlements', function (req, res) {
      log.debug('Entering GET ' + CATALOGS + '/:evaluation/entitlements.');
      const caller = requestsOpen(req, res, 'GET ' + CATALOGS +
                                  ' entitlements');
      if (!caller) {
        log.debug('Leaving GET ' + CATALOGS + '/:evaluation/entitlements. ' +
                  'Refused.');
        return;
      }
      ar.catalogItems(req, res, caller, String(req.params.evaluation || ''),
                      scopeOf);
      log.debug('Leaving GET ' + CATALOGS + '/:evaluation/entitlements.');
    });
    // THE DEPENDENT CATALOG (#2022, the CATALOG companion's scope_params):
    // the items under the entitlement the PEP chose, the same door.
    app.get(CATALOGS + '/:evaluation/entitlement-scopes', function (req, res) {
      log.debug('Entering GET ' + CATALOGS +
                '/:evaluation/entitlement-scopes.');
      const caller = requestsOpen(req, res, 'GET ' + CATALOGS +
                                  ' entitlement-scopes');
      if (!caller) {
        log.debug('Leaving GET ' + CATALOGS +
                  '/:evaluation/entitlement-scopes. Refused.');
        return;
      }
      ar.catalogItems(req, res, caller, String(req.params.evaluation || ''),
                      scopeOf, true);
      log.debug('Leaving GET ' + CATALOGS +
                '/:evaluation/entitlement-scopes.');
    });
    app.get(REQUESTS + '/:id', function (req, res) {
      log.debug('Entering GET ' + REQUESTS + '/:id.');
      const caller = requestsOpen(req, res, 'GET ' + REQUESTS + '/:id');
      if (!caller) {
        log.debug('Leaving GET ' + REQUESTS + '/:id. Refused.');
        return;
      }
      ar.status(res, caller, String(req.params.id || ''));
      log.debug('Leaving GET ' + REQUESTS + '/:id.');
    });
    // POST, AND DELETE AS ITS EQUIVALENT (the profile's cancellation).
    const cancelled = function (req: Req, res: Res, next: any):
      Promise<void> | undefined {
      log.debug('Entering ' + req.method + ' ' + REQUESTS + '/:id/cancel.');
      const caller = requestsOpen(req, res, 'cancel');
      if (!caller) {
        log.debug('Leaving the cancellation. Refused.');
        return undefined;
      }
      // ASYNCHRONOUS since #1590 (the decision claim): a throw goes down
      // Express's error path rather than leaving the request unanswered.
      const answered = ar.cancel(res, caller, String(req.params.id || ''),
                                 AuthzenSurface.bodyOf(req))
        .catch(function (e: any) {
          log.debug('Caught in the cancellation: ' +
                    ((e && e.message) || e));
          next(e);
        });
      log.debug('Leaving the cancellation.');
      return answered;
    };
    app.post(REQUESTS + '/:id/cancel', cancelled);
    app.delete(REQUESTS + '/:id/cancel', cancelled);

    // -----------------------------------------------------------------------
    // GET /.well-known/authzen-configuration — the metadata (section 9).
    //
    // SECTION 9.2 INSERTS the well-known segment between the host and the
    // PDP identifier's path, so a realm's document is
    // `/.well-known/authzen-configuration/realm/<id>`, which arrives at the
    // host root with the realm after it — RFC 8414's shape, read the way
    // `oauth2.ts`'s `issuerPathTarget()` reads it. The appended form
    // (`/realm/<id>/.well-known/...`) is answered too, already in its realm,
    // with the same identifier, since it names the same PDP. Anything else
    // after the segment names no PDP and is Express's 404.
    // -----------------------------------------------------------------------
    app.get(METADATA_PATH, function (req, res) {
      log.debug('Entering GET ' + METADATA_PATH + '.');
      const answered = self.sendMetadata(req, res);
      log.debug('Leaving GET ' + METADATA_PATH + '.');
      return answered;
    });
    app.get(METADATA_PATH + '/*', function (req, res, next) {
      log.debug('Entering GET ' + METADATA_PATH + '/*.');
      const { realms } = self.deps;
      const segments = String((req.params as any)[0] || '').split('/')
        .filter(Boolean);
      const named = segments.length === 2 && segments[0] === 'realm' &&
                    realms.isDefault() && segments[1] !== realms.DEFAULT_ID
        ? realms.get(segments[1]) : null;
      if (!named) {
        errorCodes.mark(res, 'STS-AUTHZEN-0035');
        log.debug('Leaving GET ' + METADATA_PATH + '/*. Names no PDP.');
        next();
        return;
      }
      // Once the realm's keys are made and certified: the path's prefix
      // named no realm, so `app.js` prepared none (`runInPreparedRealm()`).
      const answered = self.deps.helpers.runInPreparedRealm(named,
                                                           function () {
        return self.sendMetadata(req, res);
      }).catch(function (e: any) {
        log.debug('Caught in GET ' + METADATA_PATH + '/*: ' +
                  ((e && e.message) || e));
        // Express's error path; its declared type here takes no argument.
        (next as any)(e);
      });
      log.debug('Leaving GET ' + METADATA_PATH + '/*.');
      return answered;
    });

    log.debug("Leaving AuthzenSurface.registerRoutes().");
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2), as `xacml.ts`'s is.
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<AuthzenSurface>(
  'authzen/authzen',
  () => new AuthzenSurface(AuthzenSurface.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The AuthZEN Authorization API, registered by `common/protocol_stack.ts`.
 * @namespace
 */
export = {
  registerRoutes: (target: any): void => slot.get().registerRoutes(target),
  AuthzenSurface: AuthzenSurface,
  installInstance: (instance: AuthzenSurface): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  enabled: slot.forward('enabled'),
  apiObject: slot.forward('apiObject'),
  admit: slot.forward('admit'),
  evaluateInside: slot.forward('evaluateInside'),
  metadata: slot.forward('metadata'),
  runSearch: slot.forward('runSearch'),
  searchEnabled: slot.forward('searchEnabled'),
  API_OBJECT: API_OBJECT,
  EVALUATION_PATH: EVALUATION_PATH,
  EVALUATIONS_PATH: EVALUATIONS_PATH,
  METADATA_PATH: METADATA_PATH,
  REQUESTS_PATH: accessRequests.REQUESTS_PATH,
  SEMANTICS: SEMANTICS
};
