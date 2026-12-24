// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: access_gate.ts
//
// ---------------------------------------------------------------------------
// EVERY ACCESS-CONTROL DECISION IN THIS SERVICE, ASKED IN ONE PLACE
// (2026-09-06).
//
// This is `issuance_gate.js`'s sibling and is deliberately the same shape. That
// one answers "may this be ISSUED"; this one answers "may this subject DO this
// to this resource" — the console, the management API, the User Portal, SCIM
// and the SPIRE Server API.
//
// **THE SUBJECT COMES FROM THE SECURITY CONTEXT AND NEVER FROM THE REQUEST**,
// and the two halves of that sentence are the whole architecture:
//
//   * every authenticated session in this service carries the person it
//     belongs to, so the SUBJECT of a decision is `session.user` — not a
//     username in a query string, not an id in a body;
//   * that subject, the resource and the action are what the PDP is asked
//     about, and the PDP decides.
//
// Those are different layers and conflating them is the classic mistake in both
// directions. Reading the identity from the request would mean the PDP
// faithfully deciding about whatever subject the CALLER nominated, which is
// broken access control with a policy engine in front of it. Hard-coding "your
// own data only" in the handler means the rule cannot be changed without a code
// change — and a helpdesk role that MAY read somebody else's account is a
// perfectly ordinary thing for a real deployment to want.
//
// **THE USER OBJECT IS ALREADY AN ATTRIBUTE SOURCE.** `xacml/xacml_pip.ts` IS
// the embedded directory: a designator in the access-subject category is looked
// up on that person's own entry. So a policy can be written against anything
// the entry holds — a department, a title, a group — without this file or any
// call site knowing those attributes exist.
//
// ---------------------------------------------------------------------------
// AN EMPTY DECIDER MEANS ALLOW, exactly as it does for issuance, and for the
// same reason: a process that has not loaded `xacml/xacml.ts` is a SMALLER
// service rather than a broken one. `npm test`, the parent project's in-process
// Kerberos jobs and the remote PEP container all run without the XACML family,
// and a console that refused everybody there would be unusable.
//
// **THAT IS NOT THE SAME AS FAILING OPEN ON AN ERROR.** A decider that THROWS
// is a defect in the PEP or the engine, and this allows — narrowly, loudly, and
// for the reason `issuance_gate.js` gives at length: the console that would let
// somebody fix the policy is reached through the gate that would be refusing
// them. A decider that returns Deny is a DECISION and is honoured.
//
// ---------------------------------------------------------------------------
// IT NEVER THROWS AND NEVER RETURNS A PROMISE. The console gate is express
// middleware, the portal reads it inside a page render, and an authorization
// check that made either asynchronous would be a change to every surface rather
// than to one file.
//
// A LIBRARY (rule 3): it registers no route and requires only `config`,
// `helpers` and the error-code table, so it is a LEAF and everything above it
// may require it.
// ---------------------------------------------------------------------------

// TYPESCRIPT, AS A CLASS (#50, 2026-09-16). `AccessGate` takes the logger,
// `config` and the error-code table through its constructor
// (`AccessGateDeps`); the decider slot is a field of the instance. Since #50's
// R2 the composition root builds the instance (`AccessGate.defaultDeps()`) and
// installs it; the module's old export names are FACADES that forward to it,
// for the JavaScript callers, and a process without the root builds a default
// when this module finishes loading. The exports are `RESOURCE`, `ACTION`,
// `setDecider`, `deciderInstalled` and `check`. `AccessGate` is exported beside
// them for that root.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import config = require('./config');
import mode = require('./mode');
// The error-code registry. A LEAF that requires nothing here, so this file
// stays one; the two failures below are tagged in the log rather than audited,
// because `audit.js` is a heavier require than a leaf gate should carry.
import errorCodes = require('./error_codes');
import InstanceSlot = require('./instance_slot');

// ---------------------------------------------------------------------------
// THE RESOURCES. A closed list, because a resource id that only ever appears at
// one call site is a policy nobody can write against — an operator writing a
// rule has to be able to name the thing, and this is where the names are.
// ---------------------------------------------------------------------------
// ALL FIVE ASK NOW (2026-09-06). Three of them did not until that date, and
// the prose in four files said otherwise for the whole of the day between —
// which is why each entry below names its caller: a resource id that nothing
// asks about is a rule somebody can write and never see refuse anything.
//
//   admin-console       `admin-ui/admin.ts`'s gate, on every page and form
//   user-portal         `portal/portal.ts`'s requireSignIn()
//   management-api      `mgmt-api/admin_api.ts`'s middleware — for a caller
//                       with an access token (`adminApi.authRequired`, on by
//                       default), and for a console session in PRODUCT MODE
//                       with that setting off; see the asymmetry below
//   scim                `scim/scim_auth.ts`'s authenticate() funnel
//   spire-server-api    `spiffe/spiffe_grpc.ts`'s prepareCall()
//   xacml-pep-api       `xacml/xacml.ts`'s pepAccess()
//   xacml-api           `xacml/xacml.ts`'s xacmlAccess()
//   authzen-api         `authzen/authzen_caller.ts`'s mayAsk() (#563)
//   protocol-debugger   `debugger/debugger_access.ts`
//
// **THE LAST THREE ARE NOT LIKE THE FIVE ABOVE THEM AND THE DIFFERENCE IS THE
// DEFAULT.** The five are surfaces an operator NARROWS: they require
// `EVERYBODY` until somebody says otherwise, so this layer changed nothing the
// day it was added. The two XACML ones and the debugger carry their
// requirement in the REQUEST and are restricted out of the box, because a gate
// that is permissive until configured is a gate that is open on every
// deployment nobody has configured. (The management API's token path does the
// same: it names ADMIN_READ or ADMIN_WRITE in the request.)
// It is still a POLICY decision either way — the same document decides all
// eight, and `xacml.enforceAccess` is the one switch that stops it deciding.
//
// **AND ONE OF THE FIVE HAS CALLERS THERE IS NOBODY TO DECIDE ABOUT
// (2026-09-10).** The SPIRE Server API's TCP port asks for a client
// certificate and does not require one — `AttestAgent` is reached by an agent
// that has no SVID yet and `GetBundle` by whoever is about to trust the trust
// domain, both `any` in SPIRE's own table — so an anonymous caller there is
// the specification rather than a mistake. The `access-control` document's
// `requireAuthenticated` conjunct refused every one of them, which closed the
// bootstrap on an unedited service and made the paragraph above untrue for
// that surface. `spiffe_grpc.js`'s policyRefusal() therefore asks about a
// caller it can NAME and skips one it cannot; nothing is widened, because
// every method SPIRE restricts is already refused before the gate is reached.
// See tests/spire_api_access_policy.js.
//
// **EACH ONE ASKS AFTER ITS OWN CHECK AND NEVER INSTEAD OF IT.** The console's
// two roles, SCIM's six RFC 7644 schemes and SPIRE's per-method table are
// unchanged and still decide first; this is the layer above them, so a
// deployment can narrow a surface by policy and an unedited one behaves
// exactly as it did — the built-in document asks for a role only where
// somebody has required one.
//
// **THE MANAGEMENT API IS THE ONE ASYMMETRY AND IT IS DELIBERATE.** With
// `adminApi.authRequired` off, in development, that surface is open, so there
// is no credential, no session and no subject; asking a policy that refuses an
// unauthenticated subject would close the door the tests drive and the door
// somebody locked out of the console gets back in through. A policy layer must
// not remove the recovery path.
// ---------------------------------------------------------------------------
/**
 * The resources an access decision can be about: the console, the management
 * API, the portal, SCIM, the SPIRE Server API, the remote PEP's endpoints, the
 * XACML surface and the embedded debugger.
 */
const RESOURCE = {
  CONSOLE: 'admin-console',
  MANAGEMENT_API: 'management-api',
  PORTAL: 'user-portal',
  SCIM: 'scim',
  SPIRE_SERVER_API: 'spire-server-api',
  // THE ENDPOINTS A REMOTE POLICY ENFORCEMENT POINT LIVES ON (2026-09-06):
  // register, policies, heartbeat — and `POST /xacml/pip`, which asks for this
  // resource too. It is the sixth resource and the FIRST that is not
  // permissive by default — see `requiredRoles` in the request, and
  // `xacml/xacml.ts`'s pepAccess() where it is asked.
  XACML_PEP_API: 'xacml-pep-api',
  // THE XACML SURFACE PROPER: GET /xacml, POST /xacml/pdp, GET
  // /xacml/policies (and GET /xacml/protected until #596 moved it to the
  // remote PEP). The seventh resource and the second
  // that is restricted from the start — it requires `XACML_USER`, which
  // `xacml/xacml.ts` puts in the request.
  //
  // **A SEPARATE RESOURCE FROM `XACML_PEP_API` AND NOT A WIDENING OF IT**, and
  // the two ids are what make the separation writable: an operator adding a
  // second Permit rule for a helpdesk role, or narrowing one surface and not
  // the other, needs two names to target. One id covering all eight endpoints
  // would mean every policy anybody wrote about the XACML surface proper also
  // decided who may pull the documents this service enforces its own access
  // with, which is the collapse `roles.js` keeps the two roles apart to
  // prevent — and a policy layer that cannot express the distinction its own
  // register makes is a policy layer somebody will work around.
  XACML_API: 'xacml-api',
  // THE AUTHZEN AUTHORIZATION API (#563): `POST /access/v1/evaluation` and
  // its batch sibling. Restricted from the start, like the two XACML ones —
  // `authzen/authzen_caller.ts` puts AUTHZEN_PEPS in the request — and a
  // resource of its own so an operator can narrow decision-only callers
  // without touching either XACML surface (rcbj on #563, decision 2).
  AUTHZEN_API: 'authzen-api',
  // THE EMBEDDED PROTOCOL DEBUGGER (2026-09-13), and the third resource that
  // is restricted from the start: `debugger/debugger_access.ts` puts the two
  // console roles in the request, so only a console administrator is issued
  // the debugger permission or reaches the api it opens. Asked TWICE on
  // purpose — when the scope would be issued and on every call the api's
  // gate forwards — because a role revoked after a token was minted must stop
  // working before the token runs out.
  DEBUGGER: 'protocol-debugger',
  // THE REPORT API (#1030, 2026-10-27), the ninth resource, and the first
  // whose rows are decided one at a time: `report/rights.ts` asks once for
  // the API — holding REPORT_USE or REPORT_ADMIN, the first rule's any-one
  // — and once per definition or job, with the row's owner in `owner` and
  // the row in `reportObject`, so the first rule permits the OWNER (the
  // same comparison that reaches a person their portal account) and the
  // access-control document's third rule permits a report administrator on
  // any row and a shared group's member on a read or a run. An application
  // holding a report role is an owner and nothing else. Until #1030 every
  // one of those decisions was an `if` in `report/rights.ts`.
  REPORT_API: 'report-api',
  // AN AUTHZEN ACCESS REQUEST (#1180), the tenth resource, asked by
  // `authzen/authzen_access_request.ts`'s `mayDecide()` before a person
  // approves, denies or revokes one — from the portal or the console. The
  // first rule never permits it (it would let any role-holder approve
  // their own request); the built-in document's fourth rule decides it,
  // over the facts in `accessRequestObject`, so self-approval and
  // separation of duties are policy (rcbj's decision 2 on #1180).
  AUTHZEN_ACCESS_REQUEST: 'authzen-access-request',
  // AN ESCROWED PIV KEY-MANAGEMENT KEY (#1955 P2, D7), the eleventh
  // resource, asked by `common/piv_enrolment.ts`'s `recover()` before an
  // administrator recovers somebody's escrowed decryption key, with
  // PIV_KEY_RECOVERY in `requiredRoles`: the first rule decides it, so who
  // may read another person's mail is policy and not Admin Write.
  PIV_KEY_ESCROW: 'piv-key-escrow',
  // THE SSH USER CA (#1955 P3): every requested principal is asked
  // independently through ISSUE_SSH_PRINCIPAL.
  SSH_USER_CA: 'ssh-user-ca',
  // THE ADMINISTRATION OF AN AI AGENT (#3028) and of what belongs to one: a
  // host, a hold, a delegation, a session, a workload-evidence link, an
  // approval. Asked by `common/agent_administration.ts` alone, which takes
  // only a Permit. The rules are `xacml/agent_admin_rules.ts`'s.
  AGENT_ADMINISTRATION: 'agent-administration'
};

// THE ACTIONS. Deliberately coarse — `read` and `write` are what the console's
// two roles already distinguish, and a vocabulary finer than the thing it
// describes is a vocabulary nobody uses correctly.
//
// `manage-own` is the portal's, and it is its own action rather than `write`
// because it means something different: not "may change things" but "may change
// THEIR OWN things", which is the distinction a helpdesk policy would later be
// written against.
/**
 * The actions an access decision can be about: `read`, `write`, and the
 * portal's `manage-own`.
 */
const ACTION = {
  READ: 'read',
  WRITE: 'write',
  MANAGE_OWN: 'manage-own',
  // RUNNING A SAVED REPORT DEFINITION (#1030): neither a read of the row
  // nor a change to it, and the one act a share grants beside reading —
  // which is why it is a word of its own rather than `read` with a note. A
  // realm's override narrows or widens it through `reportSharedActions`.
  RUN: 'run',
  // DECIDING AN AUTHZEN ACCESS REQUEST (#1180): approving it or denying
  // it, one question for both — who may decide a request is who may decide
  // it either way.
  APPROVE_ACCESS_REQUEST: 'approve-access-request',
  // REVOKING AN APPROVAL ONE GAVE (#1203): its own question since the
  // review of #1203, so a policy can let a person approve and not revoke,
  // or the reverse. The built-in document's fourth rule permits it
  // wherever it permits an approval, and a repository policy that never
  // names it is asked APPROVE_ACCESS_REQUEST instead
  // (`authzen_access_request.ts`'s `mayRevoke()`).
  REVOKE_ACCESS_REQUEST: 'revoke-access-request',
  // RECOVERING AN ESCROWED KEY (#1955 P2): neither a read of a page nor a
  // change to one — it hands a person's decryption key to someone else.
  RECOVER_KEY: 'recover-key',
  // ISSUING AN SSH CERTIFICATE FOR ONE PRINCIPAL (#1955 P3): every
  // principal is a separate access decision.
  ISSUE_SSH_PRINCIPAL: 'issue-ssh-principal',
  // ADMINISTERING AN AI AGENT (#3028). Which act it is, on which object, is
  // in the question's `agentObject`.
  ADMINISTER_AGENT: 'administer-agent'
};

// The person a decision is about — the SECURITY CONTEXT's, never the
// request's. See `check()` below.
interface AccessSubject {
  name?: string;
  authenticated?: boolean;
  roles?: string[];
  sub?: string;
  sessionId?: string | null;
  // `user` or `application` (#1030): sent to the policy as
  // `urn:sts:xacml:subject-kind` when given, and never otherwise, so a
  // surface that does not say keeps the request it always made.
  kind?: string;
  // The roles given ARE the decision's roles (#1030): a resource server
  // that computed held ∩ carried from a verified token says so, and the
  // PEP then consults the register for the built-in roles alone, rather
  // than unioning in a register role the token does not carry — which
  // would make a `report:use` token a report administrator's because its
  // subject also holds REPORT_ADMIN.
  effective?: boolean;
  // What to call the subject in a refusal and an audit row where `name` is
  // an identifier (a `urn:uuid:` subject, #1030).
  label?: string;
  [key: string]: unknown;
}

// What `check()` is asked. See the comment above `check()`.
interface AccessRequest {
  resource?: string;
  action?: string;
  subject?: AccessSubject | null;
  owner?: unknown;
  requiredRoles?: string[];
  requiredAllRoles?: string[];
  // Nothing is being done: a page asks whether to offer an act. The decision
  // is the same one, and it is neither audited nor counted.
  preview?: boolean;
  ownedObject?: OwnedObject | null;
  reportObject?: ReportObject | null;
  accessRequestObject?: AccessRequestObject | null;
  agentObject?: AgentObject | null;
  // The one SSH certificate principal being considered (#1955 P3).
  sshPrincipal?: string;
  // And whether it is the person's uid or a group's name (the #1955
  // review).
  sshPrincipalKind?: string;
  context?: Record<string, unknown>;
  [key: string]: unknown;
}

// An AuthZEN access request being decided (#1180): the tuple, who asked,
// and what the approver is. The values are lowercased where the rule
// compares them with the approver's identity.
interface AccessRequestObject {
  id: string;
  // The PEP that submitted it, and the subject it is about.
  requester: string;
  subject: string;
  subjectType: string;
  action: string;
  resource: string;
  resourceType: string;
  application: string;
  // Whether the approver is one the advice named (a role, a group, the
  // application's owners) — computed, as routing is.
  eligible: boolean;
  // `portal` or `admin-api`.
  door: string;
  // Every name the approver goes by, lowercased.
  approverIdentity: string[];
}

// What somebody would do about an AI agent (#3028): the object, the act, and
// the facts the rules read. `xacml/agent_admin_rules.ts` says what each is.
interface AgentObject {
  kind: string;
  id: string;
  // The act, and the aspect of it asked about (`set-owners`).
  acts: string[];
  // The attributes it writes.
  attributes: string[];
  standing: string[];
  caller: string[];
  identity: string[];
  relations: string[];
  state: string[];
  door: string;
  // Sent only when the act changes them.
  ownersAfter?: string[];
  addressee?: string[];
  approval?: string;
  // The sign-in behind the question; no age is no sign-in.
  signIn?: { age: number | null; limit: number; classes: string[] };
  // How many agents in a row a delegation would allow, and the most the
  // realm lets a person allow.
  depth?: { asked: number; limit: number };
}

// A report definition or job the question is about (#1030). `owner` goes in
// the request as `owner` too (the first rule's comparison); this carries
// what the third rule reads beside it.
interface ReportObject {
  // `definition` or `job`.
  kind: string;
  // The row's owner as stored: the token subject that made it.
  owner: string;
  // The group DNs the definition is shared with (a job's, its
  // definition's), each as `common/ownership.ts`'s `dnKey()` compares one.
  groups?: string[];
  // The PERSON the token is for, by username, for the PIP's owner identity;
  // empty for an application's own token.
  person: string;
  // The catalog source the report reads (#2126), sent only on the
  // question asked before a report is defined, run or downloaded.
  sources?: string[];
  // Those of them the catalog marks for report administrators (#2126):
  // the policy permits a question carrying one only to REPORT_ADMIN.
  adminSources?: string[];
}

// The object an owner would administer (#607). See `check()`.
interface OwnedObject {
  kind: string;
  id: string;
  action: string;
  requiredRole: string;
  attributes?: string[];
  person: string;
}

// What it answers. A decider's answer may carry more (an error code under a
// Symbol, the policy's own detail), which is passed through untouched.
interface AccessAnswer {
  allowed: boolean;
  decision?: string;
  why?: string;
  policy?: unknown;
  // The word the denying rule about an agent gave (#3028).
  reason?: string;
  [key: string]: unknown;
}

type AccessDecider =
  (request: AccessRequest) => AccessAnswer | null | undefined;

// What the gate needs from the rest of the service.
interface AccessGateDeps {
  mode: { failsOpenOnPolicyFault(): boolean };
  log: {
    debug(message: string): void;
    warn(message: string): void;
    error(message: string): void;
  };
  config: { value(key: string): unknown };
  errorCodes: { tag(code: string): string };
}

/**
 * The gate every access-control decision is asked through.
 *
 * It forwards the question to a decider the XACML family installs; with no
 * decider installed, or with `xacml.enforceAccess` off, every request is
 * allowed.
 */
class AccessGate {
  static readonly RESOURCE = RESOURCE;
  static readonly ACTION = ACTION;

  private decider: AccessDecider | null = null;

  /**
   * Builds a gate with no decider installed.
   *
   * @param deps - the logger, settings and error-code table it uses
   */
  constructor(private readonly deps: AccessGateDeps) {
    deps.log.debug("Entering AccessGate.constructor().");
    deps.log.debug("Leaving AccessGate.constructor().");
  }

  // What the composition root passes: the modules the load-time instance
  // was built from before R2.
  /**
   * Returns the dependencies the default instance is built from.
   *
   * @returns the service logger, the settings module and the error-code table
   */
  static defaultDeps(): AccessGateDeps {
    helpers.log.debug("Entering AccessGate.defaultDeps().");
    helpers.log.debug("Leaving AccessGate.defaultDeps().");
    return {
      log: helpers.log,
      config: config,
      mode: mode,
      errorCodes: errorCodes
    };
  }

  /**
   * Installs, replaces or clears the function that decides every access
   * request.
   *
   * A value that is neither a function nor null is refused and logged, which
   * leaves every decision allowed.
   *
   * @param fn - the decider, or null to clear it
   * @returns true when installed or cleared, false when refused
   */
  setDecider(fn: AccessDecider | null): boolean {
    const { log, errorCodes } = this.deps;
    log.debug("Entering AccessGate.setDecider().");
    if (typeof fn !== 'function' && fn !== null) {
      log.error(errorCodes.tag('STS-XACML-0050') +
                'access_gate: setDecider() was given something that is not ' +
                'a function, so it was refused. Every access decision will ' +
                'be ALLOWED, which is what a process without the XACML ' +
                'family does.');
      log.debug("Leaving AccessGate.setDecider().");
      return false;
    }
    this.decider = fn;
    log.debug("Leaving AccessGate.setDecider(). " +
              (fn ? 'Installed.' : 'Cleared.'));
    return true;
  }

  /**
   * Says whether a decider is installed.
   *
   * @returns true when a decider is installed
   */
  deciderInstalled(): boolean {
    const { log } = this.deps;
    log.debug("Entering AccessGate.deciderInstalled().");
    log.debug("Leaving AccessGate.deciderInstalled().");
    return !!this.decider;
  }

  private allow(why: string): AccessAnswer {
    const { log } = this.deps;
    log.debug("Entering AccessGate.allow().");
    log.debug("Leaving AccessGate.allow().");
    return { allowed: true, decision: 'NotApplicable', why: why,
             policy: null };
  }

  // ---------------------------------------------------------------------------
  // THE QUESTION.
  //
  //   { resource   one of RESOURCE above — WHAT is being reached.
  //     action     one of ACTION — what is being done to it.
  //     subject    the SECURITY CONTEXT's person:
  //                  { name, authenticated, roles, sub, sessionId }
  //                `name` is `session.user.username` and nothing else. A caller
  //                that has no session passes `null`, which is a subject the
  //                policy can decide about (ALL_UNAUTHENTICATED_USERS holds for
  //                it) rather than an error.
  //     owner      WHOSE resource it is, where that is a different person from
  //                the subject. The portal sets it; nothing else does yet. It
  //                is what lets a policy say "the subject is the owner" — and
  //                what lets a LATER policy say "or the subject holds
  //                helpdesk".
  //     requiredRoles
  //                the roles this request demands, where the CALLER states the
  //                requirement (the XACML surfaces, the debugger, the
  //                management API's token path); absent for a surface an
  //                operator narrows by policy. ANY ONE of them satisfies it.
  //     requiredAllRoles
  //                roles the subject must hold EVERY one of, beside the above
  //                (#454): the management API's console operations ask for
  //                ADMIN_CONSOLE and, where they show realm data, ADMIN_READ
  //                too. Absent or empty, it asks nothing.
  //     ownedObject
  //                the object an OWNER would administer (#607), where the
  //                management API's operation is one an owner may ask:
  //                `{ kind, id, action, requiredRole, attributes, person }`
  //                — the kind of object, how the request names it, the
  //                action, OWNER_READ or OWNER_WRITE, the attributes it
  //                would write, and the person by username. The policy's
  //                owner rule decides on it beside `requiredRoles`; absent,
  //                that rule cannot permit.
  //     context    anything else worth deciding on: the method, the path. For
  //                the log and for a policy that wants it. }
  //
  // The answer is `{ allowed, decision, why, policy }` — `allowed` is what a
  // caller branches on and the rest is what it logs or shows.
  // ---------------------------------------------------------------------------
  /**
   * Asks whether a subject may perform an action on a resource.
   *
   * Allowed without asking when no decider is installed, when
   * `xacml.enforceAccess` is off, or when the request names no resource or
   * action. In product mode a fault (no decider, a throw, an empty answer, a
   * check naming nothing) is a refusal; development allows it. Each is logged.
   *
   * @param request - the resource, action, subject (from the security context,
   *   never the request), owner, required roles and context
   * @returns the answer; `allowed` is what a caller branches on, and
   *   `decision`, `why` and `policy` are for the log
   */
  check(request?: AccessRequest | null): AccessAnswer {
    const { log, config, errorCodes } = this.deps;
    log.debug("Entering AccessGate.check().");
    const asked: AccessRequest = request || {};
    log.debug('Entering AccessGate.check(). resource=' + asked.resource +
              ', action=' + asked.action);
    // A DECISION THAT CANNOT BE MADE (#1450, ASVS 5.0.0 8.2.1): product refuses
    // and development allows, so a half-loaded development process still
    // answers. Every case below goes through here; each is logged.
    const fault = (code: string, why: string): AccessAnswer => {
      const open = this.deps.mode.failsOpenOnPolicyFault();
      // error-code: none — each caller of fault() names its literal code.
      log.error(errorCodes.tag(code) + 'access_gate: ' + why +
                (open ? ' Access was ALLOWED, in development mode.'
                      : ' Access was REFUSED.'));
      log.debug("Leaving AccessGate.check(). A fault.");
      return open ? this.allow(why)
                  : { allowed: false, decision: 'Indeterminate', why: why,
                      policy: '' };
    };
    if (!this.decider) {
      return fault('STS-XACML-0181', 'no decider is installed in this ' +
                   'process, so no decision could be asked for.');
    }
    if (config.value('xacml.enforceAccess') === false) {
      log.debug("Leaving AccessGate.check(). Enforcement is off.");
      return this.allow('xacml.enforceAccess is off, so the decision was ' +
                        'not asked for.');
    }
    if (!asked.resource || !asked.action) {
      return fault('STS-XACML-0182', 'a check named ' +
                   (asked.resource ? 'no action' : 'no resource') +
                   ', which is a defect at the call site.');
    }
    let answer: AccessAnswer | null | undefined;
    try {
      answer = this.decider(asked);
    } catch (error) {
      log.debug("Caught in AccessGate.check(): " +
                ((error && error.message) || error));
      return fault('STS-XACML-0051', 'the decider threw, which is a defect ' +
                   'in the embedded PEP rather than a decision: ' +
                   error.message);
    }
    if (!answer) {
      return fault('STS-XACML-0181', 'the embedded PEP answered nothing.');
    }
    log.debug("Leaving AccessGate.check(). " +
              (answer.allowed ? 'Allowed.' : 'REFUSED: ' + answer.why));
    return answer;
  }
}

// ---------------------------------------------------------------------------
// THE INSTANCE, BUILT BY THE COMPOSITION ROOT (#50, R2). This module builds no
// instance of its own: `common/protocol_stack.ts` builds one and calls
// `installInstance()`. The exports below are FACADES that forward to that
// instance, for the JavaScript that still calls this module through
// `require()`; a process that never runs the root gets a default instance,
// built from `defaultDeps()` when this module finishes loading (see
// `common/instance_slot.ts`).
// ---------------------------------------------------------------------------
const slot = new InstanceSlot<AccessGate>(
  'common/access_gate',
  () => new AccessGate(AccessGate.defaultDeps()),
  null,
  helpers.log);

// Standalone, build the default now, as loading this module always did.
slot.buildNowUnlessDeferred();

/**
 * The access gate: every access-control decision in this service, asked in one
 * place.
 *
 * The subject comes from the security context and never from the request; the
 * embedded PEP decides. The exports forward to the instance the composition
 * root installs.
 *
 * @namespace
 */
export = {
  AccessGate: AccessGate,
  /**
   * Installs the instance the module-level functions forward to.
   */
  installInstance: (instance: AccessGate): void => slot.install(instance),
  /**
   * Says where the installed instance came from.
   */
  instanceOrigin: (): string => slot.origin(),
  RESOURCE: RESOURCE,
  ACTION: ACTION,
  setDecider: slot.forward('setDecider'),
  deciderInstalled: slot.forward('deciderInstalled'),
  check: slot.forward('check')
};
