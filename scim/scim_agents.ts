// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: scim_agents.ts
//
// ===========================================================================
// THE SCIM AGENT RESOURCE (#3028): `/scim/v2/Agents`, over the register.
//
// AN AGENT IS NOT A USER, so it is not mapped onto a directory entry the way
// `scim_map.ts` maps a person. The register (`common/agents.ts`) keeps it,
// and this file is a door onto the register's ACTS: every write here is an
// `agents.act()` that `/admin-api/agents` also makes, so its refusals, its
// cascade to credentials, delegations and sessions, its signals and its
// audit rows are those. Nothing here writes an agent's entry.
//
// WHO MAY IS THE EMBEDDED PDP'S DECISION, by the rules of the realm's access
// policy that `/admin-api/agents` is decided by
// (`common/agent_administration.ts`). This file states who asks, read NOW and
// never from the body. The register asks again about what the write changes.
// With the built-in policy those who may are:
//   * an administrator: a person on the realm's roster with write, or an
//     application that is a member of ADMIN_WRITE;
//   * a steward: a person who owns or operates the agent named, directly or
//     through a group. Never for a create, which names no agent;
//   * nobody else. `scim:write` admits a caller to SCIM and says nothing
//     about the register, so holding it alone is refused, STS-AGENT-0670.
// A read needs ADMIN_READ or ADMIN_WRITE, or that relationship for the one
// agent asked about; a list is never a steward's (STS-AGENT-0671).
// What an administrator takes out of the policy's `ownerAgentActions` an owner
// cannot do here either.
// An AGENT is refused by the register itself (STS-AGENT-0004), the agent a
// delegated token acts for included, so it changes neither itself nor its
// own owner and sponsor whatever role its client holds.
//
// `active` IS THE LIFECYCLE SEEN FROM OUTSIDE: true while the agent is active
// or restricted. Only a CHANGE of it moves the lifecycle, so a client that
// writes back what it read never lifts a restriction, and a PATCH of a name
// never undoes a suspension made while the client was thinking: the PATCH is
// compared with what it was applied to.
//
// A PUT THAT LEAVES OUT A MEMBER OF THIS SERVICE'S OWN EXTENSION LEAVES IT AS
// IT IS. A client that knows only the Agent schema would otherwise lift an
// expiry, or drop the sponsor, by updating a name.
//
// OFF BY DEFAULT (`scim.agents`, per realm): 501, and the discovery documents
// do not list it. The names are those of an expired individual Internet-Draft
// (`models/scim/scim.tsp` says which) and no conformance is claimed.
//
// It registers nothing and is built by `scim.ts`, which owns the routes.
// ===========================================================================

import helpers = require('../common/helpers');
import config = require('../common/config');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import realms = require('../common/realms');
import roles = require('../common/roles');
import accessGate = require('../common/access_gate');
import adminRbac = require('../admin-ui/admin_rbac');
import directory = require('../ldap/ldap_server');
import ProtectedFields = require('../common/protected_fields');
import HttpStatus = require('../common/http_status');
import cellPeople = require('../common/cell_people');
import scimMap = require('./scim_map');
import Governance = require('./scim_agent_governance');

type Json = any;

interface ScimAgentsDeps {
  SCIMMY: Json;
  log: typeof helpers.log;
  config: { value(key: string): Json };
  errorCodes: typeof errorCodes;
  audit: { audit(row: Json): Json };
  accessGate: typeof accessGate;
  directory: { dnForResourceId(id: string): string;
               resourceIdOfDn(dn: string): string;
               normalizeDn(dn: string): string;
               readPerson(dn: string): Json;
               readGroupEntry(dn: string): Json };
  // Asked for inside a request and not at this module's load.
  loadAgents(): Json;
  administration(): Json;
}

const TYPE = 'Agent';
const ENDPOINT = '/Agents';
const SCHEMA: string = scimMap.SCHEMAS.filter(function (one: Json) {
  return one.name === TYPE;
})[0].id;
const EXTENSION: string = scimMap.SCHEMAS.filter(function (one: Json) {
  return one.name === 'IyaStsAgent';
})[0].id;

const GOVERNANCE = Governance.SCHEMA;

// The reason a DELETE records. With the governance extension a terminated
// agent is shown as archived, and a deleted resource is still not found (RFC
// 7644 section 3.6).
const DELETED = 'Deleted over SCIM.';

// The register's refusals about WHO asked, audited as `/admin-api` does.
const NOT_THIS_ACTOR = Object.freeze(['STS-AGENT-0004', 'STS-AGENT-0064',
  'STS-AGENT-0071', 'STS-AGENT-0370', 'STS-AGENT-0371', 'STS-AGENT-0518',
  'STS-AGENT-0519', 'STS-AGENT-0875']);

// The register could not answer.
const FAULTS = Object.freeze(['STS-AGENT-0006', 'STS-AGENT-0350',
  'STS-AGENT-0373', 'STS-AGENT-0519']);

// The role a Security Administrator holds (#645), as `scim.ts` names it.
const SECURITY_ROLE = 'SECURITY_ADMIN';

// The lifecycles `active` is true in.
const ON = Object.freeze(['active', 'restricted']);

/**
 * The SCIM Agent resource, over the acts of the agent register.
 */
class ScimAgents {
  /** The Agent schema's URN. */
  static readonly SCHEMA = SCHEMA;

  /** This service's extension of it. */
  static readonly EXTENSION = EXTENSION;

  /** The governance draft's extension. */
  static readonly GOVERNANCE = GOVERNANCE;

  // What a PATCH was applied to, by the scimmy resource that read it.
  private readonly read = new WeakMap<object, Json>();
  private resourceClass: Json = null;

  /**
   * @param deps - scimmy, the logger, settings, error codes, the audit log,
   *   the directory, the access gate and a loader of the register
   */
  constructor(private readonly deps: ScimAgentsDeps) {
    deps.log.debug("Entering ScimAgents.constructor().");
    deps.log.debug("Leaving ScimAgents.constructor().");
  }

  /**
   * The dependencies this module uses outside a test.
   *
   * @param SCIMMY - the scimmy instance `scim.ts` declares its resources on
   * @returns the dependencies
   */
  static defaultDeps(SCIMMY: Json): ScimAgentsDeps {
    helpers.log.debug("Entering ScimAgents.defaultDeps().");
    helpers.log.debug("Leaving ScimAgents.defaultDeps().");
    return {
      SCIMMY: SCIMMY,
      log: helpers.log,
      config: config,
      errorCodes: errorCodes,
      audit: audit,
      accessGate: accessGate,
      directory: directory as Json,
      loadAgents: function (): Json {
        return require('../common/agents');
      },
      administration: function (): Json {
        return require('../common/agent_administration');
      }
    };
  }

  /**
   * Whether this realm offers the resource (`scim.agents`).
   *
   * @returns true when it does
   */
  enabled(): boolean {
    const { log, config: settings } = this.deps;
    log.debug("Entering ScimAgents.enabled().");
    const on = settings.value('scim.agents') === true;
    log.debug("Leaving ScimAgents.enabled(). " + on);
    return on;
  }

  /**
   * Whether this realm offers the governance extension
   * (`scim.agentGovernance`).
   *
   * @returns true when it does
   */
  governed(): boolean {
    const { log, config: settings } = this.deps;
    log.debug("Entering ScimAgents.governed().");
    const on = this.enabled() &&
      settings.value('scim.agentGovernance') === true;
    log.debug("Leaving ScimAgents.governed(). " + on);
    return on;
  }

  // A SCIM error carrying its code, which is recorded and never sent.
  private refusal(code: string, status: number, scimType: string | null,
      sentence: string): Json {
    const { log, SCIMMY, errorCodes: codes } = this.deps;
    log.debug("Entering ScimAgents.refusal(). " + code);
    log.debug("Leaving ScimAgents.refusal().");
    // error-code: none — the caller's code
    return codes.mark(new SCIMMY.Types.Error(status, scimType, sentence),
      code);
  }

  // Throws 501 where the realm does not offer the resource.
  private offered(): void {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.offered().");
    if (!this.enabled()) {
      log.debug("Leaving ScimAgents.offered(). Off.");
      throw this.refusal('STS-AGENT-0672', HttpStatus.NOT_IMPLEMENTED, null,
        'This realm does not offer the Agent resource (scim.agents).');
    }
    log.debug("Leaving ScimAgents.offered().");
  }

  // -------------------------------------------------------------------------
  // WHO IS ASKING.
  // -------------------------------------------------------------------------

  // Whether the caller administers the realm's register now. The write half
  // is `scim.ts`'s own question, `writePrincipal()`, asked of the principal
  // it put around this request.
  private administers(req: Json, write: boolean): boolean {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.administers(). write=" + write);
    const decision = (req && req.scimAuth) || null;
    if (!decision || decision.anonymous || !decision.principal) {
      log.debug("Leaving ScimAgents.administers(). Nobody.");
      return false;
    }
    let yes = false;
    try {
      const principal = ProtectedFields.principal();
      yes = !!principal && principal.holdsAdminWrite() === true;
      if (!yes && !write && decision.isClient) {
        yes = roles.rolesOf({ kind: 'application', authenticated: true,
          name: String(decision.principal) }).indexOf('ADMIN_READ') >= 0;
      } else if (!yes && !write) {
        const held = adminRbac.rolesOf(String(decision.principal),
          realms.currentId());
        yes = !!held && held.read === true && held.open !== true;
      }
    } catch (e) {
      // A roster that cannot be read holds nobody.
      log.debug("Caught in ScimAgents.administers(): " +
                ((e && e.message) || e));
      yes = false;
    }
    log.debug("Leaving ScimAgents.administers(). " + yes);
    return yes;
  }

  // Whether the caller holds SECURITY_ADMIN now, as `Scim.securityRefusal()`
  // asks it: an application that is a member of the role, or a person on the
  // realm's roster with it. It is the standing a Security Administrator's act
  // on an agent needs, which only `onwardOnly` reaches over SCIM (#3676);
  // `scim:write` alone is never it.
  private securityAdministers(req: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.securityAdministers().");
    const decision = (req && req.scimAuth) || null;
    if (!decision || decision.anonymous || !decision.principal) {
      log.debug("Leaving ScimAgents.securityAdministers(). Nobody.");
      return false;
    }
    let yes = false;
    try {
      const name = String(decision.principal);
      yes = decision.isClient
        ? roles.rolesOf({ kind: 'application', name: name,
          authenticated: true }).indexOf(SECURITY_ROLE) >= 0
        : adminRbac.holdsSecurity(name, realms.currentId()) === true;
    } catch (e) {
      // A roster that cannot be read holds nobody.
      log.debug("Caught in ScimAgents.securityAdministers(): " +
                ((e && e.message) || e));
      yes = false;
    }
    log.debug("Leaving ScimAgents.securityAdministers(). " + yes);
    return yes;
  }

  // Who asks, as the policy's rules about agents are told it. The scope SCIM
  // admitted the request with stands for `owner:read` and `owner:write`.
  private callerFor(req: Json): Json {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.callerFor().");
    const decision = (req && req.scimAuth) || {};
    const name = decision.anonymous ? '' : String(decision.principal || '');
    const administration = this.deps.administration();
    const standing = (this.administers(req, true) ? ['administrator'] : [])
      .concat(this.securityAdministers(req) ? ['security-administrator'] :
        [])
      .concat(name && !decision.isClient ? ['owner', 'owner-read'] : []);
    const caller = administration.describe({ name: name,
      kind: decision.isClient ? 'application' : 'person',
      sub: String(decision.sub || ''),
      // SCIM verifies a credential in the realm it answers in.
      realm: require('../common/realms').currentId(),
      // A credential other than a token names its client as the principal.
      clientId: String(decision.clientId || '') ||
        (decision.isClient ? name : ''),
      parties: this.deps.loadAgents().Agents.partiesOf(decision.claims),
      delegated: administration.AgentAdministration
        .delegated(decision.claims),
      standing: standing.length ? standing : ['none'], door: 'scim' });
    log.debug("Leaving ScimAgents.callerFor(). " + caller.kind);
    return caller;
  }

  // The policy's refusal of one act on one agent, or null for a Permit.
  // `code` and `sentence` are for a caller who is nothing to the agent.
  private barred(caller: Json, action: string, id: string, code: string,
      sentence: string): Json {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.barred(). " + action);
    const administration = this.deps.administration();
    const held = administration.objectFacts(caller, 'agent', id);
    const refused = administration.decide({ kind: 'agent', id: id,
      act: action, caller: caller, relations: held.relations,
      state: held.state, codes: { 'needs-write': [code, sentence] } });
    log.debug("Leaving ScimAgents.barred(). " + !!refused);
    return refused;
  }

  // Whether a console reader may read the register: the question
  // `/admin-api` asks of a read. Nothing but a Permit permits.
  private readerMay(req: Json): boolean {
    const { log, accessGate: gate } = this.deps;
    log.debug("Entering ScimAgents.readerMay().");
    const decision = (req && req.scimAuth) || {};
    const name = decision.anonymous ? '' : String(decision.principal || '');
    const answer = gate.check({
      resource: gate.RESOURCE.MANAGEMENT_API, action: gate.ACTION.READ,
      requiredRoles: ['ADMIN_READ'], requiredAllRoles: [],
      subject: { name: name, authenticated: !!name, effective: true,
        kind: decision.isClient ? 'application' : 'user',
        roles: this.administers(req, false) ? ['ADMIN_READ'] : [],
        sessionId: null },
      context: { method: req && req.method,
        path: req && (req.originalUrl || req.url) }
    });
    const yes = answer.allowed === true && answer.decision === 'Permit';
    log.debug("Leaving ScimAgents.readerMay(). " + yes);
    return yes;
  }

  /**
   * Whether this caller may list agents: an administrator or a reader, and
   * never a steward. The search across every resource type leaves agents out
   * for anybody else.
   *
   * @param req - the request
   * @returns true when it may
   */
  mayList(req: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.mayList().");
    const yes = this.enabled() && this.readerMay(req);
    log.debug("Leaving ScimAgents.mayList(). " + yes);
    return yes;
  }

  /**
   * Whether a request is a PATCH whose every operation names `onwardOnly` of
   * this service's extension and nothing else, by its path or by its value.
   * A body that cannot be read is not one.
   *
   * @param req - the request, its body the text app.js parsed it as
   * @returns true when it is
   */
  static onlyOnward(req: Json): boolean {
    helpers.log.debug("Entering ScimAgents.onlyOnward().");
    let yes = false;
    try {
      const method = String((req && req.method) || '').toUpperCase();
      yes = method === 'PATCH' && typeof req.body === 'string' &&
        ScimAgents.onwardMessage(JSON.parse(req.body));
    } catch (e) {
      // Not JSON: scimmy refuses it, and this is no reason to read.
      helpers.log.debug("Caught in ScimAgents.onlyOnward(): " +
        ((e && (e as Error).message) || e));
      yes = false;
    }
    helpers.log.debug("Leaving ScimAgents.onlyOnward(). " + yes);
    return yes;
  }

  /**
   * Whether a PatchOp message's every operation names `onwardOnly` of this
   * service's extension and nothing else, by its path or by its value.
   *
   * @param message - the PatchOp message
   * @returns true when it does
   */
  static onwardMessage(message: Json): boolean {
    helpers.log.debug("Entering ScimAgents.onwardMessage().");
    const ops = message && Array.isArray(message.Operations) ?
      message.Operations : [];
    const member = (EXTENSION + ':onwardOnly').toLowerCase();
    const plain = function (value: Json): boolean {
      return !!value && typeof value === 'object' && !Array.isArray(value) &&
        Object.keys(value).length > 0;
    };
    const own = function (value: Json): boolean {
      return plain(value) &&
        Object.keys(value).every(function (key: string): boolean {
          const at = key.toLowerCase();
          if (at === member) {
            return true;
          }
          const inner = value[key];
          return at === EXTENSION.toLowerCase() && plain(inner) &&
            Object.keys(inner).every(function (name: string): boolean {
              return name.toLowerCase() === 'onwardonly';
            });
        });
    };
    const yes = ops.length > 0 && ops.every(function (op: Json): boolean {
      const path = String((op && op.path) || '');
      return path ? path.toLowerCase() === member : own(op && op.value);
    });
    helpers.log.debug("Leaving ScimAgents.onwardMessage(). " + yes);
    return yes;
  }

  // Throws unless the caller may read: one agent, or (no id) the list.
  private readable(req: Json, id: string): void {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.readable().");
    if (!this.readerMay(req)) {
      const sentence = 'Reading agents needs ADMIN_READ, or the ownership ' +
        'of the one agent asked for.';
      // The read a PATCH makes first is asked as the act the PATCH is when
      // it says nothing but `onwardOnly` (#3676), so a Security
      // Administrator does here what they do on /admin-api. What it writes
      // is asked again, as its own act, by `ingress()`.
      const action = id && ScimAgents.onlyOnward(req) ? 'setOnwardOnly' :
        'read';
      const barred = this.barred(this.callerFor(req), action, id,
        'STS-AGENT-0671', sentence);
      if (barred) {
        log.debug("Leaving ScimAgents.readable(). Refused.");
        // error-code: none — the policy's, 0671 for a stranger
        throw this.refusal(this.deps.errorCodes.codeOf(barred) ||
          'STS-AGENT-0671', HttpStatus.FORBIDDEN, null, sentence);
      }
    }
    log.debug("Leaving ScimAgents.readable().");
  }

  /**
   * Asks whether this caller may, before anything the request names is
   * looked up.
   *
   * @param req - the request, whose `scimAuth` is the caller
   * @param action - the act
   * @param id - the agent it names, or empty for a create
   * @returns the caller, for the register, which asks about the change
   */
  private actorFor(req: Json, action: string, id: string): Json {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.actorFor(). " + action);
    const caller = this.callerFor(req);
    const barred = this.barred(caller, action, id, 'STS-AGENT-0670',
      'Changing an agent needs ADMIN_WRITE, or the ownership of that ' +
      'agent.');
    if (barred) {
      const code = String(this.deps.errorCodes.codeOf(barred) ||
        'STS-AGENT-0670');
      const sentence = String(barred.errors[0]);
      this.note(caller.name, action, code, sentence, id);
      log.debug("Leaving ScimAgents.actorFor(). Refused.");
      // error-code: none — the policy's, 0670 for a stranger
      throw this.refusal(code, FAULTS.indexOf(code) >= 0
        ? HttpStatus.INTERNAL_SERVER_ERROR : HttpStatus.FORBIDDEN, null,
      sentence);
    }
    log.debug("Leaving ScimAgents.actorFor(). " + caller.kind);
    return caller;
  }

  // One audit row for a refusal about who asked. Losing it does not change
  // the answer.
  private note(actor: string, action: string, code: string,
      summary: string, id: string): void {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.note(). " + code);
    try {
      this.deps.audit.audit({
        action: 'agent.administration.refused',
        actor: actor.slice(0, 256),
        // error-code: none — the refusal's own code, handed in
        errorCode: code,
        outcome: 'refused',
        protocol: 'SCIM',
        channel: 'https',
        target: action,
        summary: summary,
        detail: id ? { agent: id.slice(0, 128) } : undefined
      });
    } catch (e) {
      log.debug("Caught in ScimAgents.note(): " + ((e && e.message) || e));
    }
    log.debug("Leaving ScimAgents.note().");
  }

  // -------------------------------------------------------------------------
  // THE REGISTER'S ACTS.
  // -------------------------------------------------------------------------

  // One act. Its refusal becomes a SCIM error under the register's own code.
  private act(req: Json, action: string, id: string, body: Json,
      stored: boolean = false): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering ScimAgents.act(). " + action);
    const actor = this.actorFor(req, action, id);
    const answer = this.deps.loadAgents().act(action,
      id ? Object.assign({ id: id }, body) : body, actor);
    if (answer && answer.ok === true) {
      log.debug("Leaving ScimAgents.act().");
      return answer.agent;
    }
    const code = codes.codeOf(answer) || 'STS-AGENT-0003';
    const sentence = String((answer && answer.errors && answer.errors[0]) ||
      'The agent was not changed.');
    if (NOT_THIS_ACTOR.indexOf(code) >= 0) {
      this.note(actor.name, action, code, sentence, id);
    }
    log.debug("Leaving ScimAgents.act(). Refused.");
    throw this.actRefusal(code, sentence + (stored ?
      ' The other changes in this request were stored.' : ''));
  }

  // The SCIM error for a refusal of the register.
  private actRefusal(code: string, sentence: string): Json {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.actRefusal(). " + code);
    let status: number = HttpStatus.BAD_REQUEST;
    let scimType: string | null = 'invalidValue';
    if (FAULTS.indexOf(code) >= 0) {
      // RFC 7644 section 3.12 lists no 503.
      status = HttpStatus.INTERNAL_SERVER_ERROR;
      scimType = null;
    } else if (NOT_THIS_ACTOR.indexOf(code) >= 0) {
      status = HttpStatus.FORBIDDEN;
      scimType = null;
    } else if (code === 'STS-AGENT-0005') {
      status = HttpStatus.NOT_FOUND;
      scimType = null;
    } else if (['STS-AGENT-0003', 'STS-AGENT-0008', 'STS-AGENT-0700']
      .indexOf(code) >= 0) {
      scimType = 'mutability';
    }
    log.debug("Leaving ScimAgents.actRefusal(). " + status);
    return this.refusal(code, status, scimType, sentence);
  }

  // Whether SCIM answers 404 for an agent: a terminated one, except where it
  // is shown as archived.
  private gone(view: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.gone().");
    const reason = (view.lifecycleChange || {}).reason;
    const yes = view.lifecycle === 'terminated' &&
      (!this.governed() || reason === DELETED);
    log.debug("Leaving ScimAgents.gone(). " + yes);
    return yes;
  }

  // One agent as the register sees it now. A deleted resource is not found
  // (RFC 7644 section 3.6).
  private one(id: string): Json {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.one().");
    const found = this.deps.loadAgents().list({ agent: id });
    if (!id || !found || found.kind !== 'one' || this.gone(found.agent)) {
      log.debug("Leaving ScimAgents.one(). None.");
      throw this.refusal('STS-AGENT-0005', HttpStatus.NOT_FOUND, null,
        'There is no such Agent.');
    }
    log.debug("Leaving ScimAgents.one().");
    return found.agent;
  }

  // -------------------------------------------------------------------------
  // THE TWO SHAPES.
  // -------------------------------------------------------------------------

  /**
   * One agent as a SCIM resource. The extension's members are in the
   * namespaced form scimmy's filter matcher reads.
   *
   * @param view - the register's view
   * @param base - the base of the locations, `…/scim/v2`
   * @returns the resource
   */
  resourceFor(view: Json, base: string): Json {
    const { log, directory: dir } = this.deps;
    log.debug("Entering ScimAgents.resourceFor().");
    const ownerId = dir.resourceIdOfDn(String(view.owner || ''));
    const owner: Json = { value: ownerId };
    if (dir.readPerson(String(view.owner || ''))) {
      owner.$ref = base + '/Users/' + encodeURIComponent(ownerId);
    } else if (dir.readGroupEntry(String(view.owner || ''))) {
      owner.$ref = base + '/Groups/' + encodeURIComponent(ownerId);
    }
    const out: Json = {
      schemas: [SCHEMA, EXTENSION],
      id: view.id,
      active: ON.indexOf(String(view.effectiveLifecycle)) >= 0,
      // REQUIRED by the schema, and the register does not require one.
      displayName: view.displayName || view.id,
      agentUserName: view.id,
      owners: [owner],
      meta: {
        resourceType: TYPE,
        created: scimMap.isoFromGeneralizedTime(view.createdAt),
        location: base + ENDPOINT + '/' + encodeURIComponent(view.id)
      }
    };
    if (view.description) {
      out.description = view.description;
    }
    const own: Json = {
      sponsor: view.sponsor ? dir.resourceIdOfDn(view.sponsor) : undefined,
      operators: (view.operators || []).map(function (dn: string): string {
        return dir.resourceIdOfDn(dn);
      }),
      purpose: view.purpose || undefined,
      expiresAt: view.expiresAt || undefined,
      capabilities: (view.capabilities || []).slice(),
      onwardOnly: view.onwardOnly === true,
      lifecycleState: view.effectiveLifecycle || undefined
    };
    Object.keys(own).forEach(function (name: string): void {
      const value = own[name];
      if (value !== undefined && !(Array.isArray(value) && !value.length)) {
        out[EXTENSION + ':' + name] = value;
      }
    });
    if (this.governed()) {
      const change = view.lifecycleChange || {};
      out.schemas.push(GOVERNANCE);
      out[GOVERNANCE + ':lifecycleState'] = Object.assign(
        this.saidOf(view), { transitionedAt: change.at || undefined,
          transitionedBy: this.actorId(change.actor) });
      ([['autonomyLevel', view.autonomyLevel], ['validFrom', view.validFrom],
        ['validTo', view.expiresAt]]).forEach(function (one): void {
        if (one[1]) {
          out[GOVERNANCE + ':' + one[0]] = one[1];
        }
      });
    }
    log.debug("Leaving ScimAgents.resourceFor().");
    return out;
  }

  // The lifecycle in the draft's words, with no empty reason.
  private saidOf(view: Json): Json {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.saidOf().");
    const said = Governance.said(String(view.effectiveLifecycle),
      (view.lifecycleChange || {}).reason);
    log.debug("Leaving ScimAgents.saidOf().");
    return { state: said.state, reason: said.reason || undefined };
  }

  // Who made a change: the id of the person, or the name that was recorded.
  private actorId(name: unknown): string | undefined {
    const { log, directory: dir } = this.deps;
    log.debug("Entering ScimAgents.actorId().");
    const found = name ? this.deps.loadAgents().principal(String(name))
      : { kind: 'none', dn: '' };
    log.debug("Leaving ScimAgents.actorId(). " + found.kind);
    return found.kind === 'person' ? dir.resourceIdOfDn(found.dn)
      : String(name || '') || undefined;
  }

  // The governance extension of a write, as plain values. Refused where the
  // realm does not offer it: a state somebody asked for is not dropped in
  // silence.
  private governanceOf(data: Json): Json {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.governanceOf().");
    const own = JSON.parse(JSON.stringify(data[GOVERNANCE] || {}));
    if (Object.keys(own).length && !this.governed()) {
      log.debug("Leaving ScimAgents.governanceOf(). Off.");
      throw this.refusal('STS-AGENT-0739', HttpStatus.BAD_REQUEST,
        'invalidValue', 'This realm does not offer the governance extension ' +
        'of the Agent resource (scim.agentGovernance).');
    }
    log.debug("Leaving ScimAgents.governanceOf().");
    return own;
  }

  // The act a write asks for by the draft's state, or by `active` where the
  // state is not changed. `before` is what the write is compared with and
  // `view` the agent now; neither for a create.
  private actFor(data: Json, before: Json, view: Json, create: boolean):
      { action: string; reason: string } {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.actFor().");
    const held = this.saidOf(before);
    const wrote = this.governanceOf(data).lifecycleState || {};
    const asked = { state: String(wrote.state || held.state),
      reason: wrote.state || wrote.reason ? String(wrote.reason || '')
        : String(held.reason || '') };
    const wasActive = ON.indexOf(String(before.effectiveLifecycle)) >= 0;
    const turned = data.active !== undefined && data.active !== wasActive;
    const agents = this.deps.loadAgents();
    const stored = create ? null : agents.one(String(view.id));
    const got = Governance.act(asked,
      { state: held.state, reason: String(held.reason || '') },
      { stored: String(view.lifecycle),
        effective: String(view.effectiveLifecycle) },
      !!stored && agents.Agents.wasRestricted(stored.lifecycleChange));
    const moved = asked.state !== held.state;
    let refused = got.refused;
    if ((create ? !!wrote.state && data.active !== undefined
      : moved && turned) && data.active !== (asked.state === 'active')) {
      refused = 'active and lifecycleState.state contradict each other.';
    } else if (create && got.action && got.action !== 'activate') {
      refused = 'An agent is created established or active.';
    }
    if (refused) {
      log.debug("Leaving ScimAgents.actFor(). Refused.");
      throw this.refusal('STS-AGENT-0738', HttpStatus.BAD_REQUEST,
        'invalidValue', refused);
    }
    const action = !moved && turned ? this.moveFor(data.active === true, view)
      : got.action;
    log.debug("Leaving ScimAgents.actFor(). " + (action || 'None.'));
    return { action: action, reason: moved || !turned ? got.reason : '' };
  }

  // The distinguished name a member names, exactly. An id is an entry's; a
  // DN is that DN. A bare name is refused, and so is a DN the register would
  // resolve to some other entry.
  private dnOf(value: unknown, member: string): string {
    const { log, directory: dir } = this.deps;
    log.debug("Entering ScimAgents.dnOf(). " + member);
    const dn = String(dir.dnForResourceId(String(value || ''))).trim();
    const named = dn.indexOf('=') > 0 && dn.indexOf(',') > 0;
    const found = named ? this.deps.loadAgents().principal(dn)
      : { kind: 'none', dn: '' };
    const same = !!found.dn &&
      dir.normalizeDn(found.dn) === dir.normalizeDn(dn);
    // An agent is the register's to refuse, under its own code.
    if (!same && found.kind !== 'agent') {
      log.debug("Leaving ScimAgents.dnOf(). Nobody.");
      throw this.refusal('STS-AGENT-0673', HttpStatus.BAD_REQUEST,
        'invalidValue', member + ' must be the id of a User or a Group, or ' +
        'the distinguished name of a person, a group or an application here.');
    }
    log.debug("Leaving ScimAgents.dnOf().");
    return dn;
  }

  // The one owner a resource names.
  private ownerOf(data: Json): string {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.ownerOf().");
    const owners = Array.isArray(data.owners) ? data.owners : [];
    if (owners.length !== 1) {
      log.debug("Leaving ScimAgents.ownerOf(). Not one.");
      throw this.refusal('STS-AGENT-0673', HttpStatus.BAD_REQUEST,
        'invalidValue', 'owners must hold exactly one value: an agent has ' +
        'one owner. Give a group to share it.');
    }
    log.debug("Leaving ScimAgents.ownerOf().");
    return String((owners[0] && owners[0].value) || '');
  }

  // An instant as the register takes it, or as it was sent when it is none.
  private static instant(value: unknown): string {
    helpers.log.debug("Entering ScimAgents.instant().");
    const at = value ? new Date(value as string) : null;
    helpers.log.debug("Leaving ScimAgents.instant().");
    return !at ? '' : (isFinite(at.getTime()) ? at.toISOString()
      : String(value));
  }

  /**
   * What a write changes, as the body of the register's `update`: a member
   * is there only where it differs from what the agent holds.
   *
   * @param data - the resource written, coerced by the schema
   * @param before - the register's view it is compared with, or null for a
   *   create
   * @param patched - whether it is a PATCH's result, where an absent
   *   extension member was removed; on a PUT it was only not said
   * @returns the body, empty when nothing changed
   */
  changes(data: Json, before: Json, patched: boolean): Json {
    const { log, directory: dir } = this.deps;
    log.debug("Entering ScimAgents.changes().");
    const held: Json = before || {};
    const own: Json = data[EXTENSION] || {};
    const out: Json = {};
    const idOf = function (dn: unknown): string {
      return dn ? dir.resourceIdOfDn(String(dn)) : '';
    };
    const shown = held.displayName || held.id || '';
    if (String(data.displayName || '') !== shown) {
      out.displayName = String(data.displayName || '');
    }
    if (String(data.description || '') !== String(held.description || '')) {
      out.description = String(data.description || '');
    }
    const owner = this.ownerOf(data);
    if (!before || owner !== idOf(held.owner)) {
      out.owner = this.dnOf(owner, 'owners.value');
    }
    // Whether the resource says anything about an extension member.
    const said = function (name: string): boolean {
      return patched || own[name] !== undefined;
    };
    if (said('sponsor') && String(own.sponsor || '') !== idOf(held.sponsor)) {
      out.sponsor = own.sponsor ? this.dnOf(own.sponsor, 'sponsor') : '';
    }
    if (said('operators')) {
      const asked = [].concat(own.operators || []).map(String);
      const now = (held.operators || []).map(idOf);
      if (asked.join('\n') !== now.join('\n')) {
        out.operators = asked.map((one: string): string => {
          return this.dnOf(one, 'operators');
        });
      }
    }
    if (said('capabilities')) {
      const asked = [].concat(own.capabilities || []).map(String);
      if (asked.join('\n') !== (held.capabilities || []).join('\n')) {
        out.capabilities = asked;
      }
    }
    if (said('purpose') &&
        String(own.purpose || '') !== String(held.purpose || '')) {
      out.purpose = String(own.purpose || '');
    }
    if (said('expiresAt') && ScimAgents.instant(own.expiresAt) !==
        ScimAgents.instant(held.expiresAt)) {
      out.expiresAt = ScimAgents.instant(own.expiresAt);
    }
    const wrote = this.governanceOf(data);
    if (this.governed()) {
      ([['validFrom', 'validFrom'], ['validTo', 'expiresAt']])
        .forEach((one: string[]): void => {
          const asked = ScimAgents.instant(wrote[one[0]]);
          if ((patched || wrote[one[0]] !== undefined) &&
              asked !== ScimAgents.instant(held[one[1]])) {
            if (out[one[1]] !== undefined && out[one[1]] !== asked) {
              throw this.refusal('STS-AGENT-0738', HttpStatus.BAD_REQUEST,
                'invalidValue', 'validTo and expiresAt are one value here, ' +
                'and the two contradict each other.');
            }
            out[one[1]] = asked;
          }
        });
      if ((patched || wrote.autonomyLevel !== undefined) &&
          String(wrote.autonomyLevel || '') !==
          String(held.autonomyLevel || '')) {
        out.autonomyLevel = String(wrote.autonomyLevel || '');
      }
    }
    log.debug("Leaving ScimAgents.changes(). " +
              Object.keys(out).join(', '));
    return out;
  }

  /**
   * What a write says of `onwardOnly` where it differs from what the agent
   * holds, or null (#3676). A PUT that leaves it out leaves it as it is; a
   * PATCH that removes it takes the mark off. It is not the register's
   * `update`, so `changes()` leaves it out: it is a Security
   * Administrator's act of its own.
   *
   * @param data - the resource written, coerced by the schema
   * @param before - the register's view, or null for a create
   * @param patched - whether it is a PATCH's result
   * @returns true or false to set, or null for no change
   */
  onwardAsked(data: Json, before: Json, patched: boolean): boolean | null {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.onwardAsked().");
    const own: Json = (data && data[EXTENSION]) || {};
    if (!patched && own.onwardOnly === undefined) {
      log.debug("Leaving ScimAgents.onwardAsked(). Not said.");
      return null;
    }
    const asked = own.onwardOnly === true;
    const held = !!before && before.onwardOnly === true;
    log.debug("Leaving ScimAgents.onwardAsked(). " + asked);
    return asked === held ? null : asked;
  }

  // The lifecycle act a change of `active` asks for, or '' where the agent
  // already is that way.
  private moveFor(active: boolean, view: Json): string {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.moveFor(). " + active);
    const now = String(view.effectiveLifecycle);
    let action = '';
    if (active && now === 'pending') {
      action = 'activate';
    } else if (active && now === 'suspended') {
      action = 'resume';
    } else if (active && now === 'quarantined') {
      log.debug("Leaving ScimAgents.moveFor(). Quarantined.");
      throw this.refusal('STS-AGENT-0674', HttpStatus.BAD_REQUEST,
        'mutability', 'The agent is in quarantine. An administrator ' +
        'releases it before it is resumed.');
    } else if (active && ON.indexOf(now) < 0) {
      log.debug("Leaving ScimAgents.moveFor(). Ended.");
      throw this.refusal('STS-AGENT-0674', HttpStatus.BAD_REQUEST,
        'mutability', 'The agent is ' + now + ', and does not become ' +
        'active again.');
    } else if (!active && ON.indexOf(now) >= 0) {
      action = 'suspend';
    }
    log.debug("Leaving ScimAgents.moveFor(). " + (action || 'None.'));
    return action;
  }

  // -------------------------------------------------------------------------
  // THE THREE HANDLERS scimmy CALLS.
  // -------------------------------------------------------------------------

  // The id a filter names, where it is one `id eq` or `agentUserName eq`:
  // the question a client asks before a write, answered without the list.
  private static idAsked(filter: Json): string {
    helpers.log.debug("Entering ScimAgents.idAsked().");
    const term = Array.isArray(filter) && filter.length === 1 ? filter[0]
      : null;
    const keys = term && typeof term === 'object' ? Object.keys(term) : [];
    const asked = keys.length === 1 &&
      ['id', 'agentusername'].indexOf(keys[0].toLowerCase()) >= 0 ?
      term[keys[0]] : null;
    const yes = Array.isArray(asked) && asked.length === 2 &&
      String(asked[0]).toLowerCase() === 'eq' &&
      typeof asked[1] === 'string';
    helpers.log.debug("Leaving ScimAgents.idAsked(). " + yes);
    return yes ? asked[1].toLowerCase() : '';
  }

  private egress(resource: Json, ctx: Json, scim: Json): Json {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.egress(). id=" + (resource.id || ''));
    const req = (ctx || {}).req;
    this.offered();
    this.readable(req, String(resource.id || ''));
    const base = scim.base(req);
    if (resource.id) {
      const view = this.one(String(resource.id));
      this.read.set(resource, view);
      log.debug("Leaving ScimAgents.egress(). One.");
      return this.resourceFor(view, base);
    }
    const agents = this.deps.loadAgents();
    const wanted = ScimAgents.idAsked(resource.filter);
    let views: Json[] = [];
    if (wanted) {
      const found = agents.list({ agent: wanted });
      views = found && found.kind === 'one' ? [found.agent] : [];
    } else {
      views = agents.views();
    }
    const all = views.filter((view: Json): boolean => {
      return !this.gone(view);
    }).map((view: Json): Json => {
      return this.resourceFor(view, base);
    });
    log.debug("Leaving ScimAgents.egress(). " + all.length);
    return scim.applyFilter(resource.filter, all,
      this.resourceClass.schema.definition);
  }

  private ingress(resource: Json, data: Json, ctx: Json, scim: Json): Json {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.ingress(). id=" + (resource.id || ''));
    const req = (ctx || {}).req;
    this.offered();
    const base = scim.base(req);
    const id = String(resource.id || '');
    if (!id) {
      // WHO, before what the body names is looked up.
      this.actorFor(req, 'create', '');
      const first = { lifecycle: 'pending', effectiveLifecycle: 'pending' };
      const start = this.actFor(data, first, first, true);
      let made = this.act(req, 'create', '', this.changes(data, null, false));
      if (this.onwardAsked(data, null, false) === true) {
        // A new agent has no delegation, so this revokes nothing.
        made = this.act(req, 'setOnwardOnly', made.id, { onwardOnly: true },
          true);
      }
      if (start.action) {
        try {
          made = this.act(req, start.action, made.id,
            start.reason ? { reason: start.reason } : {});
        } catch (e) {
          // The agent IS registered. The answer is the resource as it
          // stands, `active` false, and the code is in the log.
          log.warn(errorCodes.tag(String(errorCodes.codeOf(e) ||
            'STS-AGENT-0003')) + 'scim: the agent ' + made.id +
            ' was registered and not activated: ' + ((e && e.message) || e));
        }
      }
      log.debug("Leaving ScimAgents.ingress(). Created.");
      return this.resourceFor(made, base);
    }
    // WHO, first. A Security Administrator who is not an administrator is
    // asked for the one act of theirs this resource reaches (#3676); any
    // other change they write is asked again, as the act it is, below.
    this.actorFor(req, !this.administers(req, true) &&
      this.securityAdministers(req) ? 'setOnwardOnly' : 'update', id);
    const patchedFrom = this.read.get(resource);
    let view = this.one(id);
    const before = patchedFrom || view;
    const body = this.changes(data, before, !!patchedFrom);
    // Decided first, so that an ended agent is refused with nothing stored.
    this.actFor(data, before, view, false);
    let edited = Object.keys(body).length > 0;
    if (edited) {
      view = this.act(req, 'update', id, body);
    }
    const onward = this.onwardAsked(data, before, !!patchedFrom);
    if (onward !== null) {
      // The register's own act: a Security Administrator's, which revokes
      // every direct delegation when it marks the agent (#3676).
      view = this.act(req, 'setOnwardOnly', id, { onwardOnly: onward },
        edited);
      edited = true;
    }
    const move = this.actFor(data, before, view, false);
    if (move.action) {
      view = this.act(req, move.action, id,
        move.reason ? { reason: move.reason } : {}, edited);
    }
    log.debug("Leaving ScimAgents.ingress(). Written.");
    return this.resourceFor(view, base);
  }

  private degress(resource: Json, ctx: Json): void {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.degress().");
    const req = (ctx || {}).req;
    this.offered();
    const id = String(resource.id || '');
    this.actorFor(req, 'terminate', id);
    this.one(id);
    this.act(req, 'terminate', id, { reason: DELETED });
    log.debug("Leaving ScimAgents.degress().");
  }

  // -------------------------------------------------------------------------
  // THE scimmy CLASSES. scimmy ships User and Group and no way to declare a
  // third resource but a class of one's own; this is its User class with the
  // handlers above in place of the private ones.
  // -------------------------------------------------------------------------
  /**
   * Builds and declares the resource.
   *
   * @param definition - the Agent schema's scimmy definition
   * @param extensions - the definitions of its extensions
   * @param scim - `base(req)`, the base of the locations, and
   *   `applyFilter(filter, values, definition)`, both `scim.ts`'s
   * @returns the resource class
   */
  declare(definition: Json, extensions: Json[], scim: Json): Json {
    const { log, SCIMMY } = this.deps;
    log.debug("Entering ScimAgents.declare().");
    const self = this;

    class AgentSchema extends SCIMMY.Types.Schema {
      static get id(): string {
        return definition.id;
      }

      static get definition(): Json {
        return definition;
      }

      constructor(resource: Json, direction: string = 'both',
          basepath?: string, filters?: Json) {
        super(resource, direction);
        Object.assign(this, definition.coerce(resource, direction, basepath,
          filters));
      }
    }

    // scimmy rethrows its own error, makes a coercion's TypeError a 400, and
    // hides anything else as a 404; here anything else goes on to `scim.ts`,
    // which logs it and answers 500.
    const mapped = async function (fn: () => Json): Promise<Json> {
      try {
        return await fn();
      } catch (e) {
        log.debug("Caught in ScimAgents.declare(): " +
                  ((e && e.message) || e));
        if (e instanceof TypeError) {
          throw self.refusal('STS-AGENT-0673', HttpStatus.BAD_REQUEST,
            'invalidValue', e.message);
        }
        throw e;
      }
    };

    class AgentResource extends SCIMMY.Types.Resource {
      static get endpoint(): string {
        return ENDPOINT;
      }

      // The locations are the request's, on every resource; there is no one
      // base path to keep.
      static basepath(): undefined {
        return undefined;
      }

      static get schema(): Json {
        return AgentSchema;
      }

      async read(ctx: Json): Promise<Json> {
        // An owner may be homed in another cell (#3259).
        const found = await cellPeople.again(() =>
          self.egress(this, ctx, scim));
        const attributes = (this as Json).attributes;
        return mapped(function (): Json {
          return Array.isArray(found) ?
            new SCIMMY.Messages.ListResponse(found.map(function (one: Json) {
              return new AgentSchema(one, 'out', undefined, attributes);
            }), (this as Json).constraints)
            : new AgentSchema(found, 'out', undefined, attributes);
        }.bind(this));
      }

      async write(instance: Json, ctx: Json): Promise<Json> {
        if (Object(instance) !== instance || Array.isArray(instance)) {
          throw self.refusal('STS-AGENT-0673', HttpStatus.BAD_REQUEST,
            'invalidSyntax', 'An Agent must be one JSON object.');
        }
        const data = await mapped(function (): Json {
          return new AgentSchema(instance, 'in');
        });
        const caller = ((ctx || {}).req || {}).scimAuth || {};
        await cellPeople.prepare(cellPeople.aboutOf({ given: instance,
          id: (this as Json).id, user: caller.principal }));
        const written = self.ingress(this, data, ctx, scim);
        return new AgentSchema(written, 'out', undefined,
          (this as Json).attributes);
      }

      async patch(message: Json, ctx: Json): Promise<Json> {
        if (Object(message) !== message || Array.isArray(message)) {
          throw self.refusal('STS-AGENT-0673', HttpStatus.BAD_REQUEST,
            'invalidSyntax', 'A PATCH must be one PatchOp message.');
        }
        // WHO, before the agent is read for them. A PATCH of `onwardOnly`
        // and nothing else is the Security Administrator's act (#3676);
        // what it writes is asked again, as its own act, by `ingress()`.
        self.offered();
        self.actorFor((ctx || {}).req, ScimAgents.onwardMessage(message) ?
          'setOnwardOnly' : 'update', String((this as Json).id));
        const attributes = (this as Json).attributes;
        const whole: Json = new (AgentResource as Json)(
          String((this as Json).id));
        const source = await whole.read(ctx);
        const target = await mapped(() => {
          return new SCIMMY.Messages.PatchOp(message).apply(source,
            async (instance: Json) => await whole.write(instance, ctx));
        });
        return target === undefined ? undefined
          : new AgentSchema(target, 'out', undefined, attributes);
      }

      async dispose(ctx: Json): Promise<void> {
        self.degress(this, ctx);
      }
    }

    const declared = SCIMMY.Resources.declare(AgentResource, TYPE);
    extensions.forEach((one) => declared.extend(one, false));
    this.resourceClass = declared;
    log.debug("Leaving ScimAgents.declare().");
    return declared;
  }

  /**
   * The resource class `declare()` built.
   *
   * @returns the class
   */
  resource(): Json {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.resource().");
    log.debug("Leaving ScimAgents.resource().");
    return this.resourceClass;
  }

  // -------------------------------------------------------------------------
  // DISCOVERY. scimmy's declarations are the process's and the setting is a
  // realm's, so what a realm does not offer is taken out as it is sent.
  // -------------------------------------------------------------------------
  /**
   * A `/ResourceTypes` or `/Schemas` answer without the Agent resource, where
   * this realm does not offer it.
   *
   * @param document - the list, or one of its members
   * @returns the answer to send
   */
  published(document: Json): Json {
    const { log } = this.deps;
    log.debug("Entering ScimAgents.published().");
    if (this.governed()) {
      log.debug("Leaving ScimAgents.published(). Offered.");
      return document;
    }
    const out = this.enabled() ? [GOVERNANCE]
      : [TYPE, SCHEMA, EXTENSION, GOVERNANCE];
    const hidden = function (one: Json): boolean {
      return out.indexOf(String(one && one.id)) >= 0;
    };
    if (hidden(document)) {
      log.debug("Leaving ScimAgents.published(). Not here.");
      throw this.refusal('STS-AGENT-0672', HttpStatus.NOT_FOUND, null,
        'This realm does not offer that (scim.agents, ' +
        'scim.agentGovernance).');
    }
    const plain = JSON.parse(JSON.stringify(document));
    [plain].concat(plain.Resources || []).forEach(function (one: Json): void {
      if (Array.isArray(one.schemaExtensions)) {
        one.schemaExtensions = one.schemaExtensions.filter((row: Json) =>
          out.indexOf(String(row && row.schema)) < 0);
      }
    });
    if (Array.isArray(plain.Resources)) {
      const kept = plain.Resources.filter(function (one: Json): boolean {
        return !hidden(one);
      });
      const gone = plain.Resources.length - kept.length;
      plain.Resources = kept;
      plain.totalResults = Number(plain.totalResults) - gone;
    }
    log.debug("Leaving ScimAgents.published().");
    return plain;
  }
}

export = ScimAgents;
