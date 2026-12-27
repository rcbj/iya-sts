// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_door.ts
//
// ---------------------------------------------------------------------------
// THE ONE CHECK OF EVERY AGENT OPERATION ON /admin-api (#3028).
//
// A host, a hold, a delegation, a session, a workload-evidence link and a
// standing approval are asked about here: who is calling is read once, the
// access-control policy decides (`common/agent_administration.ts`), and a
// refusal is audited, marked with its code and answered. An operation on an
// agent asks the register instead, which knows what an update changes.
//
// No route and no state.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import audit = require('../common/audit');
import HttpStatus = require('../common/http_status');
import CommonProperties = require('../common/properties');

type Json = any;

// The refusals a host's register has always answered with a 400.
const BAD_REQUEST = Object.freeze(['STS-AGENT-0246', 'STS-AGENT-0247',
  'STS-AGENT-0254']);

// A register did not say who asks: a fault, and not a refusal of theirs.
const UNREADABLE = 'STS-AGENT-0519';

const CONTROL = /[\u0000-\u001f\u007f]/;

interface AgentDoorDeps {
  log: typeof helpers.log;
  errorCodes: typeof errorCodes;
  audit: { audit: (event: Json) => unknown };
  administration: () => Json;
}

/** One operation: the object, the act, and what it is audited as. */
interface Asked {
  kind: string;
  id: string;
  act: string;
  // The audit action of a refusal.
  refusedAs: string;
  // Whether the object names its owners and operators, as a host does.
  stewards?: boolean;
  // The kind and the id those are read from, where they are another
  // object's: a hold's host, a link's agent.
  of?: [string, string];
}

/**
 * Asks who may do one agent operation of the management API.
 */
class AgentDoor {
  /** What a reason that `reasonOf()` does not take is answered with. */
  static readonly REASON = 'The reason is text of at most ' +
    CommonProperties.AGENT_TEXT_MAX + ' characters, on one line.';

  /**
   * Builds the door from its dependencies.
   *
   * @param deps - the logger, the error codes, the audit log and the
   *   gatherer
   */
  constructor(private readonly deps: AgentDoorDeps) {
    deps.log.debug("Entering AgentDoor.constructor().");
    deps.log.debug("Leaving AgentDoor.constructor().");
  }

  /**
   * Returns the dependencies built from this module's own imports.
   *
   * @returns the default dependency set
   */
  static defaultDeps(): AgentDoorDeps {
    helpers.log.debug("Entering AgentDoor.defaultDeps().");
    helpers.log.debug("Leaving AgentDoor.defaultDeps().");
    return {
      log: helpers.log,
      errorCodes: errorCodes,
      audit: audit,
      administration: function (): Json {
        return require('../common/agent_administration');
      }
    };
  }

  /**
   * Whether this request may do this. The answer is already sent when it
   * may not.
   *
   * @param req - the request
   * @param res - the response
   * @param asked - the operation
   * @param facts - more facts of the question, given who asks
   * @returns the caller, or null
   */
  admit(req: Json, res: Json, asked: Asked,
      facts?: (caller: Json) => Json): Json | null {
    const { log } = this.deps;
    log.debug("Entering AgentDoor.admit(). " + asked.kind + ' ' + asked.act);
    const caller = this.deps.administration().fromManagement(req, res);
    const refused = this.ask(caller, asked, facts, false);
    if (refused) {
      this.deny(res, caller, asked, refused);
      log.debug("Leaving AgentDoor.admit(). Refused.");
      return null;
    }
    log.debug("Leaving AgentDoor.admit().");
    return caller;
  }

  /**
   * Whether this caller would be let do this now, for a page that offers it.
   * Nothing is done, audited or signalled, and the act is decided again when
   * it is asked for.
   *
   * @param caller - who asks, as `callerOf()` reads them
   * @param asked - the operation
   * @param facts - more facts of the question, given who asks
   * @returns true when the policy permits it
   */
  may(caller: Json, asked: Asked, facts?: (caller: Json) => Json): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentDoor.may(). " + asked.kind + ' ' + asked.act);
    const out = !this.ask(caller, asked, facts, true);
    log.debug("Leaving AgentDoor.may(). " + out);
    return out;
  }

  /**
   * Who is asking, once for the several `may()` questions of one page, with
   * what they hold and not only what this token carries: the console reads
   * with a read token and asks for the write scope at the first act (#2168).
   * Never for `admit()`, which goes by the token.
   *
   * @param req - the request, with the gate's `adminApiHeldRoles`
   * @param res - the response
   * @returns the caller
   */
  callerOf(req: Json, res: Json): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDoor.callerOf().");
    const administration = this.deps.administration();
    const caller = administration.fromManagement(req, res);
    const gate = (res && res.locals && res.locals.apiCaller) || {};
    if (req && typeof req.adminApiHeldRoles === 'function') {
      caller.standing = administration.AgentAdministration.standingOf(
        req.adminApiHeldRoles(), gate.kind === 'application');
    }
    log.debug("Leaving AgentDoor.callerOf().");
    return caller;
  }

  /**
   * Why a caller does this, as they typed it.
   *
   * @param body - the parsed body
   * @returns the text, '' where none was given, or null for what is not one
   *   line of text of the allowed length
   */
  static reasonOf(body: Json): string | null {
    helpers.log.debug("Entering AgentDoor.reasonOf().");
    const raw = body && body.reason;
    const none = raw === undefined || raw === null;
    const good = none || (typeof raw === 'string' &&
      raw.length <= CommonProperties.AGENT_TEXT_MAX && !CONTROL.test(raw));
    helpers.log.debug("Leaving AgentDoor.reasonOf(). " + good);
    return good ? (none ? '' : raw.trim()) : null;
  }

  // Puts one question to the policy, and answers its refusal or null.
  private ask(caller: Json, asked: Asked,
      facts: ((caller: Json) => Json) | undefined, preview: boolean): Json {
    const { log } = this.deps;
    log.debug("Entering AgentDoor.ask().");
    const administration = this.deps.administration();
    const [kind, id] = asked.of || [asked.kind, asked.id];
    const held = asked.stewards || asked.of
      ? administration.objectFacts(caller, kind, id, asked.act)
      : { relations: [], state: [] };
    const more = facts ? facts(caller) : {};
    const refused = administration.decide(Object.assign({
      kind: asked.kind, id: asked.id, act: asked.act, caller: caller,
      preview: preview
    }, more, {
      relations: held.relations.concat(more.relations || []),
      state: held.state.concat(more.state || [])
    }));
    log.debug("Leaving AgentDoor.ask(). " + !refused);
    return refused;
  }

  /**
   * Audits, marks and answers a refusal. The actor is the caller and never
   * a field of the body, and the code is not in the JSON.
   *
   * @param res - the response
   * @param caller - who asked
   * @param asked - the operation
   * @param refused - the refusal, with its code
   */
  deny(res: Json, caller: Json, asked: Asked, refused: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentDoor.deny().");
    const code = codes.codeOf(refused);
    try {
      this.deps.audit.audit({
        action: asked.refusedAs,
        actor: String(caller.name || ''),
        // error-code: none — the refusal's own code, read off it above
        errorCode: code,
        outcome: 'refused',
        protocol: 'Management API',
        channel: 'https',
        target: asked.act,
        summary: String(refused.errors[0] || ''),
        detail: asked.id ? { id: String(asked.id).slice(0, 128) } : undefined
      });
    } catch (e) {
      // The refusal is already the answer. Losing the row is recorded here
      // and does not become a second failure.
      log.debug("Caught in AgentDoor.deny(): " +
        ((e && (e as Error).message) || e));
    }
    // error-code: none — the refusal's own code, read off it above
    codes.mark(res, code);
    res.status(BAD_REQUEST.indexOf(code) >= 0 ? HttpStatus.BAD_REQUEST :
      code === UNREADABLE ? HttpStatus.SERVICE_UNAVAILABLE :
        HttpStatus.FORBIDDEN).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify({ ok: false, errors: refused.errors }, null, 2));
    log.debug("Leaving AgentDoor.deny(). " + code);
  }
}

export = AgentDoor;
