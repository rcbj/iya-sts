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

type Json = any;

// The refusals a host's register has always answered with a 400.
const BAD_REQUEST = Object.freeze(['STS-AGENT-0246', 'STS-AGENT-0247',
  'STS-AGENT-0254']);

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
    const administration = this.deps.administration();
    const caller = administration.fromManagement(req, res);
    const [kind, id] = asked.of || [asked.kind, asked.id];
    const held = asked.stewards || asked.of
      ? administration.objectFacts(caller, kind, id)
      : { relations: [], state: [] };
    const more = facts ? facts(caller) : {};
    const refused = administration.decide(Object.assign({
      kind: asked.kind, id: asked.id, act: asked.act, caller: caller
    }, more, {
      relations: held.relations.concat(more.relations || []),
      state: held.state.concat(more.state || [])
    }));
    if (refused) {
      this.refuse(res, caller, asked, refused);
      log.debug("Leaving AgentDoor.admit(). Refused.");
      return null;
    }
    log.debug("Leaving AgentDoor.admit().");
    return caller;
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
  refuse(res: Json, caller: Json, asked: Asked, refused: Json): void {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering AgentDoor.refuse().");
    const code = codes.codeOf(refused);
    try {
      this.deps.audit.audit({
        action: asked.refusedAs,
        actor: caller.name || '',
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
      log.debug("Caught in AgentDoor.refuse(): " +
        ((e && (e as Error).message) || e));
    }
    // error-code: none — the refusal's own code, read off it above
    codes.mark(res, code);
    res.status(BAD_REQUEST.indexOf(code) >= 0 ? HttpStatus.BAD_REQUEST :
      HttpStatus.FORBIDDEN).type('application/json')
      .set('Cache-Control', 'no-store')
      .send(JSON.stringify({ ok: false, errors: refused.errors }, null, 2));
    log.debug("Leaving AgentDoor.refuse(). " + code);
  }
}

export = AgentDoor;
