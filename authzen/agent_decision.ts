// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_decision.ts
//
// ---------------------------------------------------------------------------
// AN AUTHZEN QUESTION ABOUT AN AGENT (#3028, section 10).
//
// A later route calls `decide`. `registerRoutes` registers nothing:
// requiring this module adds no route, and protocol_stack does not
// load it yet. The route passes the AuthZEN request as the first
// argument and the facts it already loaded as the second.
//
// The question is the request's subject, action, and resource. The
// subject may be `urn:uuid:` of an agent, or `{ id }` of that URN.
// `subject.type` is not read. No AuthZEN subject type is registered
// for an agent, and the type string grants nothing.
//
// THE FACTS ARE THE SECOND ARGUMENT. `relationship`, `session`, and
// `risk` are read only from there, as are `policy`, `capabilities`,
// and `realm`. A field of the request's `context`, or of
// `subject.properties`, that claims a relationship, a session, a
// policy, a risk, or a capability is never read. A context that says
// the session is live does not make a missing session live.
//
// A capability is a description. The server's `capabilities` are
// handed to `xacml/agent_authorization.ts`'s `decide`, which denies
// when one of them is not in the relationship (STS-AGENT-0120). The
// request's own list is not that argument, so it cannot grant the
// operation it names.
//
// An explicit deny is `policy.deny` on the server's policy
// (STS-AGENT-0122). The request cannot name the revision either.
// Permit still requires the operation and the resource to be in the
// relationship (STS-AGENT-0121). A relationship argument that is not
// a relationship is STS-AGENT-0124.
//
// A missing session id or a missing risk level is STS-AGENT-0123,
// before `decide` is called, so a missing fact is not recorded as a
// permit. A missing subject, action name, resource id, or
// relationship is the same code from `decide`. An empty string is
// missing. This module does not read the directory, the delegation
// register, or the risk store: the route does, and passes what it
// loaded.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');
import authorization = require('../xacml/agent_authorization');

const MISSING = 'STS-AGENT-0123';

const NAME_SESSION = 'Name the session.';

const NAME_RISK = 'Name the risk.';

interface Denied {
  ok: false;
  errors: string[];
  decision: 'deny';
}

type Decision = Denied | ReturnType<typeof authorization.decide>;

/**
 * The AuthZEN question for an agent, decided by the agent PDP.
 *
 * One instance. It holds no store of its own: explanations stay in
 * `agent_authorization`, under the realm the caller passed.
 */
class AgentDecision {
  /**
   * Builds the adapter. There is nothing to inject: the PDP is the
   * agent authorization module.
   */
  constructor() {
    const { log } = helpers;
    log.debug("Entering AgentDecision.constructor().");
    log.debug("Leaving AgentDecision.constructor().");
  }

  /**
   * A trimmed string, or empty when the value is not one.
   *
   * @param value - the caller's field
   * @returns the trimmed text, or ''
   */
  private text(value: unknown): string {
    const { log } = helpers;
    log.debug("Entering AgentDecision.text().");
    let out = '';
    if (typeof value === 'string') {
      out = value.trim();
    }
    log.debug("Leaving AgentDecision.text().");
    return out;
  }

  /**
   * A plain object, or null. An array is not a record, and neither
   * is a string.
   *
   * @param value - the caller's value
   * @returns the object, or null
   */
  private asObject(value: unknown): { [key: string]: unknown } | null {
    const { log } = helpers;
    log.debug("Entering AgentDecision.asObject().");
    let out: { [key: string]: unknown } | null = null;
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      out = value as { [key: string]: unknown };
    }
    log.debug("Leaving AgentDecision.asObject().");
    return out;
  }

  /**
   * A string value as itself, otherwise one field of an object.
   * Anything else is empty, which the caller treats as missing.
   *
   * @param value - a string, or an object that may hold `key`
   * @param key - `id`, `name`, or `level`
   * @returns the trimmed text, or ''
   */
  private named(value: unknown, key: string): string {
    const { log } = helpers;
    log.debug("Entering AgentDecision.named().");
    let out = this.text(value);
    if (!out) {
      const row = this.asObject(value);
      if (row) {
        out = this.text(row[key]);
      }
    }
    log.debug("Leaving AgentDecision.named().");
    return out;
  }

  /**
   * A denial this module makes before the PDP is asked. The code is
   * marked on the result and is not one of its fields. Nothing is
   * recorded as a permit.
   *
   * @param code - the error code
   * @param sentence - what the caller is told
   * @returns `{ ok: false, errors, decision: 'deny' }`
   */
  private refuse(code: string, sentence: string): Denied {
    const { log } = helpers;
    log.debug("Entering AgentDecision.refuse().");
    const out: Denied = {
      ok: false,
      errors: [sentence],
      decision: 'deny'
    };
    errorCodes.mark(out, code);
    log.warn(errorCodes.tag(code) + 'agent decision: ' + sentence);
    log.debug("Leaving AgentDecision.refuse().");
    return out;
  }

  /**
   * Decides one AuthZEN evaluation.
   *
   * `request` is `{ subject, action, resource, context }`. `action`
   * is `{ name }` or the operation string. `resource` is `{ id }` or
   * the resource string. `supplied` is the server's `relationship`,
   * `session` (`{ id }` or the id), `risk` (`{ level }` or the
   * level), `policy`, `capabilities`, and `realm`. Context is not
   * read.
   *
   * @param request - the AuthZEN question
   * @param supplied - the facts the route loaded
   * @returns a permit, or a denial with one sentence
   */
  decide(request: unknown, supplied: unknown): Decision {
    const { log } = helpers;
    log.debug("Entering AgentDecision.decide().");
    const facts = this.asObject(supplied);
    const session = facts ? facts.session : undefined;
    const risk = facts ? facts.risk : undefined;
    let result: Decision;
    if (!this.named(session, 'id')) {
      result = this.refuse(MISSING, NAME_SESSION);
    } else if (!this.named(risk, 'level')) {
      result = this.refuse(MISSING, NAME_RISK);
    } else {
      const asked = this.asObject(request);
      const subject = asked ? asked.subject : undefined;
      const action = asked ? asked.action : undefined;
      const resource = asked ? asked.resource : undefined;
      result = authorization.decide({
        subject: subject,
        operation: this.named(action, 'name'),
        resource: this.named(resource, 'id'),
        relationship: facts ? facts.relationship : undefined,
        capabilities: facts ? facts.capabilities : undefined,
        policy: facts ? facts.policy : undefined,
        realm: facts ? facts.realm : undefined
      });
    }
    log.debug("Leaving AgentDecision.decide().");
    return result;
  }

  /**
   * Registers no route. A later change is what puts `decide` on a
   * route. The argument is accepted so that call site does not
   * change shape, and it is not used.
   *
   * @param _app - the express app, unused until a route exists
   */
  registerRoutes(_app: unknown): void {
    const { log } = helpers;
    log.debug("Entering AgentDecision.registerRoutes().");
    log.debug("Leaving AgentDecision.registerRoutes().");
  }
}

const agentDecision = new AgentDecision();

export = agentDecision;
