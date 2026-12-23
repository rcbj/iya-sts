// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_standing_grant.ts
//
// ---------------------------------------------------------------------------
// A GNAP GRANT'S RECURRING RIGHT (#3028, section 13).
//
// The interaction decision already stored `grant.decision.standing`.
// This module does not read an HTTP body, does not issue a token,
// does not call ask or redeem, and does not create a one-transaction
// approval. none, ciba and webauthn stay the delegation approval
// words. There is no relationship.approval word here.
//
// THE ACTOR IS THE RESOURCE OWNER ALREADY ON THE GRANT. chosenBy on
// the standing object is not read. A role is not passed. setEnabled
// is not called: a security administrator turns the policy on
// elsewhere, and while it is off the recurring right cannot be
// recorded.
//
// The first accepted grant remembers the approval id that was asked,
// never a client id. A later run counts against that row. A refusal,
// including "Standing approval is off.", leaves the grant pending.
// A rejected run does not clear standingApplied and does not revoke
// the row. A grant with no standing object is left unchanged, and
// the standing module is not loaded for it.
// ---------------------------------------------------------------------------

import bunyan = require('bunyan');
import config = require('../common/config');

const log = bunyan.createLogger({ name: 'sts-gnap-standing' });
config.registerLogger(log);

interface Keep {
  keep: 'approved' | 'pending' | 'unchanged';
}

interface StandingApi {
  grant(actor: unknown, input: unknown): { ok?: boolean };
  run(actor: unknown, input: unknown): Promise<{ ok?: boolean }>;
}

const GRANT_FIELDS = ['amount', 'payee', 'maxRuns', 'endsAt',
  'maxAmount'];

const RUN_FIELDS = ['amount', 'payee'];

/**
 * Applies one grant's stored standing decision (#3028).
 *
 * The instance this module exports is the process's. It holds no
 * rows of its own: those stay in common/agent_standing.ts.
 */
class AgentStandingGrant {
  /**
   * Decides whether this grant stays approved.
   *
   * @param grant - the grant, which must carry decision.standing
   * @param actorName - the resource owner, grant.ro.username
   * @returns approved, pending, or unchanged
   */
  async apply(grant: unknown, actorName: unknown): Promise<Keep> {
    log.debug("Entering AgentStandingGrant.apply().");
    if (!this.plain(grant)) {
      log.debug("Leaving AgentStandingGrant.apply(). Not a grant.");
      return { keep: 'unchanged' };
    }
    const decision = grant.decision;
    if (!this.plain(decision)) {
      log.debug("Leaving AgentStandingGrant.apply(). No decision.");
      return { keep: 'unchanged' };
    }
    const standing = decision.standing;
    if (!this.plain(standing)) {
      log.debug("Leaving AgentStandingGrant.apply(). No standing.");
      return { keep: 'unchanged' };
    }
    const named = this.namedActor(actorName);
    if (!named) {
      // No owner to attribute the right to. Do not record one and
      // do not count a run.
      log.debug("Leaving AgentStandingGrant.apply(). No owner.");
      return { keep: 'pending' };
    }
    let kept: Keep;
    if (grant.standingApplied === true) {
      kept = await this.later(grant, named, standing);
    } else {
      kept = await this.first(grant, named, standing);
    }
    log.debug("Leaving AgentStandingGrant.apply().");
    return kept;
  }

  /**
   * Records the recurring right the first time.
   *
   * @param grant - the plain grant
   * @param actorName - the resource owner's name
   * @param standing - decision.standing
   * @returns approved when the row was stored, otherwise pending
   */
  private async first(grant: Record<string, unknown>,
      actorName: string,
      standing: Record<string, unknown>): Promise<Keep> {
    log.debug("Entering AgentStandingGrant.first().");
    const fields = this.asked(standing);
    let granted: { ok?: boolean } | null = null;
    try {
      const standingApi = this.standingApi();
      granted = await standingApi.grant({ name: actorName }, fields);
    } catch (e) {
      // A throw stored nothing. Leave standingApplied unset so the
      // next release asks again instead of counting a missing row.
      log.debug("Caught in AgentStandingGrant.first(): " +
        ((e && e.message) || e));
      log.debug("Leaving AgentStandingGrant.first().");
      return { keep: 'pending' };
    }
    if (granted && granted.ok === true) {
      grant.standingApplied = true;
      // The id that was asked, not a client id and not a chosenBy.
      grant.standingApprovalId = fields.approvalId;
      log.debug("Leaving AgentStandingGrant.first().");
      return { keep: 'approved' };
    }
    log.debug("Leaving AgentStandingGrant.first().");
    return { keep: 'pending' };
  }

  /**
   * Counts one later run. A refusal does not revoke the row.
   *
   * @param grant - the plain grant, standingApplied already true
   * @param actorName - the resource owner's name
   * @param standing - decision.standing
   * @returns approved when the run is inside, otherwise pending
   */
  private async later(grant: Record<string, unknown>,
      actorName: string,
      standing: Record<string, unknown>): Promise<Keep> {
    log.debug("Entering AgentStandingGrant.later().");
    const fields = this.runFields(grant, standing);
    let ran: { ok?: boolean } | null = null;
    try {
      const standingApi = this.standingApi();
      ran = await standingApi.run({ name: actorName }, fields);
    } catch (e) {
      // The row stays. A rejected count is not a revocation, and
      // standingApplied stays so the next release asks again.
      log.debug("Caught in AgentStandingGrant.later(): " +
        ((e && e.message) || e));
      log.debug("Leaving AgentStandingGrant.later().");
      return { keep: 'pending' };
    }
    if (ran && ran.ok === true) {
      log.debug("Leaving AgentStandingGrant.later().");
      return { keep: 'approved' };
    }
    log.debug("Leaving AgentStandingGrant.later().");
    return { keep: 'pending' };
  }

  /**
   * The standing module, loaded only once a standing object and an
   * owner are both present. A grant with neither does not reach here.
   *
   * @returns the process standing-approval singleton
   */
  private standingApi(): StandingApi {
    log.debug("Entering AgentStandingGrant.standingApi().");
    const standing = require('../common/agent_standing');
    log.debug("Leaving AgentStandingGrant.standingApi().");
    return standing;
  }

  /**
   * The fields a first grant may carry. chosenBy, session,
   * transaction, host, credential and enabled are not among them.
   *
   * @param standing - decision.standing
   * @returns the grant body
   */
  private asked(standing: Record<string, unknown>):
      Record<string, unknown> {
    log.debug("Entering AgentStandingGrant.asked().");
    const fields: Record<string, unknown> = {
      approvalId: standing.approvalId,
      agentId: standing.agentId,
      relationshipId: standing.relationshipId,
      operation: standing.operation,
      resource: standing.resource
    };
    this.copyPresent(standing, GRANT_FIELDS, fields);
    log.debug("Leaving AgentStandingGrant.asked().");
    return fields;
  }

  /**
   * The fields a later run may carry. The approval id is the one
   * stored on the grant. Limits other than amount and payee are
   * not sent, so a stored limit is not rewritten from the grant.
   *
   * @param grant - the grant
   * @param standing - decision.standing
   * @returns the run body
   */
  private runFields(grant: Record<string, unknown>,
      standing: Record<string, unknown>): Record<string, unknown> {
    log.debug("Entering AgentStandingGrant.runFields().");
    const fields: Record<string, unknown> = {
      approvalId: grant.standingApprovalId,
      agentId: standing.agentId,
      relationshipId: standing.relationshipId,
      operation: standing.operation,
      resource: standing.resource
    };
    this.copyPresent(standing, RUN_FIELDS, fields);
    log.debug("Leaving AgentStandingGrant.runFields().");
    return fields;
  }

  /**
   * Copies named fields that the standing object actually has.
   * An omitted field stays omitted. Undefined is omitted.
   *
   * @param source - decision.standing
   * @param names - the optional fields
   * @param target - the body being built
   */
  private copyPresent(source: Record<string, unknown>,
      names: string[], target: Record<string, unknown>): void {
    log.debug("Entering AgentStandingGrant.copyPresent().");
    for (let i = 0; i < names.length; i++) {
      const name = names[i];
      if (Object.prototype.hasOwnProperty.call(source, name) &&
          source[name] !== undefined) {
        target[name] = source[name];
      }
    }
    log.debug("Leaving AgentStandingGrant.copyPresent().");
  }

  /**
   * A non-blank resource-owner name. Anything else is unnamed, and
   * no grant or run is asked.
   *
   * @param actorName - grant.ro.username
   * @returns the name, or null
   */
  private namedActor(actorName: unknown): string | null {
    log.debug("Entering AgentStandingGrant.namedActor().");
    let named: string | null = null;
    if (typeof actorName === 'string' &&
        actorName.trim().length > 0) {
      named = actorName;
    }
    log.debug("Leaving AgentStandingGrant.namedActor().");
    return named;
  }

  /**
   * A plain object. An array, a date and a boxed value are not.
   * Object.create(null) is.
   *
   * @param value - the candidate
   * @returns true when its own fields can be read
   */
  private plain(value: unknown): value is Record<string, unknown> {
    log.debug("Entering AgentStandingGrant.plain().");
    let yes = false;
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      const proto = Object.getPrototypeOf(value);
      yes = proto === Object.prototype || proto === null;
    }
    log.debug("Leaving AgentStandingGrant.plain().");
    return yes;
  }
}

const agentStandingGrant = new AgentStandingGrant();

export = agentStandingGrant;
