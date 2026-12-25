// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_rows.ts
//
// ---------------------------------------------------------------------------
// THE INVENTORY OF AGENTS AS TWO REPORT SOURCES (#3028, section 23).
//
// `agents` is a row for each agent and `agentDelegations` a row for each live
// delegation to one, both from `common/agent_inventory.ts`.
//
// A REPORT SHOWS THE AGENTS ITS OWNER MAY READ, AND NO OTHERS. The question
// is the access-control policy's (`common/agent_administration.ts`, an
// `agent`, `read`), asked with the roles the owner holds now: Admin Read, or
// being an owner, an operator or a deputy of that agent. A report role alone
// shows none. Somebody who may read every agent is asked about once. For
// anybody else the agents they are named on are read from the directory's
// index, and each is asked about.
//
// A FINISHED REPORT KEEPS TO THE SAME RULE. It was made for the person who
// ran it, so a share and a report administrator's reach do not carry its rows
// to somebody else, unless they may read every agent themselves.
//
// AN AGENT THAT CANNOT BE READ STOPS THE REPORT. One left out would be one
// nobody knows about.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import errorCodes = require('../common/error_codes');

type Json = any;

const { log } = helpers;

/** The sources this file reads. */
const SOURCES = Object.freeze(['agents', 'agentDelegations']);

const UNREAD = 'The agents could not all be read. Run the report again.';

/** Who a report runs as. */
interface Owner {
  name: string;
  kind: string;
  /** Their realm where it is another one, or ''. */
  realm: string;
}

/**
 * Reads the two sources about agents.
 */
class AgentRows {
  static readonly SOURCES = SOURCES;

  /**
   * Whether a source is about agents.
   *
   * @param source - the source's id
   * @returns true for the two of this file
   */
  static reads(source: string): boolean {
    log.debug("Entering AgentRows.reads().");
    log.debug("Leaving AgentRows.reads().");
    return SOURCES.indexOf(source) >= 0;
  }

  // The owner as the policy is asked about them, with what they hold now.
  private static caller(owner: Owner): Json {
    log.debug("Entering AgentRows.caller().");
    const application = owner.kind === 'application';
    // An owner with no realm recorded is of the realm the report runs in
    // (`rights.ts`), and the register is told which one that is.
    const realm = owner.realm || require('../common/realms').currentId();
    const held = require('../common/role_permissions').heldRoles(
      { kind: application ? 'application' : 'user', name: owner.name,
        authenticated: true }, realm);
    const roles: string[] = (held.configured || []).map(String);
    const reads = roles.indexOf('ADMIN_READ') >= 0 ||
      roles.indexOf('ADMIN_WRITE') >= 0;
    const out = require('../common/agent_administration').describe({
      name: owner.name, kind: application ? 'application' : 'person',
      clientId: application ? owner.name : '', realm: realm,
      standing: [application ? 'none' : 'person'].concat(
        reads ? 'administrator-read' : []), door: 'report' });
    log.debug("Leaving AgentRows.caller(). " + out.kind);
    return out;
  }

  private static permits(caller: Json, id: string): boolean {
    log.debug("Entering AgentRows.permits().");
    const administration = require('../common/agent_administration');
    const facts = id ? administration.objectFacts(caller, 'agent', id)
      : { relations: [], state: [] };
    const yes = administration.decide({ kind: 'agent', id: id, act: 'read',
      caller: caller, relations: facts.relations,
      state: facts.state }) === null;
    log.debug("Leaving AgentRows.permits(). " + yes);
    return yes;
  }

  /**
   * Whether somebody may read every agent of the realm.
   *
   * @param owner - who asks
   * @returns true when the policy permits it with no agent named
   */
  static everyAgent(owner: Owner): boolean {
    log.debug("Entering AgentRows.everyAgent().");
    const yes = !!owner.name &&
      AgentRows.permits(AgentRows.caller(owner), '');
    log.debug("Leaving AgentRows.everyAgent(). " + yes);
    return yes;
  }

  /**
   * Whether a finished report may be given to somebody.
   *
   * @param job - the job, with its `source` and `owner`
   * @param who - who asks, as `rights.ts` describes them
   * @returns null, or the refusal
   */
  static resultRefusal(job: Json, who: Json): Json {
    log.debug("Entering AgentRows.resultRefusal().");
    if (!AgentRows.reads(String(job.source || '')) ||
        (job.owner === who.subject &&
         String(job.ownerRealm || '') === String(who.realm || '')) ||
        AgentRows.everyAgent({ name: who.username, kind: who.kind,
                               realm: String(who.realm || '') })) {
      log.debug("Leaving AgentRows.resultRefusal(). None.");
      return null;
    }
    log.debug("Leaving AgentRows.resultRefusal(). Refused.");
    return { ok: false, code: 'STS-AGENT-0733', error: 'forbidden',
      description: 'This report shows the agents that the person who ran ' +
        'it may read. Run it yourself to see yours.' };
  }

  // One agent as a row of `agents`.
  private static agentRow(row: Json, signed: boolean): Json {
    log.debug("Entering AgentRows.agentRow().");
    const all = function (name: string): string {
      const seen: string[] = [].concat(...row.reach.map(
        (one: Json) => one[name]));
      return seen.filter((one, i) => seen.indexOf(one) === i).sort()
        .join(', ');
    };
    const drill = row.lastDrill || {};
    const review = row.lastReview || {};
    log.debug("Leaving AgentRows.agentRow().");
    return { id: row.id, name: row.name, purpose: row.purpose,
      state: row.state, owner: row.owner, ownerState: row.ownerState,
      deputy: row.deputy, sponsor: row.sponsor,
      sponsorState: row.sponsorState, operators: row.operators.join(', '),
      autonomyLevel: row.autonomyLevel,
      validFrom: row.validFrom || null, expiresAt: row.expiresAt || null,
      runsAs: row.runsAs.join(', '), hosts: row.hosts.join(', '),
      delegations: row.reach.length, scopes: all('scopes'),
      audiences: all('audiences'), resources: all('resources'),
      operations: all('operations'), approvers: all('approvers'),
      never: row.never.join(', '),
      pauseConditions: row.pauseConditions.join('; '),
      pauseRules: row.pauseRules.join(', '),
      lastDrillAt: drill.at || null, lastDrillBy: drill.by || '',
      lastDrillState: drill.state || 'none',
      lastDrillLongestMs: typeof drill.longestMs === 'number'
        ? drill.longestMs : null,
      lastReviewAt: review.at || null, lastReviewBy: review.by || '',
      lastReviewAnswer: review.answer || '',
      reviewDue: row.reviewDue || null,
      reviewOverdue: !!row.reviewDue &&
        !(Date.parse(row.reviewDue) > Date.now()),
      lastSession: row.lastSession || null, signed: signed };
  }

  // One live delegation as a row of `agentDelegations`.
  private static delegationRow(row: Json, one: Json): Json {
    log.debug("Entering AgentRows.delegationRow().");
    log.debug("Leaving AgentRows.delegationRow().");
    return { agent: row.id, agentName: row.name, state: row.state,
      delegation: one.id, delegator: one.from, sponsor: one.sponsor,
      scopes: one.scopes.join(', '), audiences: one.audiences.join(', '),
      resources: one.resources.join(', '),
      operations: one.operations.join(', '), approval: one.approval,
      approvers: one.approvers.join(', '), depth: one.depth,
      delegates: one.delegates.join(', '),
      expiresAt: one.expiresAt || null };
  }

  /**
   * Reads one of the two sources.
   *
   * @param source - `agents` or `agentDelegations`
   * @param ids - the agents the filter names, or null for all of them
   * @param owner - who the report runs as
   * @param offer - takes a row; false ends the reading
   * @returns null, or the refusal
   */
  static async read(source: string, ids: string[] | null, owner: Owner,
      offer: (row: Json) => boolean): Promise<Json> {
    log.debug("Entering AgentRows.read(). " + source);
    try {
      // A kind nobody recorded is not read as a person's (#3203).
      if (['user', 'application'].indexOf(owner.kind) < 0) {
        throw new Error('the report does not say what kind its owner is');
      }
      const register = require('../common/agents');
      const inventory = require('../common/agent_inventory');
      const record = require('../common/agent_accountability');
      const caller = AgentRows.caller(owner);
      const every = !!owner.name && AgentRows.permits(caller, '');
      const signed = source === 'agents' ? record.signed() : null;
      const visit = function (held: Json): boolean {
        if (!every && !AgentRows.permits(caller, held.identifier)) {
          return true;
        }
        const row = inventory.rowOf(held);
        if (source === 'agents') {
          return offer(AgentRows.agentRow(row, record.holds(row, signed)));
        }
        return row.reach.every((one: Json) =>
          offer(AgentRows.delegationRow(row, one)));
      };
      if (ids || !every) {
        const named: Json[] = ids ? ids.map((id) => register.one(id))
          .filter(Boolean) : register.stewardedBy(caller.keys);
        for (let i = 0; i < named.length && visit(named[i]); i += 1) {
          // Each lets other requests in: a row is several reads.
          await new Promise((resolve) => setImmediate(resolve));
        }
      } else {
        await inventory.each(visit);
      }
    } catch (e) {
      log.error(errorCodes.tag('STS-AGENT-0734') + 'report: the agents ' +
        'could not be read: ' + ((e && (e as Error).message) || e));
      log.debug("Leaving AgentRows.read(). Unreadable.");
      return { ok: false, code: 'STS-AGENT-0734', error: 'unavailable',
               description: UNREAD };
    }
    log.debug("Leaving AgentRows.read().");
    return null;
  }
}

export = AgentRows;
