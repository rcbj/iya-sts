// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: agent_carry_over.ts
//
// ---------------------------------------------------------------------------
// WHETHER A PERSON'S APPROVAL FOR AN AGENT COUNTS FOR ITS GATEWAY'S AGENT
// (#3585, rcbj 2026-12-29: "Make this configurable. Default to 'yes'.").
//
// A gateway is an application. Where it is ALSO registered as an agent, it
// acts on a delegation of its own below the agent the person approved a
// transaction for, and that delegation holds no approval. This is the one
// place that says whether the approval of the agent above counts for it.
// Every door asks here: AuthZEN and external authorization
// (`authzen/agent_decision.ts`), a token exchange that names the
// transaction (`agent_approvals.ts`, `settle()`), and a token issued on the
// approval, exchanged again (`oauth-oidc/oauth2.ts`, `approvedSubject()`).
//
// IT COUNTS ONLY WHERE ALL OF THESE HOLD, each read from the registers:
//
//   1. `agents.approvalCarriesToDownstreamActor` is on in the realm (the
//      default).
//   2. The asking agent's delegation is DIRECTLY below the approved agent's
//      in the stored chain: its parent is that delegation, its delegator is
//      that delegation's delegate, and its delegate is the asking agent.
//   3. The asking agent is registered as THAT agent's gateway: an
//      application registered for one of the approved agent's active OAuth
//      clients lists, in `oauthDownstreamDelegationActor`, an active OAuth
//      client of the
//      asking agent, its `urn:sts:client:` form, or the application that
//      client is registered for. Each application is the ONE registered
//      entry for its client_id, as `exchangeIntermediary()` reads it.
//   4. The call is for the same transaction: every member of it is the
//      approved one's, and every audience asked for is one the approval was
//      given for, or the service its resource is under (the rule a token
//      issued on an approval is exchanged by, STS-AGENT-0984).
//   5. The person who answered is the chain's principal: the person the
//      chain begins with. A member of a backup group who answered gives no
//      carry-over. They are compared by SUBJECT, as a username can be given
//      to somebody else while an approval lives.
//
// Holds, suspensions, revocations and compromise marks anywhere in the chain
// are not decided here: the asking agent's own chain is the one every door
// decides, and it holds the approved agent's link. So nothing that would
// refuse the approved agent is skipped for its gateway.
//
// IT DOES NOT SAY WHEN AN APPROVAL IS SPENT. Who may use it is this module's
// answer; the spend, and its one claim, stay where they were: the row is the
// approved agent's, under its own key, so a use by either agent spends the
// same row once.
//
// A delegation two levels down, an agent below that is not registered as
// the gateway, another transaction id, and the setting off are each "no
// carry-over" (null): the door decides as it always did. Another member
// under the same transaction id, or the wrong person, is a refusal with its
// own code, because that is a different transaction or a different person's
// word and not merely nothing.
//
// A library (rule 3). It registers no route, keeps nothing and starts no
// timer. Every read is by a key or an index: the two delegation rows, the
// approval row, at most AGENT_CREDENTIAL_MAX credentials of each agent and
// the application registered for each.
// ---------------------------------------------------------------------------

import helpers = require('./helpers');
import config = require('./config');
import CommonProperties = require('./properties');

type Json = any;

const SETTING = 'agents.approvalCarriesToDownstreamActor';

const CLIENT_URN = 'urn:sts:client:';

/** What the asking door knows. */
interface CarryQuery {
  /** The agent that asks: the gateway's agent. */
  agentId: string;
  /** The delegation it acts on. */
  relationshipId: string;
  /** The transaction it names, as `readTransaction()` read it. */
  transaction: Json;
  /** The audiences the call is for. */
  audiences?: string[];
  /** Where the door already knows which delegation was approved. */
  approvedRelationshipId?: string;
}

/** An approval that counts for the asking agent. */
interface Carried {
  ok: true;
  /** The approval row's key, under which it is spent. */
  key: string;
  /** The row, as the register holds it. */
  row: Json;
  /** The approved agent, and the gateway's agent it carries to. */
  from: string;
  to: string;
  /** The approved agent's delegation. */
  approvedRelationshipId: string;
}

/** A carry-over that was refused. */
interface NotCarried {
  ok: false;
  code: string;
  error: string;
  why: string;
  /** Nothing was decided: a register could not be read. */
  fault?: boolean;
}

/** What the decider reads. */
interface CarryDeps {
  log: typeof helpers.log;
  /** The realm's setting, read directly. */
  enabled(): boolean;
  delegations(): Json;
  approvals(): Json;
  agents(): Json;
  applications(): Json;
  /** The subject of the person the chain begins with, or ''. */
  principalOf(relationshipId: string): string;
  /** Whether a resource is the service named, or under it. */
  under(resource: string, audience: string): boolean;
}

/**
 * Decides whether an approval of one agent counts for its gateway's agent.
 */
class AgentCarryOver {
  static readonly SETTING = SETTING;

  static readonly CODE_NOT_PRINCIPAL = 'STS-AGENT-1020';

  static readonly CODE_OTHER_TRANSACTION = 'STS-AGENT-1021';

  static readonly CODE_UNREAD = 'STS-AGENT-1022';

  private readonly deps: CarryDeps;

  /**
   * @param deps - replaces any of this module's own
   */
  constructor(deps?: Partial<CarryDeps>) {
    this.deps = Object.assign(AgentCarryOver.defaultDeps(), deps || {});
    this.deps.log.debug("Entering AgentCarryOver.constructor().");
    this.deps.log.debug("Leaving AgentCarryOver.constructor().");
  }

  /**
   * The registers, each required when it is first asked.
   *
   * @returns the default dependencies
   */
  static defaultDeps(): CarryDeps {
    helpers.log.debug("Entering AgentCarryOver.defaultDeps().");
    helpers.log.debug("Leaving AgentCarryOver.defaultDeps().");
    return {
      log: helpers.log,
      enabled: function (): boolean {
        // A value that is not true is off: off is how it was before.
        return config.value(SETTING) === true;
      },
      delegations: function (): Json {
        return require('./agent_delegations');
      },
      approvals: function (): Json {
        return require('./agent_approvals');
      },
      agents: function (): Json {
        return require('./agents');
      },
      applications: function (): Json {
        return require('./applications');
      },
      principalOf: function (relationshipId: string): string {
        return require('./agent_approvers').principalOf(relationshipId);
      },
      under: function (resource: string, audience: string): boolean {
        return require('../oauth-oidc/oauth2').OAuth2Server
          .resourceUnder(resource, audience);
      }
    };
  }

  /**
   * Whether the approval of the agent above counts for the asking agent.
   *
   * @param query - the asking agent, its delegation, the transaction and
   *   the audiences, and the approved delegation where the door knows it
   * @returns the approval that counts, a refusal, or null where this is no
   *   carry-over and the door decides as it always did
   */
  carried(query: CarryQuery): Carried | NotCarried | null {
    const { log } = this.deps;
    log.debug("Entering AgentCarryOver.carried().");
    let out: Carried | NotCarried | null = null;
    try {
      out = this.deps.enabled() ? this.decide(query || {} as CarryQuery)
        : null;
    } catch (e) {
      log.debug("Caught in AgentCarryOver.carried(): " +
        ((e && (e as Error).message) || e));
      out = AgentCarryOver.refusal(AgentCarryOver.CODE_UNREAD,
        'temporarily_unavailable', 'Whether the approval carries over to ' +
        'the downstream delegation actor could not be read.', true);
    }
    log.debug("Leaving AgentCarryOver.carried(). " +
      (out ? String(out.ok) : 'None.'));
    return out;
  }

  // The five conditions, in the order that touches the least first.
  private decide(q: CarryQuery): Carried | NotCarried | null {
    const { log } = this.deps;
    log.debug("Entering AgentCarryOver.decide().");
    const party = this.deps.delegations().AgentDelegations.party;
    const t = q.transaction;
    const below = this.stored(String(q.relationshipId || ''));
    // A door may name the agent by its bare id, as the register answers it.
    const asking = party(q.agentId) || party('urn:uuid:' + q.agentId);
    if (!below || !below.parent || !t || !t.transaction_id || !asking ||
        asking.kind !== 'agent' ||
        (q.approvedRelationshipId &&
         String(q.approvedRelationshipId) !== String(below.parent))) {
      log.debug("Leaving AgentCarryOver.decide(). No link above.");
      return null;
    }
    const above = this.stored(String(below.parent));
    const gateway = party(below.delegate);
    const approved = above ? party(above.delegate) : null;
    const handedBy = party(below.delegator);
    // Directly below: the delegate above handed this one on, to the agent
    // that asks.
    if (!above || !approved || approved.kind !== 'agent' || !gateway ||
        gateway.identity !== asking.identity || !handedBy ||
        handedBy.identity !== approved.identity ||
        !this.gatewayOf(approved.identity, gateway.identity)) {
      log.debug("Leaving AgentCarryOver.decide(). Not its gateway.");
      return null;
    }
    const row = this.deps.approvals().transactionRow(String(above.id),
      String(t.transaction_id));
    const holder = row ? party(row.agentId) : null;
    if (!row || !holder || holder.identity !== approved.identity) {
      log.debug("Leaving AgentCarryOver.decide(). No approval above.");
      return null;
    }
    if (AgentCarryOver.canonical(row.transaction) !==
        AgentCarryOver.canonical(t) ||
        !this.within(q.audiences, row.audiences, String(t.identifier))) {
      log.debug("Leaving AgentCarryOver.decide(). Another transaction.");
      return AgentCarryOver.refusal(AgentCarryOver.CODE_OTHER_TRANSACTION,
        'invalid_request', 'The approval does not match the transaction.');
    }
    // A request nobody answered yet has nobody to compare; the door says
    // it waits, and the answer is compared when it is used.
    if (row.answeredBy && !this.isPrincipal(row, String(below.id))) {
      log.debug("Leaving AgentCarryOver.decide(). Another person.");
      return AgentCarryOver.refusal(AgentCarryOver.CODE_NOT_PRINCIPAL,
        'invalid_grant', 'The approval was not given by the person the ' +
        'delegation begins with, so it does not carry over to the ' +
        'downstream delegation actor.');
    }
    log.debug("Leaving AgentCarryOver.decide(). It carries over.");
    return { ok: true, key: String(row.key), row: row,
             from: 'urn:uuid:' + approved.identity.replace(/^agent:/, ''),
             to: 'urn:uuid:' + gateway.identity.replace(/^agent:/, ''),
             approvedRelationshipId: String(above.id) };
  }

  // Whether the person who answered is the one the chain begins with. A row
  // that does not say who they are, only what they were called, is nobody's:
  // the name may be somebody else's by now.
  private isPrincipal(row: Json, relationshipId: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentCarryOver.isPrincipal().");
    const principal = this.deps.principalOf(relationshipId).toLowerCase();
    const yes = !!principal &&
      principal === String(row.answeredSubject || '').toLowerCase();
    log.debug("Leaving AgentCarryOver.isPrincipal(). " + yes);
    return yes;
  }

  // A delegation as it is stored, whatever its state: whether it is live is
  // the chain's to decide at every door. Null where it is not there.
  private stored(id: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentCarryOver.stored().");
    const read = id ? this.deps.delegations().read(id) : null;
    log.debug("Leaving AgentCarryOver.stored(). " + !!(read && read.ok));
    return read && read.ok === true ? read.relationship : null;
  }

  // Whether every audience asked for is one the approval was given for, or
  // the service the transaction's resource is under.
  private within(asked: string[] | undefined, given: string[],
      resource: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentCarryOver.within().");
    const had = [].concat((given || []) as any).map(String);
    const out = [].concat((asked || []) as any).map(String)
      .every((one: string): boolean => had.indexOf(one) >= 0 ||
        this.deps.under(resource, one));
    log.debug("Leaving AgentCarryOver.within(). " + out);
    return out;
  }

  /**
   * Whether one agent is registered as another's gateway: an application
   * registered for an active OAuth client of the first lists, in
   * `oauthDownstreamDelegationActor`, an active OAuth client of the second, its
   * `urn:sts:client:` form, or its application.
   *
   * @param approved - the approved agent's identity (`agent:<uuid>`)
   * @param gateway - the asking agent's identity
   * @returns true when it is
   */
  gatewayOf(approved: string, gateway: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentCarryOver.gatewayOf().");
    const listed: string[] = [];
    this.clientsOf(approved).forEach((client: string): void => {
      const app = this.onlyFor(client);
      AgentCarryOver.listOf(app &&
        (app.fields || {}).oauthDownstreamDelegationActor)
        .forEach(function (one: string): void {
          listed.push(one);
        });
    });
    const names: string[] = [];
    if (listed.length) {
      this.clientsOf(gateway).forEach((client: string): void => {
        const app = this.onlyFor(client);
        names.push(client, CLIENT_URN + client);
        if (app && app.identifier) {
          names.push(String(app.identifier));
        }
      });
    }
    const out = listed.some(function (one: string): boolean {
      return names.indexOf(one) >= 0;
    });
    log.debug("Leaving AgentCarryOver.gatewayOf(). " + out);
    return out;
  }

  /**
   * Whether a client may present a token for an agent (#3683): one of the
   * agent's own active OAuth clients, or a gateway an application
   * registered for one of them lists in `oauthDownstreamDelegationActor`, by
   * its client_id, its `urn:sts:client:` form or its application's identifier.
   * The second is a gateway registered as an application, which stands in
   * for the agent; a gateway also registered as an agent presents its own
   * agent's token, and is the first.
   *
   * @param agent - the agent's identity (`agent:<uuid>`, or the uuid)
   * @param clientId - the client the token was issued to
   * @returns true when it may
   * @throws Error when the agent's credentials could not be read
   */
  presents(agent: string, clientId: string): boolean {
    const { log } = this.deps;
    log.debug("Entering AgentCarryOver.presents().");
    const own = this.clientsOf(agent);
    if (own.indexOf(clientId) >= 0) {
      log.debug("Leaving AgentCarryOver.presents(). Its own.");
      return true;
    }
    const app = this.onlyFor(clientId);
    const names = [clientId, CLIENT_URN + clientId].concat(
      app && app.identifier ? [String(app.identifier)] : []);
    const out = own.some((client: string): boolean => {
      const mine = this.onlyFor(client);
      return AgentCarryOver.listOf(mine && (mine.fields || {})
        .oauthDownstreamDelegationActor).some(function (one: string): boolean {
        return names.indexOf(one) >= 0;
      });
    });
    log.debug("Leaving AgentCarryOver.presents(). " + out);
    return out;
  }

  // The active OAuth clients of an agent. What cannot be read throws: the
  // caller answers that it could not be decided.
  private clientsOf(identity: string): string[] {
    const { log } = this.deps;
    log.debug("Entering AgentCarryOver.clientsOf().");
    const agents = this.deps.agents();
    const held = agents.one(String(identity).replace(/^agent:/, ''));
    if (!held) {
      log.debug("Leaving AgentCarryOver.clientsOf(). No agent.");
      return [];
    }
    const evidence = agents.evidenceOf(held);
    if (!evidence) {
      throw new Error('the credentials of an agent could not be read');
    }
    const out = [].concat(evidence.credentials || [])
      .filter(function (one: Json): boolean {
        return !!one && one.kind === 'oauth-client' &&
          one.status === 'active';
      }).map(function (one: Json): string {
        return String(one.ref);
      }).slice(0, CommonProperties.AGENT_CREDENTIAL_MAX);
    log.debug("Leaving AgentCarryOver.clientsOf(). " + out.length);
    return out;
  }

  // The one registered application that lists a client_id, or null: two
  // that list it leave it nobody's.
  private onlyFor(clientId: string): Json {
    const { log } = this.deps;
    log.debug("Entering AgentCarryOver.onlyFor().");
    const found = this.deps.applications().registeredForClientId(clientId);
    log.debug("Leaving AgentCarryOver.onlyFor(). " + found.length);
    return found.length === 1 ? found[0] : null;
  }

  // The values of an attribute, trimmed, with no empty one.
  private static listOf(value: unknown): string[] {
    helpers.log.debug("Entering AgentCarryOver.listOf().");
    helpers.log.debug("Leaving AgentCarryOver.listOf().");
    return ([] as unknown[]).concat(value == null ? [] : value)
      .map(function (one: unknown): string {
        return String(one == null ? '' : one).trim();
      }).filter(Boolean);
  }

  /**
   * Every member of a transaction, in one text: two are the same
   * transaction only when every member is.
   *
   * @param t - the transaction
   * @returns the text
   */
  static canonical(t: Json): string {
    helpers.log.debug("Entering AgentCarryOver.canonical().");
    const x = t || {};
    const details = Object.entries(x.details || {}).sort(function (a, b) {
      return a[0] < b[0] ? -1 : (a[0] > b[0] ? 1 : 0);
    });
    helpers.log.debug("Leaving AgentCarryOver.canonical().");
    return JSON.stringify([String(x.transaction_id || ''),
      [].concat(x.actions || []).map(String), String(x.identifier || ''),
      details, x.payee ? [String(x.payee), String(x.amount),
        String(x.currency)] : null]);
  }

  // A refusal the doors carry as their own.
  private static refusal(code: string, error: string, why: string,
      fault?: boolean): NotCarried {
    helpers.log.debug("Entering AgentCarryOver.refusal(). " + code);
    helpers.log.debug("Leaving AgentCarryOver.refusal().");
    return Object.assign({ ok: false as const, code: code, error: error,
      why: why }, fault ? { fault: true } : {});
  }
}

const shared = new AgentCarryOver();

/**
 * Whether a person's approval for an agent counts for its gateway's agent
 * (#3585).
 *
 * @namespace
 */
export = {
  AgentCarryOver: AgentCarryOver,
  SETTING: SETTING,
  carried: (query: CarryQuery): Carried | NotCarried | null =>
    shared.carried(query),
  gatewayOf: (approved: string, gateway: string): boolean =>
    shared.gatewayOf(approved, gateway),
  presents: (agent: string, clientId: string): boolean =>
    shared.presents(agent, clientId)
};
