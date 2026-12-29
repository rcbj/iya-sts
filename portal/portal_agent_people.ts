// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// portal/portal_agent_people.ts — FINDING THE PERSON A FORM ABOUT AGENTS
// ASKS FOR (#3322): the owner or operator of an agent host, and whom a hold
// is for. Nobody has to know a username by heart, or a directory name at all.
//
// It is `/portal/delegate`'s search (`portal_delegate.ts`, `lookUp()`), with
// its three characters, its ten native people, its audit row and its limit,
// behind a question of its own: it answers only somebody whom the
// access-control policy lets name a person on one of those forms. The search
// for a delegate cannot be asked instead, because it is off where delegation
// is, and an agent host is not about delegation.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import HttpStatus = require('../common/http_status');
import InstanceSlot = require('../common/instance_slot');
import ModelZod = require('../common/model_zod');
import PortalAgentDoor = require('./portal_agent_door');

type Json = any;
type AccountOperation = import('../types/account-api').AccountOperation;
type AccountContext = import('../types/account-api').AccountContext;
type AccountCaller = import('../types/account-api').AccountCaller;

const NOT_THEIRS = 'This is for the owners of an agent host and for the ' +
  'Agent Supervisors of the realm.';

interface PeopleDeps {
  log: typeof helpers.log;
  administration(): Json;
  hosts(): Json;
  delegate(): Json;
  credentials(): Json;
}

/**
 * The search behind the forms that name a person in the portal's agent pages.
 */
class PortalAgentPeople {
  /**
   * @param deps - the registers, the policy's gatherer and the logger
   */
  constructor(private readonly deps: PeopleDeps) {
    deps.log.debug("Entering PortalAgentPeople.constructor().");
    deps.log.debug("Leaving PortalAgentPeople.constructor().");
  }

  /**
   * The modules, each required when it is first asked.
   *
   * @returns the production dependency set
   */
  static defaultDeps(): PeopleDeps {
    helpers.log.debug("Entering PortalAgentPeople.defaultDeps().");
    helpers.log.debug("Leaving PortalAgentPeople.defaultDeps().");
    return {
      log: helpers.log,
      administration: (): Json => require('../common/agent_administration'),
      hosts: (): Json => require('../common/agent_hosts'),
      delegate: (): Json => require('./portal_delegate'),
      credentials: (): Json => require('../common/credentials')
    };
  }

  /**
   * Whether the policy lets this person name somebody: as a supervisor of the
   * realm's agents, or as an owner of an agent host. It is a preview, since
   * nothing is done yet: the form's own operation asks again.
   *
   * @param person - the caller, as the policy is asked about them
   * @returns whether they may search
   */
  mayName(person: Json): boolean {
    const { log } = this.deps;
    log.debug("Entering PortalAgentPeople.mayName().");
    const rules = this.deps.administration();
    // A supervisor is one by a relation, of the realm's agents or of a
    // host's (#3523): a standing alone no longer gives it.
    const yes = !rules.decide({ kind: 'agent', id: '', act: 'read',
      caller: person, relations: rules.supervision(person, 'agent', ''),
      state: [], preview: true }) ||
      this.deps.hosts().stewardedBy(person.keys || [])
        .some(function (host: Json): boolean {
          const held = rules.objectFacts(person, 'agent-host', host.id);
          return !rules.decide({ kind: 'agent-host', id: host.id,
            act: 'update', caller: person, relations: held.relations,
            state: held.state, attributes: ['operators'], preview: true });
        });
    log.debug("Leaving PortalAgentPeople.mayName(). " + yes);
    return yes;
  }

  /**
   * One search.
   *
   * @param ctx - the account API's helpers
   * @param req - the request
   * @param res - the response
   * @param caller - the signed-in person
   * @param query - the checked query
   * @returns a promise of nothing
   */
  async findSomebody(ctx: AccountContext, req: Json, res: Json,
               caller: AccountCaller, query: Json): Promise<unknown> {
    const { log } = this.deps;
    log.debug("Entering PortalAgentPeople.findSomebody().");
    if (!this.mayName(PortalAgentDoor.who(caller))) {
      log.debug("Leaving PortalAgentPeople.findSomebody(). Not theirs.");
      return ctx.refuse(res, HttpStatus.FORBIDDEN, 'STS-AGENT-0874',
                        NOT_THEIRS);
    }
    const out = await this.deps.delegate().lookUp(ctx, req, res, caller,
      query, { action: 'agent.people.search', bucket: 'portal-agent-people',
               looking: 'a person', page: 'the portal\'s agent pages',
               failed: 'portalAgents.people.failed',
               find: (typed: string): Json => this.deps.credentials()
                 .findDelegateCandidates(caller.username, typed) });
    log.debug("Leaving PortalAgentPeople.findSomebody().");
    return out;
  }

  /**
   * The operation, for `account-api/account_api.ts`.
   *
   * @param ctx - the account API's helpers
   * @returns the operations
   */
  accountOperations(ctx: AccountContext): AccountOperation[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering PortalAgentPeople.accountOperations().");
    const rows: AccountOperation[] = [
      { method: 'GET', path: ctx.BASE + '/agent-people',
        operationId: 'findAgentPeople', access: 'person',
        mirrors: 'GET ' + ctx.PORTAL + '/agent-people',
        query: ModelZod.query('account', 'findAgentPeople'),
        handler: function (req, res, caller: AccountCaller,
                           input): unknown {
          return self.findSomebody(ctx, req, res, caller, input.query);
        } }
    ];
    log.debug("Leaving PortalAgentPeople.accountOperations().");
    return rows;
  }
}

const slot = new InstanceSlot<PortalAgentPeople>(
  'portal/portal_agent_people',
  () => new PortalAgentPeople(PortalAgentPeople.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The search for a person on the portal's agent pages (#3322).
 * @namespace
 */
export = {
  PortalAgentPeople: PortalAgentPeople,
  installInstance: (instance: PortalAgentPeople): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  accountOperations: slot.forward('accountOperations')
};
