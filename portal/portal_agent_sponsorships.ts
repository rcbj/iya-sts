// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// portal/portal_agent_sponsorships.ts — THE AGENTS A PERSON IS ASKED TO
// ANSWER FOR (#3028, section 23).
//
// `/portal/agent-sponsorships`, drawn by `web_agent_sponsorships.ts` from the
// two operations here. It holds two lists:
//
//   * the open requests to take over from a sponsor who left
//     (`common/agent_handover.ts`), which this person accepts or declines;
//   * the agents this person is the deputy of, with what the directory says
//     of the owner. WHETHER A DEPUTY MAY ACT NOW IS NOT SAID HERE: the
//     access-control policy answers that when they act.
//
// THE PERSON IS THE TOKEN'S SUBJECT, and the policy is asked about each
// answer with the caller `agent_administration.ts` describes: an agent, or
// somebody holding a delegated token, answers nothing.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import ModelZod = require('../common/model_zod');
import HttpStatus = require('../common/http_status');
import PortalAgentDoor = require('./portal_agent_door');
import PortalProperties = require('./properties');

type Json = any;
type AccountOperation = import('../types/account-api').AccountOperation;
type AccountContext = import('../types/account-api').AccountContext;
type AccountCaller = import('../types/account-api').AccountCaller;

const PER_PAGE = PortalProperties.PER_PAGE;

const NOT_YOURS = 'There is no open request of yours with that id.';

// Refusals about what was sent. Any other is this service's own trouble.
const CALLERS = Object.freeze(['STS-AGENT-0518', 'STS-AGENT-0521',
  'STS-AGENT-0875']);

interface SponsorshipDeps {
  log: typeof helpers.log;
  handover: () => Json;
  agents: () => Json;
  governance: () => Json;
  administration: () => Json;
  /** The DN of the person who answers for the realm's agents, or ''. */
  accountable: () => string;
  errorCodes: { codeOf(target: object): string; tag(code: string): string };
}

/**
 * The signed-in person's sponsorship requests and deputyships (#3028).
 */
class PortalAgentSponsorships {
  /**
   * @param deps - the registers and the logger
   */
  constructor(private readonly deps: SponsorshipDeps) {
    deps.log.debug("Entering PortalAgentSponsorships.constructor().");
    deps.log.debug("Leaving PortalAgentSponsorships.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes. Each register is
   * required when it is first asked.
   *
   * @returns the production dependency set
   */
  static defaultDeps(): SponsorshipDeps {
    helpers.log.debug("Entering PortalAgentSponsorships.defaultDeps().");
    helpers.log.debug("Leaving PortalAgentSponsorships.defaultDeps().");
    return {
      log: helpers.log,
      handover: (): Json => require('../common/agent_handover'),
      agents: (): Json => require('../common/agents'),
      governance: (): Json => require('../common/agent_governance'),
      administration: (): Json => require('../common/agent_administration'),
      accountable: (): string =>
        require('../common/agent_accountability').accountable(),
      errorCodes: require('../common/error_codes')
    };
  }

  /**
   * One page of a list. A page past the end is the last one.
   *
   * @param all - the list
   * @param page - the page asked for, from 1
   * @returns the rows and where they are
   */
  static slice(all: Json[], page: unknown): { rows: Json[], paging: Json } {
    helpers.log.debug("Entering PortalAgentSponsorships.slice().");
    const pages = Math.max(1, Math.ceil(all.length / PER_PAGE));
    const asked = Math.floor(Number(page));
    const at = Math.min(pages, asked >= 1 ? asked : 1);
    helpers.log.debug("Leaving PortalAgentSponsorships.slice().");
    return { rows: all.slice((at - 1) * PER_PAGE, at * PER_PAGE),
             paging: { page: at, pages: pages, per: PER_PAGE,
                       total: all.length } };
  }

  /**
   * The name in a DN, for a person who is shown another's.
   *
   * @param dn - the DN
   * @returns its first value, or the DN
   */
  static nameIn(dn: string): string {
    helpers.log.debug("Entering PortalAgentSponsorships.nameIn().");
    const found = /^[A-Za-z]+=((?:\\.|[^,\\+])+)/.exec(String(dn || ''));
    helpers.log.debug("Leaving PortalAgentSponsorships.nameIn().");
    return found ? found[1].replace(/\\(.)/g, '$1') : String(dn || '');
  }

  /**
   * What the page draws.
   *
   * @param username - the signed-in person
   * @param query - `page` and `deputyPage`
   * @returns the view
   */
  view(username: string, query: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSponsorships.view().");
    const governance = this.deps.governance();
    const dn = username ? governance.dnOf(username) : '';
    const asked = PortalAgentSponsorships.slice(
      this.deps.handover().waitingFor(username), (query || {}).page);
    const deputy = PortalAgentSponsorships.slice(
      dn ? this.deps.agents().deputisedBy(dn) : [],
      (query || {}).deputyPage);
    log.debug("Leaving PortalAgentSponsorships.view(). " +
      asked.paging.total + ' ' + deputy.paging.total);
    return {
      kind: 'sponsorships',
      // The one person who signs the record of the realm's agents.
      accountable: !!dn && governance.keyOf(dn) ===
        governance.keyOf(this.deps.accountable()),
      rows: asked.rows.map(function (one: Json): Json {
        return { id: one.offer.id, agent: one.agent.identifier,
          agentName: one.agent.displayName || '',
          purpose: one.agent.purpose || '',
          from: PortalAgentSponsorships.nameIn(one.offer.from),
          at: one.offer.at };
      }),
      paging: asked.paging,
      deputies: deputy.rows.map(function (held: Json): Json {
        return { agent: held.identifier, agentName: held.displayName || '',
          lifecycle: held.lifecycle,
          owner: PortalAgentSponsorships.nameIn(held.owner),
          ownerState: governance.stateOf(held.owner) };
      }),
      deputyPaging: deputy.paging
    };
  }

  // Whether the policy lets this caller see their own requests. The refusal
  // is sent already where it does not.
  private admitted(ctx: AccountContext, res: Json,
                   caller: AccountCaller | null): boolean {
    const { log } = this.deps;
    log.debug("Entering PortalAgentSponsorships.admitted().");
    const yes = PortalAgentDoor.admit(ctx, res, {
      kind: 'agent-sponsorship', id: '', act: 'list',
      caller: PortalAgentDoor.who(caller) });
    log.debug("Leaving PortalAgentSponsorships.admitted(). " + yes);
    return yes;
  }

  /**
   * Accepts or declines one request.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param caller - the gate's caller
   * @param body - `{ id, action }`
   * @returns the answer
   */
  private async answer(ctx: AccountContext, res: Json,
                       caller: AccountCaller | null, body: Json):
      Promise<unknown> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering PortalAgentSponsorships.answer().");
    const username = String((caller && caller.username) || '');
    if (!this.admitted(ctx, res, caller)) {
      log.debug("Leaving PortalAgentSponsorships.answer(). Not a person's.");
      return undefined;
    }
    const accept = body.action === 'accept';
    const result = await this.deps.handover().answer(
      this.deps.administration().fromPortal(caller), body.id, accept);
    if (!result || result.ok !== true) {
      const code = errorCodes.codeOf(result || {}) || 'STS-AGENT-0705';
      log.debug("Leaving PortalAgentSponsorships.answer(). " + code);
      return ctx.refuse(res, code === 'STS-AGENT-0703' ?
        HttpStatus.NOT_FOUND : CALLERS.indexOf(code) >= 0 ?
          HttpStatus.FORBIDDEN : HttpStatus.SERVICE_UNAVAILABLE, code,
        ((result && result.errors) || [NOT_YOURS])[0]);
    }
    log.debug("Leaving PortalAgentSponsorships.answer().");
    return ctx.json(res, 200, { ok: true,
      message: ctx.translatorFor(username).text(accept ?
        'portalAgents.sponsorship.accepted' :
        'portalAgents.sponsorship.declined'),
      view: this.view(username, {}) });
  }

  /**
   * The operations, for `account-api/account_api.ts`.
   *
   * @param ctx - the account API's helpers
   * @returns the operations
   */
  accountOperations(ctx: AccountContext): AccountOperation[] {
    const { log, errorCodes } = this.deps;
    const self = this;
    log.debug("Entering PortalAgentSponsorships.accountOperations().");
    const rows: AccountOperation[] = [
      { method: 'GET', path: ctx.BASE + '/agent-sponsorships',
        operationId: 'getOwnAgentSponsorships',
        tag: 'Agent sponsorships', access: 'person',
        mirrors: 'GET ' + ctx.PORTAL + '/agent-sponsorships',
        query: ModelZod.query('account', 'getOwnAgentSponsorships'),
        handler: function (_req, res, caller, input): unknown {
          return self.admitted(ctx, res, caller) ? ctx.json(res, 200,
            self.view(String((caller && caller.username) || ''),
              (input && input.query) || {})) : undefined;
        } },
      { method: 'POST', path: ctx.BASE + '/agent-sponsorships',
        operationId: 'answerAgentSponsorship',
        tag: 'Agent sponsorships', access: 'person',
        mirrors: 'POST ' + ctx.PORTAL + '/agent-sponsorships',
        body: ModelZod.body('account', 'answerAgentSponsorship'),
        recentAuthRefused: true,
        // Accepting makes the person answer for the agent.
        recentAuthFor: function (body): boolean {
          return String((body || {}).action || '') === 'accept';
        },
        handler: function (_req, res, caller, input): unknown {
          return self.answer(ctx, res, caller, input.body)
            .catch(function (e: unknown): unknown {
              log.error(errorCodes.tag('STS-AGENT-0705') +
                'agents: an answer to a sponsorship request threw: ' +
                ((e && (e as Error).message) || e));
              return ctx.refuse(res, HttpStatus.SERVICE_UNAVAILABLE,
                'STS-AGENT-0705',
                'The answer could not be stored. Send it again.');
            });
        } }
    ];
    log.debug("Leaving PortalAgentSponsorships.accountOperations().");
    return rows;
  }
}

const slot = new InstanceSlot<PortalAgentSponsorships>(
  'portal/portal_agent_sponsorships',
  () => new PortalAgentSponsorships(PortalAgentSponsorships.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The signed-in person's sponsorship requests and deputyships (#3028).
 * @namespace
 */
export = {
  PortalAgentSponsorships: PortalAgentSponsorships,
  installInstance: (instance: PortalAgentSponsorships): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  view: slot.forward('view'),
  accountOperations: slot.forward('accountOperations')
};
