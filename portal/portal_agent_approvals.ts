// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// portal/portal_agent_approvals.ts — APPROVAL TASKS (#3028).
//
// `/portal/agent-approvals` is the transactions that wait for the signed-in
// person (`common/agent_approvals.ts`), and where they approve or deny one.
// What they were told is `portal_agent_notices.ts`. A page is twenty
// rows. CIBA stays on `/portal/ciba`, and AuthZEN access requests on
// `/portal/access-requests`.
//
// THE PERSON IS THE TOKEN'S, and a form names a request. The query and the
// body do not say whose list this is. A request that was not put to this
// person is refused as one that does not exist.
//
// AN AGENT NEVER ANSWERS. A token issued to an agent's own client, or one
// that names an agent or a delegation, is refused whoever its subject is: a
// delegation can carry `account:manage`, and the subject of its token is the
// very person who has to approve.
//
// AN APPROVAL NEEDS A RECENT SIGN-IN, and a phishing-resistant one where the
// delegation says `webauthn`. What the session proved is read from the
// sign-on session, never from the request. A denial needs neither: it stops
// something, and nobody should have to sign in again to do that.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import ModelZod = require('../common/model_zod');
import PortalAgentDoor = require('./portal_agent_door');
import PortalProperties = require('./properties');
import HttpStatus = require('../common/http_status');

type Json = any;
type AccountOperation = import('../types/account-api').AccountOperation;
type AccountContext = import('../types/account-api').AccountContext;
type AccountCaller = import('../types/account-api').AccountCaller;

const PER_PAGE = PortalProperties.PER_PAGE;

// The standing approvals the page draws.
const STANDING_SHOWN = 50;

interface ApprovalDeps {
  log: { debug(message: string): void };
  approvals: () => Json;
  standing: () => Json;
  agents: () => Json;
  stepUp: () => Json;
  authn: () => Json;
  setting: (key: string) => number;
}

// The query the served account document will state, once
// `models/api/agent_portal.tsp` is imported and the document is
// regenerated. Until then ModelZod throws, and a string `page` is
// enough for the handler to clamp.
function querySchema(operationId: string): Json {
  helpers.log.debug("Entering querySchema().");
  let out: Json = null;
  try {
    out = ModelZod.query('account', operationId);
  } catch (e) {
    helpers.log.debug("Caught in querySchema(): " +
      ((e && e.message) || e));
    const zod = require('zod');
    out = zod.object({ page: zod.string().optional() });
  }
  helpers.log.debug("Leaving querySchema().");
  return out;
}

/**
 * The approval tasks of the signed-in person (#3028).
 */
class PortalAgentApprovals {
  /**
   * Builds the module over its logger.
   *
   * @param deps - the logger
   */
  constructor(private readonly deps: ApprovalDeps) {
    deps.log.debug("Entering PortalAgentApprovals.constructor().");
    deps.log.debug("Leaving PortalAgentApprovals.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes.
   *
   * @returns the production dependency set
   */
  static defaultDeps(): ApprovalDeps {
    helpers.log.debug(
      "Entering PortalAgentApprovals.defaultDeps().");
    helpers.log.debug(
      "Leaving PortalAgentApprovals.defaultDeps().");
    return {
      log: helpers.log,
      approvals: (): Json => require('../common/agent_approvals'),
      standing: (): Json => require('../common/agent_standing'),
      agents: (): Json => require('../common/agents'),
      stepUp: (): Json => require('../oauth-oidc/step_up'),
      authn: (): Json => require('../authn/authn'),
      setting: (key: string): number =>
        Number(require('../common/config').value(key))
    };
  }

  /**
   * The page number a query asked for, at least 1.
   *
   * @param query - the operation's query
   * @returns the page
   */
  private pageOf(query: Json): number {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.pageOf().");
    const raw = query && query.page;
    const n = Number(raw);
    let at = 1;
    if (Number.isFinite(n) && n >= 1) {
      at = Math.floor(n);
    }
    log.debug("Leaving PortalAgentApprovals.pageOf().");
    return at;
  }

  /**
   * One page of the rows that name this person, and nobody else.
   *
   * @param caller - the signed-in person
   * @param query - `page`
   * @returns `{ kind, rows, paging }`
   */
  private page(caller: AccountCaller | null, query: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.page().");
    const username = caller ? String(caller.username || '') : '';
    const mine: Json[] = username
      ? this.deps.approvals().waitingFor(username) : [];
    const pages = Math.max(1, Math.ceil(mine.length / PER_PAGE));
    const asked = this.pageOf(query);
    const at = Math.min(pages, asked);
    const self = this;
    const shown = mine.slice((at - 1) * PER_PAGE, at * PER_PAGE)
      .map(function (row: Json): Json {
        return self.task(row);
      });
    const standing = username
      ? this.repeating(username) : [];
    log.debug("Leaving PortalAgentApprovals.page(). " +
      mine.length + " row(s).");
    return Object.assign({
      kind: 'tasks',
      rows: shown,
      paging: { page: at, pages: pages, per: PER_PAGE,
                total: mine.length }
    }, {
      standing: standing.slice(0, STANDING_SHOWN).map(
        function (row: Json): Json {
          return self.standingRow(row);
        }),
      standingTotal: standing.length
    });
  }

  /**
   * One request, with the agent's name and what may be let repeat.
   *
   * @param row - the request
   * @returns the row the page draws
   */
  private task(row: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.task().");
    const repeat = row.state === 'pending'
      ? this.deps.approvals().offer(row.agentId) : null;
    log.debug("Leaving PortalAgentApprovals.task().");
    return Object.assign({ agentName: this.nameOf(row.agentId) }, row,
      repeat ? { repeat: repeat } : {});
  }

  /**
   * The standing approvals still good that a person gave, or that let an
   * agent act for them.
   *
   * @param username - the person
   * @returns the approvals, newest first
   */
  private repeating(username: string): Json[] {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.repeating().");
    const out = this.deps.standing().listFor(username).filter(
      function (row: Json): boolean {
        return row.state === 'active';
      });
    log.debug("Leaving PortalAgentApprovals.repeating(). " + out.length);
    return out;
  }

  // The members the portal shows of a standing approval.
  private standingRow(row: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.standingRow().");
    log.debug("Leaving PortalAgentApprovals.standingRow().");
    return {
      id: row.id, agentId: row.agentId, agentName: this.nameOf(row.agentId),
      relationshipId: row.relationshipId, operation: row.operation,
      resource: row.resource, limits: row.limits, scopes: row.scopes,
      audiences: row.audiences, chosenBy: row.chosenBy, runs: row.runs,
      maxRuns: row.maxRuns, at: row.at, endsAt: row.endsAt
    };
  }

  /**
   * The name an agent is registered under, or ''. The row carries its id.
   *
   * @param agentId - the agent
   * @returns the name
   */
  private nameOf(agentId: string): string {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.nameOf().");
    let out = '';
    try {
      const found = this.deps.agents().list({
        agent: String(agentId).replace(/^urn:uuid:/i, '') });
      out = String((found && found.agent && found.agent.displayName) || '');
    } catch (e) {
      // The row is drawn by the agent's id.
      log.debug("Caught in PortalAgentApprovals.nameOf(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving PortalAgentApprovals.nameOf().");
    return out;
  }

  /**
   * What the sign-on session proved, for the policy's rule about approvals.
   * No session proves nothing.
   *
   * @param signOn - the sign-on session behind the token, or null
   * @returns `{ age, limit, classes }`
   */
  private signIn(signOn: Json):
      { age: number | null, limit: number, classes: string[] } {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.signIn().");
    const limit = this.deps.setting('agents.approvalAuthenticationAgeS');
    const out = { age: null as number | null, limit: limit,
      classes: [] as string[] };
    if (signOn) {
      const steps = this.deps.stepUp();
      const elapsed = steps.assessSession({ acrValues: [], maxAge: limit },
        signOn).elapsed;
      out.age = Number.isFinite(elapsed) ? elapsed : null;
      if (steps.assessSession({ acrValues: ['phr'], maxAge: null },
        signOn).met === true) {
        out.classes.push('phr');
      }
    }
    log.debug("Leaving PortalAgentApprovals.signIn().");
    return out;
  }

  /**
   * POST: revokes a standing approval of the person's.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param who - them, as the policy is asked about them
   * @param id - the standing approval
   * @returns the answer
   */
  private async revoke(ctx: AccountContext, res: Json,
                       caller: AccountCaller, who: Json, id: string):
                       Promise<unknown> {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.revoke().");
    const row = this.repeating(caller.username).filter(
      function (one: Json): boolean {
        return one.id === id;
      })[0];
    if (!PortalAgentDoor.admit(ctx, res, { kind: 'agent-standing', id: id,
      act: 'revoke', caller: who, relations: !row ? [] :
        [row.chosenBy === caller.username ? 'giver' : 'held-person'] })) {
      log.debug("Leaving PortalAgentApprovals.revoke(). Not permitted.");
      return undefined;
    }
    const done = await this.deps.standing().revoke(id, caller.username);
    if (done.ok !== true) {
      log.debug("Leaving PortalAgentApprovals.revoke(). Refused.");
      const code = ctx.errorCodes.codeOf(done) || 'STS-AGENT-0206';
      // error-code: none — the engine's own code, read off the refusal
      return ctx.refuse(res, code === 'STS-AGENT-0213'
        ? HttpStatus.SERVICE_UNAVAILABLE : HttpStatus.BAD_REQUEST, code,
        done.errors);
    }
    log.debug("Leaving PortalAgentApprovals.revoke().");
    return ctx.json(res, 200, { ok: true,
      message: ctx.translatorFor(caller.username)
        .text('portalAgents.standing.revoked') });
  }

  /**
   * What a person asked to let repeat, or null. A form sends text: a whole
   * number becomes one, and anything else stays what it was, to be refused.
   *
   * @param body - the checked body
   * @returns `{ days, runs, limits }`, or null
   */
  private repeatOf(body: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.repeatOf().");
    const whole = function (value: Json): Json {
      return value === undefined || value === '' ? undefined
        : (/^[0-9]{1,8}$/.test(String(value)) ? Number(value) : value);
    };
    log.debug("Leaving PortalAgentApprovals.repeatOf().");
    return body.standing === 'yes' ? { days: whole(body.days),
      runs: whole(body.runs), limits: body.limits } : null;
  }

  /**
   * POST: the person's answer to one request.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param body - the checked body: `action` and `id`
   * @returns the answer
   */
  private async answer(ctx: AccountContext, res: Json,
                       caller: AccountCaller, body: Json):
                       Promise<unknown> {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.answer().");
    const who = PortalAgentDoor.who(caller);
    if (!PortalAgentDoor.admit(ctx, res, { kind: 'agent-approval', id: '',
      act: 'list', caller: who })) {
      log.debug("Leaving PortalAgentApprovals.answer(). Not a person's.");
      return undefined;
    }
    if (body.action === 'revoke') {
      log.debug("Leaving PortalAgentApprovals.answer(). A revocation.");
      return this.revoke(ctx, res, caller, who, body.id);
    }
    const approvals = this.deps.approvals();
    const approve = body.action === 'approve';
    // Null is a request that is not theirs, is over or was answered, and
    // the engine below says which.
    const request = approvals.requestFor(body.id, caller.username);
    const acr = request && request.approval === 'webauthn' ? 'phr' : '';
    const signIn = this.signIn(caller.signOn);
    if (request && !PortalAgentDoor.admit(ctx, res, {
      kind: 'agent-approval', id: request.id, caller: who,
      act: approve ? 'approve'
        : (request.state === 'approved' ? 'withdraw' : 'deny'),
      relations: ['approver'], state: [request.state],
      approval: request.approval, signIn: signIn,
      codes: { 'sign-in': ['STS-AGENT-0503',
        'Approving this transaction needs a recent sign-in' +
        (acr ? ' with a passkey or a security key' : '') +
        '. Sign in again, then approve it.'] }
    }, function (code: string): Json {
      return code !== 'STS-AGENT-0503' ? {} : { stepUp: {
        acrValues: acr, prompt: 'login', maxAge: signIn.limit } };
    })) {
      log.debug("Leaving PortalAgentApprovals.answer(). Not permitted.");
      return undefined;
    }
    const proved = this.deps.authn().sessionView(caller.signOn || {});
    const answered = await approvals.answer(body.id, caller.username,
      approve, { amr: proved.methods || [],
                 standing: this.repeatOf(body) });
    if (answered.ok !== true) {
      const code = ctx.errorCodes.codeOf(answered) || 'STS-AGENT-0499';
      const unsaved = code === 'STS-AGENT-0501';
      if (unsaved) {
        res.set('Retry-After',
          String(PortalProperties.ANSWER_RETRY_AFTER_S));
      }
      log.debug("Leaving PortalAgentApprovals.answer(). Refused.");
      // error-code: none — the engine's own code, read off the refusal
      return ctx.refuse(res, unsaved ? HttpStatus.SERVICE_UNAVAILABLE
        : HttpStatus.BAD_REQUEST, code, answered.errors);
    }
    const t = ctx.translatorFor(caller.username);
    log.debug("Leaving PortalAgentApprovals.answer(). " + answered.state);
    const given = answered.standing;
    return ctx.json(res, 200, { ok: true, message: given
      ? t.text('portalAgents.standing.given', { runs: given.maxRuns,
        until: t.date(Date.parse(given.endsAt)) }) : approve
      ? t.text('portalAgents.approvals.approved')
      : t.text('portalAgents.approvals.denied') });
  }

  /**
   * The operations, for `account-api/account_api.ts`.
   *
   * @param ctx - the account API's helpers
   * @returns the operations
   */
  accountOperations(ctx: AccountContext): AccountOperation[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering PortalAgentApprovals.accountOperations().");
    const rows: AccountOperation[] = [
      { method: 'GET', path: ctx.BASE + '/agent-approvals',
        operationId: 'getAgentApprovalTasks',
        tag: 'Approval tasks', access: 'person',
        mirrors: 'GET ' + ctx.PORTAL + '/agent-approvals',
        query: querySchema('getAgentApprovalTasks'),
        handler: function (req, res, caller, input): unknown {
          const query = (input && input.query) ||
            (req && req.query) || {};
          return PortalAgentDoor.admit(ctx, res, { kind: 'agent-approval',
            id: '', act: 'list', caller: PortalAgentDoor.who(caller) })
            ? ctx.json(res, 200, self.page(caller, query)) : undefined;
        } },
      { method: 'POST', path: ctx.BASE + '/agent-approvals',
        operationId: 'answerAgentApproval',
        tag: 'Approval tasks', access: 'person',
        mirrors: 'POST ' + ctx.PORTAL + '/agent-approvals',
        body: ModelZod.body('account', 'answerAgentApproval'),
        handler: function (_req, res, caller, input): unknown {
          return self.answer(ctx, res, caller as AccountCaller,
            (input && input.body) || {});
        } }
    ];
    log.debug("Leaving PortalAgentApprovals.accountOperations().");
    return rows;
  }
}

const slot = new InstanceSlot<PortalAgentApprovals>(
  'portal/portal_agent_approvals',
  () => new PortalAgentApprovals(PortalAgentApprovals.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * Approval tasks for the signed-in person (#3028).
 * @namespace
 */
export = {
  PortalAgentApprovals: PortalAgentApprovals,
  installInstance: (instance: PortalAgentApprovals): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  accountOperations: slot.forward('accountOperations')
};
