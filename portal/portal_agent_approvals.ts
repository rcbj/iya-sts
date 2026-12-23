// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// portal/portal_agent_approvals.ts — APPROVAL TASKS AND NOTIFICATIONS
// (#3028).
//
// `/portal/agent-approvals` is the transactions that wait for the signed-in
// person (`common/agent_approvals.ts`), and where they approve or deny one.
// `/portal/agent-notifications` is what they are told. Each page is twenty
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

import nodeCrypto = require('crypto');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import ModelZod = require('../common/model_zod');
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

interface ApprovalRow {
  id: string;
  subject: string;
  summary: string;
  at: string;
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
 * The approval tasks and the notifications of the signed-in person
 * (#3028). Each list is its own account operation.
 */
class PortalAgentApprovals {
  private readonly notices: ApprovalRow[] = [];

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
   * Keeps one row for a person the server already named. An empty
   * subject is not stored: it would match a caller the gate did not
   * resolve.
   *
   * @param list - the notices
   * @param subject - the username or the token subject
   * @param fields - `id` and `summary`, when the caller has them
   * @returns the row that was kept, or an empty row
   */
  private keep(list: ApprovalRow[], subject: string,
               fields: Json): ApprovalRow {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.keep().");
    const who = String(subject || '').trim();
    if (!who) {
      log.debug("Leaving PortalAgentApprovals.keep(). No subject.");
      return { id: '', subject: '', summary: '', at: '' };
    }
    const given = fields && typeof fields.id === 'string' ?
      fields.id.trim() : '';
    const row: ApprovalRow = {
      id: given || nodeCrypto.randomUUID(),
      subject: who,
      summary: String((fields && fields.summary) || '').slice(0, 256),
      at: new Date().toISOString()
    };
    list.push(row);
    log.debug("Leaving PortalAgentApprovals.keep().");
    return row;
  }

  /**
   * Records one notification for a person. Not an HTTP door.
   *
   * @param subject - the username or the token subject
   * @param fields - `id` and `summary`
   * @returns the row
   */
  recordNotice(subject: string, fields: Json): ApprovalRow {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.recordNotice().");
    const row = this.keep(this.notices, subject, fields || {});
    log.debug("Leaving PortalAgentApprovals.recordNotice().");
    return row;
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
   * @param kind - `tasks` or `notices`
   * @param caller - the signed-in person
   * @param query - `page`
   * @returns `{ kind, rows, paging }`
   */
  private page(kind: string, caller: AccountCaller | null,
               query: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.page(). " + kind);
    const username = caller ? String(caller.username || '') : '';
    const sub = caller ? String(caller.sub || '') : '';
    let mine: Json[] = [];
    if (kind === 'tasks') {
      mine = username ? this.deps.approvals().waitingFor(username) : [];
    } else if (username || sub) {
      mine = this.notices.filter(function (row: ApprovalRow): boolean {
        return row.subject === username ||
          (sub !== '' && row.subject === sub);
      });
    }
    const pages = Math.max(1, Math.ceil(mine.length / PER_PAGE));
    const asked = this.pageOf(query);
    const at = Math.min(pages, asked);
    const self = this;
    const shown = mine.slice((at - 1) * PER_PAGE, at * PER_PAGE)
      .map(function (row: Json): Json {
        return kind === 'tasks' ? self.task(row) : row;
      });
    const standing = kind === 'tasks' && username
      ? this.repeating(username) : [];
    log.debug("Leaving PortalAgentApprovals.page(). " +
      mine.length + " row(s).");
    return Object.assign({
      kind: kind,
      rows: shown,
      paging: { page: at, pages: pages, per: PER_PAGE,
                total: mine.length }
    }, kind === 'tasks' ? {
      standing: standing.slice(0, STANDING_SHOWN).map(
        function (row: Json): Json {
          return self.standingRow(row);
        }),
      standingTotal: standing.length
    } : {});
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
   * Whether the caller's token is a person's own. A register that cannot
   * say which client is an agent's is a no.
   *
   * @param caller - the gate's caller
   * @returns true for a person signed in through an ordinary client
   */
  private isPersonsOwn(caller: AccountCaller): boolean {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.isPersonsOwn().");
    let yes = false;
    try {
      const owner = caller.clientId
        ? this.deps.agents().agentForOauthClient(caller.clientId) : null;
      yes = !!owner && owner.ok === true && !owner.agentId &&
        caller.delegated === false;
    } catch (e) {
      log.debug("Caught in PortalAgentApprovals.isPersonsOwn(): " +
        ((e && (e as Error).message) || e));
    }
    log.debug("Leaving PortalAgentApprovals.isPersonsOwn(). " + yes);
    return yes;
  }

  /**
   * The sign-in an approval needs, or null when the session proved it.
   *
   * @param request - the request, as `requestFor()` answers it
   * @param signOn - the sign-on session behind the token, or null
   * @returns `{ acrValues, prompt, maxAge }`, or null
   */
  private signInNeeded(request: Json, signOn: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.signInNeeded().");
    const acr = request.approval === 'webauthn' ? ['phr'] : [];
    const maxAge = this.deps.setting('agents.approvalAuthenticationAgeS');
    // No session proves nothing, whatever the policy asks.
    const met = !!signOn && this.deps.stepUp().assessSession(
      { acrValues: acr, maxAge: maxAge }, signOn).met === true;
    log.debug("Leaving PortalAgentApprovals.signInNeeded(). " + !met);
    return met ? null
      : { acrValues: acr.join(' '), prompt: 'login', maxAge: maxAge };
  }

  /**
   * POST: revokes a standing approval of the person's.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param id - the standing approval
   * @returns the answer
   */
  private async revoke(ctx: AccountContext, res: Json,
                       caller: AccountCaller, id: string):
                       Promise<unknown> {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.revoke().");
    const mine = this.repeating(caller.username).some(
      function (row: Json): boolean {
        return row.id === id;
      });
    // What is somebody else's is not there, for this person.
    const done = await this.deps.standing().revoke(mine ? id : '',
      caller.username);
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
    if (!this.isPersonsOwn(caller)) {
      log.debug("Leaving PortalAgentApprovals.answer(). An agent's token.");
      return ctx.refuse(res, HttpStatus.FORBIDDEN, 'STS-AGENT-0504',
        'An agent cannot answer. Sign in to the user portal yourself.');
    }
    if (body.action === 'revoke') {
      log.debug("Leaving PortalAgentApprovals.answer(). A revocation.");
      return this.revoke(ctx, res, caller, body.id);
    }
    const approvals = this.deps.approvals();
    const approve = body.action === 'approve';
    const request = approve
      ? approvals.requestFor(body.id, caller.username) : null;
    const needed = request ? this.signInNeeded(request, caller.signOn)
      : null;
    if (needed) {
      log.debug("Leaving PortalAgentApprovals.answer(). Sign in again.");
      return ctx.refuse(res, HttpStatus.FORBIDDEN, 'STS-AGENT-0503',
        'Approving this transaction needs a recent sign-in' +
        (needed.acrValues ? ' with a passkey or a security key' : '') +
        '. Sign in again, then approve it.', { stepUp: needed });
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
          return ctx.json(res, 200,
            self.page('tasks', caller, query));
        } },
      { method: 'POST', path: ctx.BASE + '/agent-approvals',
        operationId: 'answerAgentApproval',
        tag: 'Approval tasks', access: 'person',
        mirrors: 'POST ' + ctx.PORTAL + '/agent-approvals',
        body: ModelZod.body('account', 'answerAgentApproval'),
        handler: function (_req, res, caller, input): unknown {
          return self.answer(ctx, res, caller as AccountCaller,
            (input && input.body) || {});
        } },
      { method: 'GET', path: ctx.BASE + '/agent-notifications',
        operationId: 'getAgentNotifications',
        tag: 'Notifications', access: 'person',
        mirrors: 'GET ' + ctx.PORTAL + '/agent-notifications',
        query: querySchema('getAgentNotifications'),
        handler: function (req, res, caller, input): unknown {
          const query = (input && input.query) ||
            (req && req.query) || {};
          return ctx.json(res, 200,
            self.page('notices', caller, query));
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
 * Approval tasks and notifications for the signed-in person (#3028).
 * @namespace
 */
export = {
  PortalAgentApprovals: PortalAgentApprovals,
  installInstance: (instance: PortalAgentApprovals): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  accountOperations: slot.forward('accountOperations')
};
