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
// WHO MAY ANSWER IS THE ACCESS-CONTROL POLICY'S (`agent_administration.ts`):
// an approver, with a recent sign-in to approve, and a phishing-resistant one
// where the delegation says `webauthn`. A denial needs neither: it stops
// something, and nobody should have to sign in again to do that. What the
// session proved is read from the sign-on session, never from the request.
//
// IN A SERVICE OF SEVERAL CELLS a request stays in the cell the agent asked in
// and the portal is the person's home (#3259): `common/cell_approvals.ts` asks
// the others for theirs, and carries an answer to the one that holds the row.
// `decided()` is what every cell does with an answer.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import ModelZod = require('../common/model_zod');
import PortalProperties = require('./properties');
import HttpStatus = require('../common/http_status');
import errorCodes = require('../common/error_codes');

type Json = any;
type AccountOperation = import('../types/account-api').AccountOperation;
type AccountContext = import('../types/account-api').AccountContext;
type AccountCaller = import('../types/account-api').AccountCaller;

const PER_PAGE = PortalProperties.PER_PAGE;

// The standing approvals the page draws.
const STANDING_SHOWN = 50;

// The refusals that are no matter of who asks: the request is not there for
// this person, or is over. The rest are 403.
const OVER = ['STS-AGENT-0206', 'STS-AGENT-0494', 'STS-AGENT-0499',
              'STS-AGENT-0500'];

// The refusals where nothing was recorded because a store could not be
// asked, or the register could not say who was asking (#539).
const UNSAVED = ['STS-AGENT-0501', 'STS-AGENT-0213', 'STS-AGENT-0519',
                 'STS-AGENT-0746'];

interface ApprovalDeps {
  log: { debug(message: string): void };
  approvals: () => Json;
  standing: () => Json;
  agents: () => Json;
  stepUp: () => Json;
  authn: () => Json;
  administration: () => Json;
  // What the other cells of the service hold (#3259).
  cells: () => Json;
  errorCodes: typeof errorCodes;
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
      administration: (): Json => require('../common/agent_administration'),
      cells: (): Json => require('../common/cell_approvals'),
      errorCodes: errorCodes,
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
   * The pager of a list, at a page there is.
   *
   * @param total - how many rows there are
   * @param asked - the page that was asked for
   * @returns `{ page, pages, per, total }`
   */
  pagingOf(total: number, asked: unknown): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.pagingOf().");
    const pages = Math.max(1, Math.ceil(total / PER_PAGE));
    log.debug("Leaving PortalAgentApprovals.pagingOf().");
    return { page: Math.min(pages, this.pageOf({ page: asked })),
             pages: pages, per: PER_PAGE, total: total };
  }

  /**
   * What this cell holds for a person: the requests that wait for them, and
   * the standing approvals that are still good.
   *
   * @param username - the person
   * @returns `{ rows, standing }`, neither drawn
   */
  held(username: string): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.held().");
    log.debug("Leaving PortalAgentApprovals.held().");
    return { rows: username ? this.deps.approvals().waitingFor(username) : [],
             standing: username ? this.repeating(username) : [] };
  }

  /**
   * Why the policy does not let a caller read their list, or null.
   *
   * @param who - the caller, as `agent_administration.ts` describes them
   * @returns the refusal, or null
   */
  mayList(who: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.mayList().");
    log.debug("Leaving PortalAgentApprovals.mayList().");
    return this.deps.administration().decide({ kind: 'agent-approval',
      id: '', act: 'list', caller: who });
  }

  // The person, as the other cells are asked about them (#3259).
  private askerOf(caller: AccountCaller, who: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.askerOf().");
    const claims = (caller as Json).claims;
    log.debug("Leaving PortalAgentApprovals.askerOf().");
    return { subject: /^urn:uuid:/i.test(String(caller.sub || ''))
      ? String(caller.sub) : '', username: caller.username,
    clientId: String(caller.clientId || ''),
    parties: this.deps.agents().Agents.partiesOf(claims).concat(
      caller.parties || []),
    delegated: who.kind === 'delegated' || caller.delegated === true };
  }

  /**
   * How many of a person's requests wait for an answer.
   *
   * @param rows - `waitingFor()`'s
   * @returns the number
   */
  static pending(rows: Json[]): number {
    helpers.log.debug("Entering PortalAgentApprovals.pending().");
    const out = rows.filter((row: Json) => row.state === 'pending').length;
    helpers.log.debug("Leaving PortalAgentApprovals.pending(). " + out);
    return out;
  }

  /**
   * One page of the rows that name this person, and nobody else: this cell's
   * and, in a service of several, those of every cell that says so.
   *
   * @param caller - the signed-in person
   * @param query - `page`
   * @param who - the same, as the policy is told it
   * @returns a promise of `{ kind, rows, paging }`
   */
  private async page(caller: AccountCaller, query: Json, who: Json):
      Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.page().");
    const mine = this.held(caller.username);
    const far = await this.deps.cells().waiting(this.askerOf(caller, who));
    const order = function (x: Json, y: Json): number {
      return x.id < y.id ? -1 : (x.id > y.id ? 1 : 0);
    };
    const rows = mine.rows.concat(far.rows).sort(function (x: Json, y: Json) {
      return Date.parse(x.at) - Date.parse(y.at) || order(x, y);
    });
    const standing = mine.standing.concat(far.standing).sort(
      function (x: Json, y: Json) {
        return Date.parse(y.at) - Date.parse(x.at) || order(x, y);
      });
    const paging = this.pagingOf(rows.length, query && query.page);
    const self = this;
    log.debug("Leaving PortalAgentApprovals.page(). " +
      rows.length + " row(s).");
    // What another cell holds is drawn there.
    return Object.assign({
      kind: 'tasks',
      rows: rows.slice((paging.page - 1) * PER_PAGE, paging.page * PER_PAGE)
        .map(function (row: Json): Json {
          return row.region ? row : self.task(row);
        }),
      // A request that was approved and not used is listed, to be
      // withdrawn, and waits for nobody.
      waiting: PortalAgentApprovals.pending(rows),
      paging: paging,
      standing: standing.slice(0, STANDING_SHOWN).map(
        function (row: Json): Json {
          return row.region ? row : self.standingRow(row);
        }),
      standingTotal: mine.standing.length + far.standingTotal
    }, far.elsewhere.length ? { elsewhere: far.elsewhere } : {});
  }

  /**
   * One request, with the agent's name and what may be let repeat.
   *
   * @param row - the request
   * @returns the row the page draws
   */
  task(row: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.task().");
    const self = this;
    const repeat = row.state === 'pending'
      ? this.deps.approvals().offer(row) : null;
    log.debug("Leaving PortalAgentApprovals.task().");
    return Object.assign({ agentName: this.nameOf(row.agentId) }, row, {
      agents: row.agents.map(function (id: string): Json {
        return { id: id, name: self.nameOf(id) };
      }) }, repeat ? { repeat: repeat } : {});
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

  /**
   * The members the portal shows of a standing approval.
   *
   * @param row - the standing approval
   * @returns the row the page draws
   */
  standingRow(row: Json): Json {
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
   * What the sign-on session behind the token proved, for the policy. No
   * session proved nothing.
   *
   * @param signOn - the sign-on session, or null
   * @returns `{ age, limit, classes }`, the ages in seconds
   */
  private signInOf(signOn: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.signInOf().");
    const assessed = signOn ? this.deps.stepUp().assessSession(
      { acrValues: ['phr'], maxAge: null }, signOn) : null;
    log.debug("Leaving PortalAgentApprovals.signInOf(). " + !!assessed);
    return { age: assessed && Number.isFinite(assessed.elapsed)
      ? Math.max(0, assessed.elapsed) : null,
    limit: this.signInLimit(),
    classes: assessed && assessed.met === true ? ['phr'] : [] };
  }

  /**
   * How old a sign-in may be to approve, in seconds: this cell's setting.
   *
   * @returns the seconds
   */
  signInLimit(): number {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.signInLimit().");
    log.debug("Leaving PortalAgentApprovals.signInLimit().");
    return this.deps.setting('agents.approvalAuthenticationAgeS');
  }

  // The sign-in that would do, for the page to ask for.
  private stepUpFor(id: string, username: string, signIn: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.stepUpFor().");
    const request = this.deps.approvals().requestFor(id, username);
    log.debug("Leaving PortalAgentApprovals.stepUpFor().");
    return { acrValues: request && request.approval === 'webauthn' ? 'phr'
      : '', prompt: 'login', maxAge: signIn.limit };
  }

  // A refusal as an outcome: its own code, read off it. The policy's is
  // forbidden, except where the request is over or not there for this person.
  // A directory that could not be read is unavailable (#3404), as is a store
  // that could not be asked, or a register that could not say who asks (#539).
  private refusalOf(refusal: Json, byPolicy: boolean, extra?: Json): Json {
    const { log, errorCodes } = this.deps;
    log.debug("Entering PortalAgentApprovals.refusalOf().");
    const code = errorCodes.codeOf(refusal) || 'STS-AGENT-0499';
    const status = UNSAVED.indexOf(code) >= 0
      ? HttpStatus.SERVICE_UNAVAILABLE
      : (byPolicy && OVER.indexOf(code) < 0 ? HttpStatus.FORBIDDEN
        : HttpStatus.BAD_REQUEST);
    log.debug("Leaving PortalAgentApprovals.refusalOf(). " + code);
    return Object.assign({ ok: false, code: code, status: status,
                           errors: refusal.errors }, extra || {});
  }

  // Revokes a standing approval of the person's.
  private async revoked(asked: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.revoked().");
    const standing = this.deps.standing();
    const refusal = this.deps.administration().decide({
      kind: 'agent-standing', id: asked.id, act: 'revoke', caller: asked.who,
      relations: standing.relationsTo(asked.id, asked.username) });
    if (refusal) {
      log.debug("Leaving PortalAgentApprovals.revoked(). Refused.");
      return this.refusalOf(refusal, true);
    }
    const done = await standing.revoke(asked.id, asked.username);
    log.debug("Leaving PortalAgentApprovals.revoked(). " + done.ok);
    return done.ok === true ? { ok: true, did: 'revoked' }
      : this.refusalOf(done, false);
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
   * Asks the policy about a person's answer and carries it out, whichever
   * cell they are homed in (#3259).
   *
   * @param asked - `username`, `who` as the policy is told them, `action`,
   *   `id`, `endSession`, `repeat`, `amr`, and `signIn` as `signInOf()`
   *   answers it
   * @returns a promise of `{ ok: true, did, standing, sessionEnded }`, or of
   *   a refusal: `{ ok: false, code, status, errors, stepUp }`
   */
  async decided(asked: Json): Promise<Json> {
    const { log, errorCodes } = this.deps;
    log.debug("Entering PortalAgentApprovals.decided().");
    if (asked.endSession && asked.action !== 'deny') {
      log.debug("Leaving PortalAgentApprovals.decided(). No denial.");
      return this.refusalOf(errorCodes.mark({ ok: false,
        errors: ['Only a denial can end the session.'] },
      'STS-AGENT-0517'), false);
    }
    if (asked.action === 'revoke') {
      log.debug("Leaving PortalAgentApprovals.decided(). A revocation.");
      return this.revoked(asked);
    }
    const approvals = this.deps.approvals();
    const approve = asked.action === 'approve';
    const refusal = approvals.refusalOf(asked.id, asked.who,
      approve ? 'approve' : 'deny', asked.signIn);
    if (refusal) {
      log.debug("Leaving PortalAgentApprovals.decided(). Not permitted.");
      return this.refusalOf(refusal, true,
        errorCodes.codeOf(refusal) === 'STS-AGENT-0503'
          ? { stepUp: this.stepUpFor(asked.id, asked.username,
                                     asked.signIn) } : undefined);
    }
    const answered = await approvals.answer(asked.id, asked.username,
      approve, { amr: asked.amr, standing: asked.repeat,
                 endSession: asked.endSession, caller: asked.who });
    if (answered.ok !== true) {
      log.debug("Leaving PortalAgentApprovals.decided(). Refused.");
      return this.refusalOf(answered, false);
    }
    const given = answered.standing;
    log.debug("Leaving PortalAgentApprovals.decided(). " + answered.state);
    return Object.assign({ ok: true, did: approve ? 'approved' : 'denied' },
      given ? { standing: { maxRuns: given.maxRuns,
                            endsAt: given.endsAt } } : {},
      typeof answered.sessionEnded === 'boolean'
        ? { sessionEnded: answered.sessionEnded } : {});
  }

  /**
   * POST: the person's answer to one request, carried out by the cell that
   * holds it.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param body - the checked body: `action`, `id`, and `region` for one
   *   another cell holds
   * @returns the answer
   */
  private async answer(ctx: AccountContext, res: Json,
                       caller: AccountCaller, body: Json):
                       Promise<unknown> {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.answer().");
    const who = this.deps.administration().fromPortal(caller);
    const signIn = this.signInOf(caller.signOn);
    const proved = this.deps.authn().sessionView(caller.signOn || {});
    const asked: Json = { action: body.action, id: body.id,
      endSession: body.endSession === 'yes', repeat: this.repeatOf(body),
      amr: proved.methods || [] };
    let outcome: Json;
    if (body.region) {
      const refusal = this.mayList(who);
      // The other cell measures the age itself, so it is told when.
      outcome = refusal ? this.refusalOf(refusal, true)
        : await this.deps.cells().answer(this.askerOf(caller, who),
          body.region, Object.assign(asked, { signIn: {
            at: signIn.age === null ? null
              : Math.floor(Date.now() / 1000) - signIn.age,
            classes: signIn.classes } }));
    } else {
      outcome = await this.decided(Object.assign(asked, {
        username: caller.username, who: who, signIn: signIn }));
    }
    log.debug("Leaving PortalAgentApprovals.answer(). " + outcome.ok);
    return outcome.ok === true ? this.said(ctx, res, caller, outcome)
      : this.refused(ctx, res, outcome);
  }

  // An outcome that is a refusal, at this door.
  private refused(ctx: AccountContext, res: Json, outcome: Json): unknown {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.refused(). " + outcome.code);
    if (outcome.code === 'STS-AGENT-0501' ||
        outcome.code === 'STS-AGENT-0746') {
      res.set('Retry-After', String(PortalProperties.ANSWER_RETRY_AFTER_S));
    }
    log.debug("Leaving PortalAgentApprovals.refused().");
    // error-code: none — the refusal's own code, read off it
    return ctx.refuse(res, outcome.status, outcome.code, outcome.errors,
      Object.assign({}, outcome.stepUp ? { stepUp: outcome.stepUp } : {},
        outcome.messages ? { messages: outcome.messages } : {}));
  }

  // What was done, in the person's language.
  private said(ctx: AccountContext, res: Json, caller: AccountCaller,
               outcome: Json): unknown {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.said().");
    const t = ctx.translatorFor(caller.username);
    const given = outcome.standing;
    const ended = outcome.sessionEnded;
    const key = outcome.did === 'revoked' ? 'standing.revoked'
      : (typeof ended === 'boolean'
        ? 'approvals.' + (ended ? 'deniedAndEnded' : 'deniedNotEnded')
        : (given ? 'standing.given' : 'approvals.' + outcome.did));
    log.debug("Leaving PortalAgentApprovals.said(). " + key);
    return ctx.json(res, 200, Object.assign({ ok: true,
      message: t.text('portalAgents.' + key, given ? { runs: given.maxRuns,
        until: t.date(Date.parse(given.endsAt)) } : undefined) },
    typeof ended === 'boolean' ? { sessionEnded: ended } : {}));
  }

  /**
   * GET: what waits for the person, or with `region` one page of what a
   * single other cell holds.
   *
   * @param ctx - the account API's helpers
   * @param res - the response
   * @param caller - the signed-in person
   * @param query - `page` and `region`
   * @returns the answer
   */
  private async list(ctx: AccountContext, res: Json, caller: AccountCaller,
                     query: Json): Promise<unknown> {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.list().");
    const who = this.deps.administration().fromPortal(caller);
    const refusal = this.mayList(who);
    if (refusal) {
      log.debug("Leaving PortalAgentApprovals.list(). Refused.");
      return this.refused(ctx, res, this.refusalOf(refusal, true));
    }
    let got: Json;
    if (query.region) {
      got = await this.deps.cells().view(this.askerOf(caller, who),
        String(query.region), this.pageOf(query));
    } else {
      try {
        got = { ok: true, view: await this.page(caller, query, who) };
      } catch (e) {
        // A page without the rows would say that nothing waits (#3404).
        log.debug("Caught in PortalAgentApprovals.list(): " +
          ((e && (e as Error).message) || e));
        log.debug("Leaving PortalAgentApprovals.list(). Unread.");
        return this.refused(ctx, res, this.refusalOf(
          this.deps.errorCodes.mark({ ok: false, errors: [
            'What waits for you could not be read. Try again.'] },
          'STS-AGENT-0746'), false));
      }
    }
    log.debug("Leaving PortalAgentApprovals.list(). " + got.ok);
    return got.ok === true ? ctx.json(res, 200, got.view)
      : this.refused(ctx, res, got);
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
          return self.list(ctx, res, caller as AccountCaller,
            (input && input.query) || (req && req.query) || {});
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
  accountOperations: slot.forward('accountOperations'),
  held: slot.forward('held'),
  mayList: slot.forward('mayList'),
  task: slot.forward('task'),
  standingRow: slot.forward('standingRow'),
  pagingOf: slot.forward('pagingOf'),
  signInLimit: slot.forward('signInLimit'),
  decided: slot.forward('decided')
};
