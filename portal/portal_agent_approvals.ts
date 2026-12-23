// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// portal/portal_agent_approvals.ts — APPROVAL TASKS AND NOTIFICATIONS
// (#3028).
//
// Two lists, not one page and not CIBA. `/portal/agent-approvals` is
// the work waiting for the signed-in person. `/portal/agent-notifications`
// is what they are told. Each page is twenty rows, the same size as
// Resources I own (`PortalProperties.PER_PAGE`). CIBA stays on
// `/portal/ciba`. AuthZEN access requests stay on
// `/portal/access-requests`.
//
// THE PERSON IS THE TOKEN. A row is kept against the username or the
// subject the account gate already resolved. The query and the body
// do not name whose list this is, and an email is not read. Recording
// a row is a method of this module for the engines that already decided
// the person. It is not an account operation an agent can call.
//
// The rows live on this instance. Nothing here writes the standing
// policy or a hold. complete() spends one approval by calling
// approvals.redeem and does not call ask. It is not an account
// operation and not an HTTP door.
// ---------------------------------------------------------------------------

import nodeCrypto = require('crypto');
import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import ModelZod = require('../common/model_zod');
import PortalProperties = require('./properties');

type Json = any;
type AccountOperation = import('../types/account-api').AccountOperation;
type AccountContext = import('../types/account-api').AccountContext;
type AccountCaller = import('../types/account-api').AccountCaller;

const PER_PAGE = PortalProperties.PER_PAGE;

interface ApprovalDeps {
  log: { debug(message: string): void };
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
  private readonly tasks: ApprovalRow[] = [];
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
    return { log: helpers.log };
  }

  /**
   * Keeps one row for a person the server already named. An empty
   * subject is not stored: it would match a caller the gate did not
   * resolve.
   *
   * @param list - the tasks or the notices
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
   * Records one approval task for a person. Not an HTTP door.
   *
   * @param subject - the username or the token subject
   * @param fields - `id` and `summary`
   * @returns the row
   */
  recordTask(subject: string, fields: Json): ApprovalRow {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.recordTask().");
    const row = this.keep(this.tasks, subject, fields || {});
    log.debug("Leaving PortalAgentApprovals.recordTask().");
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
   * Spends one approval. The approver is `caller.subject` — empty
   * when the gate did not resolve one, and never the username and
   * never a presented approver. The amr is the ceremony the portal
   * already verified. The transaction fields are the ones presented,
   * not a stored task, notice or approval. This calls
   * approvals.redeem and does not call ask. It is not an account
   * operation and not an HTTP door.
   *
   * @param caller - `{ subject, username }`, and `credential` when
   *   the gate resolved one
   * @param ceremony - `{ amr }` from that verified ceremony
   * @param presented - the transaction fields the person presented
   * @returns the promise redeem returns
   */
  complete(caller: Json, ceremony: Json, presented: Json):
      Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering PortalAgentApprovals.complete().");
    let approvals: Json = null;
    try {
      // Method-local so a missing store is this call's refusal,
      // not a failure to load the portal module.
      approvals = require('../common/agent_approvals');
    } catch (e) {
      log.debug("Caught in PortalAgentApprovals.complete(): " +
        ((e && e.message) || e));
      const refusal = {
        ok: false,
        errors: ['The approval does not match the transaction.']
      };
      log.debug("Leaving PortalAgentApprovals.complete().");
      return Promise.resolve(refusal);
    }
    let given: Json = {};
    if (presented && typeof presented === 'object' &&
        !Array.isArray(presented)) {
      given = presented;
    }
    // Absent stays absent. Nothing is copied off a stored row, and
    // the presented approver and amr are not evidence.
    const body: Json = {
      approvalId: given.approvalId,
      paymentId: given.paymentId,
      amount: given.amount,
      payee: given.payee,
      agentId: given.agentId,
      relationshipId: given.relationshipId,
      delegator: given.delegator,
      operation: given.operation,
      resource: given.resource
    };
    let subject = '';
    if (caller && typeof caller.subject === 'string') {
      subject = caller.subject;
    }
    let credential: Json = undefined;
    if (caller) {
      credential = caller.credential;
    }
    const evidence = {
      approver: subject,
      amr: ceremony && ceremony.amr,
      credential: credential
    };
    const pending = approvals.redeem(body, evidence);
    log.debug("Leaving PortalAgentApprovals.complete().");
    return pending;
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
    const source = kind === 'notices' ? this.notices : this.tasks;
    let mine: ApprovalRow[] = [];
    if (username || sub) {
      mine = source.filter(function (row: ApprovalRow): boolean {
        return row.subject === username ||
          (sub !== '' && row.subject === sub);
      });
    }
    const pages = Math.max(1, Math.ceil(mine.length / PER_PAGE));
    const asked = this.pageOf(query);
    const at = Math.min(pages, asked);
    const shown = mine.slice((at - 1) * PER_PAGE, at * PER_PAGE);
    log.debug("Leaving PortalAgentApprovals.page(). " +
      mine.length + " row(s).");
    return {
      kind: kind,
      rows: shown,
      paging: { page: at, pages: pages, per: PER_PAGE,
                total: mine.length }
    };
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
    const rows = [
      { method: 'GET', path: ctx.BASE + '/agent-approvals',
        operationId: 'getAgentApprovalTasks',
        tag: 'Approval tasks', access: 'person',
        mirrors: 'GET ' + ctx.PORTAL + '/agent-approvals',
        summary: 'Approval tasks waiting for you',
        description: 'One page (`paging`, moved by `page`) of the ' +
          'approval tasks for the access token\'s subject. Twenty ' +
          'rows, the same size as Resources I own. The query does ' +
          'not name a person.',
        query: querySchema('getAgentApprovalTasks'),
        handler: function (req: Json, res: Json,
                           caller: AccountCaller | null,
                           input: Json): unknown {
          const query = (input && input.query) ||
            (req && req.query) || {};
          return ctx.json(res, 200,
            self.page('tasks', caller, query));
        } },
      { method: 'GET', path: ctx.BASE + '/agent-notifications',
        operationId: 'getAgentNotifications',
        tag: 'Notifications', access: 'person',
        mirrors: 'GET ' + ctx.PORTAL + '/agent-notifications',
        summary: 'Notifications for you',
        description: 'One page (`paging`, moved by `page`) of the ' +
          'notifications for the access token\'s subject. Twenty ' +
          'rows, the same size as Resources I own. The query does ' +
          'not name a person.',
        query: querySchema('getAgentNotifications'),
        handler: function (req: Json, res: Json,
                           caller: AccountCaller | null,
                           input: Json): unknown {
          const query = (input && input.query) ||
            (req && req.query) || {};
          return ctx.json(res, 200,
            self.page('notices', caller, query));
        } }
    ];
    log.debug("Leaving PortalAgentApprovals.accountOperations().");
    return rows as unknown as AccountOperation[];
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
