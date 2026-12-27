// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// portal/portal_agent_notices.ts — WHAT A PERSON WAS TOLD ABOUT THEIR
// AGENTS (#3028, section 14).
//
// `GET /account-api/agent-notifications`, which `/portal/agent-notifications`
// draws, twenty to a page. THE PERSON IS THE TOKEN'S SUBJECT: no query names
// whose notices these are. The rows are `common/agent_notices.ts`'s, the same
// in every process, and each sentence is written here in the reader's
// language. Nothing is changed by reading them.
// ---------------------------------------------------------------------------

import helpers = require('../common/helpers');
import InstanceSlot = require('../common/instance_slot');
import ModelZod = require('../common/model_zod');
import agentNotices = require('../common/agent_notices');
import PortalProperties = require('./properties');

type Json = any;
type AccountOperation = import('../types/account-api').AccountOperation;
type AccountContext = import('../types/account-api').AccountContext;

const PER_PAGE = PortalProperties.PER_PAGE;

interface NoticePageDeps {
  log: typeof helpers.log;
  notices(): Json;
}

/**
 * The signed-in person's notices about agents (#3028).
 */
class PortalAgentNotices {
  /**
   * @param deps - the logger and the notices
   */
  constructor(private readonly deps: NoticePageDeps) {
    deps.log.debug("Entering PortalAgentNotices.constructor().");
    deps.log.debug("Leaving PortalAgentNotices.constructor().");
  }

  /**
   * Returns the dependencies the composition root passes.
   *
   * @returns the production dependency set
   */
  static defaultDeps(): NoticePageDeps {
    helpers.log.debug("Entering PortalAgentNotices.defaultDeps().");
    helpers.log.debug("Leaving PortalAgentNotices.defaultDeps().");
    return {
      log: helpers.log,
      notices: function (): Json {
        return agentNotices;
      }
    };
  }

  /**
   * One page of a person's notices, the newest first. A page past the end
   * is the last one.
   *
   * @param username - the signed-in person
   * @param page - the page asked for, from 1
   * @param t - the person's translator
   * @returns `{ kind, rows, paging }`
   */
  page(username: string, page: unknown, t: Json): Json {
    const { log } = this.deps;
    log.debug("Entering PortalAgentNotices.page().");
    const store = this.deps.notices();
    const mine: Json[] = store.list(username);
    const pages = Math.max(1, Math.ceil(mine.length / PER_PAGE));
    const asked = Math.floor(Number(page));
    const at = Math.min(pages, asked >= 1 ? asked : 1);
    const rows = mine.slice((at - 1) * PER_PAGE, at * PER_PAGE)
      .map(function (row: Json): Json {
        return {
          id: row.id, kind: row.kind, ref: row.ref,
          summary: t.text(store.constructor.KINDS[row.kind].message,
                          row.values),
          at: new Date(row.at).toISOString()
        };
      });
    log.debug("Leaving PortalAgentNotices.page(). " + mine.length);
    return { kind: 'notices', rows: rows,
             paging: { page: at, pages: pages, per: PER_PAGE,
                       total: mine.length } };
  }

  /**
   * The operation, for `account-api/account_api.ts`.
   *
   * @param ctx - the account API's helpers
   * @returns the operation
   */
  accountOperations(ctx: AccountContext): AccountOperation[] {
    const { log } = this.deps;
    const self = this;
    log.debug("Entering PortalAgentNotices.accountOperations().");
    const rows: AccountOperation[] = [
      { method: 'GET', path: ctx.BASE + '/agent-notifications',
        operationId: 'getAgentNotifications',
        tag: 'Notifications', access: 'person',
        mirrors: 'GET ' + ctx.PORTAL + '/agent-notifications',
        query: ModelZod.query('account', 'getAgentNotifications'),
        handler: function (_req, res, caller, input): unknown {
          const who = String((caller && caller.username) || '');
          return ctx.json(res, 200, self.page(who,
            ((input && input.query) || {}).page, ctx.translatorFor(who)));
        } }
    ];
    log.debug("Leaving PortalAgentNotices.accountOperations().");
    return rows;
  }
}

const slot = new InstanceSlot<PortalAgentNotices>(
  'portal/portal_agent_notices',
  () => new PortalAgentNotices(PortalAgentNotices.defaultDeps()),
  null,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The signed-in person's notices about agents (#3028).
 * @namespace
 */
export = {
  PortalAgentNotices: PortalAgentNotices,
  installInstance: (instance: PortalAgentNotices): void =>
    slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  accountOperations: slot.forward('accountOperations')
};
