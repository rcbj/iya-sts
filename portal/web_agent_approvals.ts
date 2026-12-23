// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_approvals.ts
//
// ---------------------------------------------------------------------------
// APPROVAL TASKS AND NOTIFICATIONS (#3028), DRAWN IN THE BROWSER, from
// `GET /account-api/agent-approvals` and
// `GET /account-api/agent-notifications` (`portal_agent_approvals.ts`).
// Two lists, twenty rows each, the same page size as Resources I own.
// CIBA stays on `/portal/ciba`. AuthZEN access requests stay on
// `/portal/access-requests`. Neither list is moved here.
//
// Every sentence is a message of the `portalAgents` catalogs, which
// `web_agent_hosts.ts` shares. A row's summary is DATA, drawn as it came.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_portal_kit');

type Json = any;
type PortalPage = import('../types/account-api').PortalPage;

/**
 * `/portal/agent-approvals` and `/portal/agent-notifications`.
 * A static utility class.
 */
class AgentApprovalPages {
  /**
   * The tasks list.
   */
  static readonly TASKS = kit.BASE + '/agent-approvals';
  /**
   * The notifications list.
   */
  static readonly NOTICES = kit.BASE + '/agent-notifications';

  /**
   * One list: a table of the rows on this page, and the pager.
   *
   * @param view - `{ kind, rows, paging }`
   * @param ctx - the render context
   * @returns the HTML
   */
  static render(view: Json, ctx: Json): string {
    const kind = view && view.kind === 'notices' ? 'notices' : 'tasks';
    const path = kind === 'notices' ? AgentApprovalPages.NOTICES
                                     : AgentApprovalPages.TASKS;
    const t = ctx.t;
    const heading = kind === 'notices'
      ? t.html('portalAgents.notices.heading')
      : t.html('portalAgents.approvals.heading');
    const rows: Json[] = (view && view.rows) || [];
    const body = rows.length
      ? '<table><tr><th>' + t.html('portalAgents.approvals.when') +
        '</th><th>' + t.html('portalAgents.approvals.summary') +
        '</th></tr>' +
        rows.map(function (row: Json): string {
          return '<tr class="agent-row" data-id="' +
            kit.esc(row.id) + '"><td>' + kit.esc(row.at || '') +
            '</td><td>' + kit.esc(row.summary || '') + '</td></tr>';
        }).join('') + '</table>'
      : '<p class="sub">' + t.html('portalAgents.approvals.empty') +
        '</p>';
    return '<div class="card"><h2>' + heading + '</h2>' +
      '<p class="sub">' + t.html('portalAgents.approvals.lead') +
      '</p>' +
      body +
      kit.pageNav(path, ctx.query || {}, view && view.paging, 'page',
        t, true) + '</div>';
  }

  /**
   * The pages, for `web_portal_pages.ts`.
   */
  static readonly PAGES: PortalPage[] = [
    { path: AgentApprovalPages.TASKS,
      operation: '/account-api/agent-approvals',
      render: AgentApprovalPages.render },
    { path: AgentApprovalPages.NOTICES,
      operation: '/account-api/agent-notifications',
      render: AgentApprovalPages.render }
  ];
}

export = AgentApprovalPages;
