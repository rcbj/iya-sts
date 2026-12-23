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
   * One answer's button. The request is named, and the person is not.
   *
   * @param action - `approve` or `deny`
   * @param id - the request
   * @param label - the button's label, as HTML
   * @returns the HTML
   */
  static button(action: string, id: string, label: string): string {
    return '<form method="post" action="' + AgentApprovalPages.TASKS +
      '" class="inline-form">' +
      '<input type="hidden" name="action" value="' + action + '">' +
      '<input type="hidden" name="id" value="' + kit.esc(id) + '">' +
      '<button type="submit"' +
      (action === 'deny' ? ' class="danger"' : '') +
      ' data-act="' + action + '">' + label + '</button></form> ';
  }

  /**
   * The details the agent sent, in a table of their own: a name the agent
   * chose is never read as one of the lines this service wrote.
   *
   * @param row - the request
   * @param t - the translator
   * @returns the HTML
   */
  static details(row: Json, t: Json): string {
    const rows: Json[] = row.details || [];
    return rows.length ? '<h4>' + t.html('portalAgents.approvals.details') +
      '</h4><table class="agent-details">' +
      rows.map(function (one: Json): string {
        return '<tr><td><code>' + kit.esc(one.name) + '</code></td>' +
          '<td data-detail="' + kit.esc(one.name) + '">' +
          kit.esc(one.value) + '</td></tr>';
      }).join('') + '</table>' : '';
  }

  /**
   * One transaction: exactly what an approval of it covers.
   *
   * @param row - the request
   * @param t - the translator
   * @returns the HTML
   */
  static task(row: Json, t: Json): string {
    const line = function (name: string, value: Json): string {
      const text = Array.isArray(value) ? value.join(', ') : value;
      return '<tr><th>' + t.html('portalAgents.approvals.' + name) +
        '</th><td data-field="' + name + '">' + kit.esc(text || '') +
        '</td></tr>';
    };
    const waiting = row.state === 'pending';
    return '<div class="card agent-approval" data-id="' + kit.esc(row.id) +
      '"><h3>' + (row.payee ? t.html('portalAgents.approvals.pay', {
        amount: row.amount, currency: row.currency, payee: row.payee })
        : t.html('portalAgents.approvals.act', {
          operation: row.operation, resource: row.resource })) +
      '</h3><table>' +
      line('operation', row.operation) + line('resource', row.resource) +
      (row.payee ? line('payee', row.payee) +
        line('amount', row.amount) + line('currency', row.currency) : '') +
      line('transaction', row.transactionId) +
      line('agent', row.agentName
        ? row.agentName + ' (' + row.agentId + ')' : row.agentId) +
      line('for', row.subject) + line('scopes', row.scopes) +
      line('where', row.audiences) + line('delegation', row.relationshipId) +
      line('session', row.sessionId) +
      line('risk', t.text('portalAgents.approvals.riskLevel',
        { level: String(row.risk || '') })) +
      line('when', t.date(Date.parse(row.at))) +
      line('expires', t.date(Date.parse(row.expiresAt))) + '</table>' +
      AgentApprovalPages.details(row, t) +
      (waiting ? '' : '<p class="sub">' +
        t.html('portalAgents.approvals.waitingForAgent',
          { by: row.answeredBy }) + '</p>') +
      (waiting && row.approval === 'webauthn' ? '<p class="sub">' +
        t.html('portalAgents.approvals.needsPasskey') + '</p>' : '') +
      (waiting ? AgentApprovalPages.button('approve', row.id,
        t.html('portalAgents.approvals.approve')) : '') +
      AgentApprovalPages.button('deny', row.id, waiting
        ? t.html('portalAgents.approvals.deny')
        : t.html('portalAgents.approvals.withdraw')) + '</div>';
  }

  /**
   * The transactions that wait for this person, and the pager.
   *
   * @param view - `{ kind, rows, paging }`
   * @param ctx - the render context
   * @returns the HTML
   */
  static tasks(view: Json, ctx: Json): string {
    const t = ctx.t;
    const rows: Json[] = (view && view.rows) || [];
    return '<div class="card"><h2>' +
      t.html('portalAgents.approvals.heading') + '</h2><p class="sub">' +
      t.html('portalAgents.approvals.lead') + '</p>' +
      (rows.length ? '' : '<p class="sub">' +
        t.html('portalAgents.approvals.empty') + '</p>') + '</div>' +
      rows.map(function (row: Json): string {
        return AgentApprovalPages.task(row, t);
      }).join('') +
      kit.pageNav(AgentApprovalPages.TASKS, ctx.query || {},
        view && view.paging, 'page', t, true);
  }

  /**
   * One list: a table of the rows on this page, and the pager.
   *
   * @param view - `{ kind, rows, paging }`
   * @param ctx - the render context
   * @returns the HTML
   */
  static render(view: Json, ctx: Json): string {
    if (!view || view.kind !== 'notices') {
      return AgentApprovalPages.tasks(view, ctx);
    }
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
