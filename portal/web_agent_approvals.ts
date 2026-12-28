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
   * What `agent_standing.ts` takes a ceiling on.
   */
  static readonly NUMBER = /^(0|[1-9][0-9]{0,17})(\.[0-9]{1,8})?$/;

  /**
   * One answer's button. The request is named, and the person is not.
   *
   * @param action - `approve` or `deny`
   * @param id - the request
   * @param label - the button's label, as HTML
   * @param fields - more of the form, as HTML
   * @param act - which button it is, where two send the same action
   * @returns the HTML
   */
  static button(action: string, id: string, label: string,
                fields = '', act = action): string {
    return '<form method="post" action="' + AgentApprovalPages.TASKS +
      '" class="inline-form" data-step="window">' +
      '<input type="hidden" name="action" value="' + action + '">' +
      '<input type="hidden" name="id" value="' + kit.esc(id) + '">' + fields +
      '<button type="submit"' +
      (action === 'approve' ? '' : ' class="danger"') +
      ' data-act="' + act + '">' + label + '</button></form> ';
  }

  /**
   * The field that says which region an answer is for, where that is not the
   * person's home (#3259).
   *
   * @param row - the request or the standing approval
   * @returns the HTML
   */
  static region(row: Json): string {
    return row.region ? '<input type="hidden" name="region" value="' +
      kit.esc(row.region) + '">' : '';
  }

  /**
   * What is held in other regions and is not in the list, each with the
   * reason, and a region's own page where it can be opened.
   *
   * @param view - the page's view
   * @param t - the translator
   * @returns the HTML
   */
  static elsewhere(view: Json, t: Json): string {
    const rows: Json[] = (view && view.elsewhere) || [];
    return rows.map(function (one: Json): string {
      const say = function (key: string): string {
        return t.html('portalAgents.approvals.' + key,
          { waiting: one.waiting, standing: one.standing });
      };
      return '<div class="card agent-elsewhere" data-reason="' +
        kit.esc(one.reason) + '" data-waiting="' + kit.esc(one.waiting) +
        '" role="' + (one.reason === 'silent' ? 'alert' : 'note') + '"><p>' +
        say(one.reason) + (one.reason === 'withheld' && !one.view
          ? ' ' + say('withheldClosed') : '') + '</p>' +
        (one.view ? '<p><a data-region="' + kit.esc(one.region) + '" href="' +
          kit.esc(AgentApprovalPages.TASKS + kit.queryOf({
            region: one.region })) + '">' + say('openRegion') + '</a></p>'
          : '') + '</div>';
    }).join('');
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
    const all: Json[] = row.details || [];
    const table = function (rows: Json[], heading: string,
        name: string): string {
      return rows.length ? '<h4>' + t.html('portalAgents.approvals.' +
        heading) + '</h4><table class="' + name + '">' +
        rows.map(function (one: Json): string {
          return '<tr><td><code>' + kit.esc(one.name) + '</code></td>' +
            '<td data-detail="' + kit.esc(one.name) + '">' +
            kit.esc(one.value) + '</td></tr>';
        }).join('') + '</table>' : '';
    };
    return table(all.filter((one) => one.checked === true), 'details',
                 'agent-details') +
      table(all.filter((one) => one.checked !== true), 'detailsUnchecked',
            'agent-details-unchecked');
  }

  /**
   * What may be let repeat: the schedule, and what each detail of the next
   * runs may say. It is part of the form that approves.
   *
   * @param row - the request
   * @param t - the translator
   * @returns the HTML
   */
  static repeat(row: Json, t: Json): string {
    const offer = row.repeat;
    if (!offer) {
      return '';
    }
    const number = function (name: string, most: number): string {
      return '<p><label>' + t.html('portalAgents.standing.' + name,
        { most: most }) + ' <input type="number" name="' + name +
        '" min="1" max="' + kit.esc(most) + '" value="' + kit.esc(most) +
        '"></label></p>';
    };
    const pick = function (name: string, value: string, first: string,
                           free: boolean): string {
      const option = function (kind: string): string {
        return '<option value="' + kind + ':' + kit.esc(name) + '"' +
          (kind === first ? ' selected' : '') + '>' +
          t.html('portalAgents.standing.' + kind, { value: value }) +
          '</option>';
      };
      return '<tr><td><code>' + kit.esc(name) + '</code></td><td>' +
        '<select name="limits" aria-label="' + kit.esc(name) + '">' +
        option('exact') +
        (AgentApprovalPages.NUMBER.test(value) ? option('up-to') : '') +
        (free ? option('any') : '') + '</select></td></tr>';
    };
    const details: Json[] = row.details || [];
    const picks = (row.payee ? pick('amount', row.amount, 'up-to', false)
      : '') + details.map(function (one: Json): string {
      return pick(one.name, one.value, 'exact', true);
    }).join('');
    return '<fieldset class="agent-repeat"><p><label>' +
      '<input type="checkbox" name="standing" value="yes"> ' +
      t.html('portalAgents.standing.let') + '</label></p><p class="sub">' +
      t.html('portalAgents.standing.lead', { days: offer.days,
        runs: offer.runs }) + '</p>' +
      (offer.choose ? number('days', offer.days) + number('runs', offer.runs)
        : '') +
      (picks ? '<table>' + picks + '</table>' : '') + '</fieldset>';
  }

  /**
   * What agents may repeat for this person, each with its Revoke button.
   *
   * @param view - the page's view
   * @param t - the translator
   * @returns the HTML
   */
  static standing(view: Json, t: Json): string {
    const rows: Json[] = (view && view.standing) || [];
    const cell = function (html: string): string {
      return '<td>' + html + '</td>';
    };
    return rows.length ? '<div class="card" id="standing"><h2>' +
      t.html('portalAgents.standing.heading') + '</h2><table><tr>' +
      ['approvals.agent', 'approvals.operation', 'approvals.resource',
       'standing.limits', 'standing.taken', 'standing.until',
       'standing.by'].map(function (key: string): string {
        return '<th>' + t.html('portalAgents.' + key) + '</th>';
      }).join('') + '<th></th></tr>' +
      rows.map(function (row: Json): string {
        return '<tr class="agent-standing" data-id="' + kit.esc(row.id) +
          '">' + cell(kit.esc(row.agentName || row.agentId)) +
          cell(kit.esc(row.operation)) + cell(kit.esc(row.resource)) +
          cell(row.limits.map(function (one: Json): string {
            return '<code>' + kit.esc(one.name) + '</code>: ' +
              t.html('portalAgents.standing.' + one.limit,
                { value: one.value });
          }).join('<br>')) +
          cell(kit.esc(row.runs + ' / ' + row.maxRuns)) +
          cell(kit.esc(t.date(Date.parse(row.endsAt)))) +
          cell(kit.esc(row.chosenBy)) +
          cell(AgentApprovalPages.button('revoke', row.id,
            t.html('portalAgents.standing.revoke'),
            AgentApprovalPages.region(row))) + '</tr>';
      }).join('') + '</table></div>' : '';
  }

  /**
   * One transaction: exactly what an approval of it covers. What this
   * service knows by itself is apart from what the agent wrote, and the
   * heading says that the agent asks and not that it is so.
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
    const group = function (name: string, rows: string): string {
      return '<h4>' + t.html('portalAgents.approvals.' + name) +
        '</h4><table class="agent-' + name + '">' + rows + '</table>';
    };
    const agents: string[] = row.agents.map(function (one: Json): string {
      return one.name ? one.name + ' (' + one.id + ')' : one.id;
    });
    const first = row.agents[0] || {};
    const waiting = row.state === 'pending';
    const region = AgentApprovalPages.region(row);
    return '<div class="card agent-approval" data-id="' + kit.esc(row.id) +
      '"><h3>' + (row.payee ? t.html('portalAgents.approvals.pay', {
        agent: first.name || first.id || row.agentId,
        amount: row.amount, currency: row.currency, payee: row.payee })
        : t.html('portalAgents.approvals.act', {
          agent: first.name || first.id || row.agentId,
          operation: row.operation, resource: row.resource })) +
      '</h3>' + (region ? '<p class="sub agent-region">' +
        t.html('portalAgents.approvals.regionHeld') + '</p>' : '') +
      group('checked',
      line('agent', agents[0] || row.agentId) + line('for', row.subject) +
      (agents.length > 1 ? line('through', agents.slice(1)) : '') +
      line('operation', row.operation) + line('resource', row.resource) +
      line('scopes', row.scopes) +
      line('where', row.audiences) + line('delegation', row.relationshipId) +
      line('session', row.sessionId) +
      line('risk', t.text('portalAgents.approvals.riskLevel',
        { level: String(row.risk || '') })) +
      line('when', t.date(Date.parse(row.at))) +
      line('expires', t.date(Date.parse(row.expiresAt)))) +
      group('claimed', (row.message ? line('message', row.message) : '') +
      line('transaction', row.transactionId) +
      (row.payee ? line('payee', row.payee) +
        line('amount', row.amount) + line('currency', row.currency) : '')) +
      AgentApprovalPages.details(row, t) +
      (waiting ? '' : '<p class="sub">' +
        t.html('portalAgents.approvals.waitingForAgent',
          { by: row.answeredBy }) + '</p>') +
      (waiting ? '<p class="sub agent-needs">' +
        t.html('portalAgents.approvals.' + (row.approval === 'webauthn'
          ? 'needsPasskey' : 'needsSignIn')) + '</p>' : '') +
      (waiting ? AgentApprovalPages.button('approve', row.id,
        t.html('portalAgents.approvals.approve'),
        region + AgentApprovalPages.repeat(row, t)) : '') +
      AgentApprovalPages.button('deny', row.id, waiting
        ? t.html('portalAgents.approvals.deny')
        : t.html('portalAgents.approvals.withdraw'), region) +
      AgentApprovalPages.button('deny', row.id, waiting
        ? t.html('portalAgents.approvals.denyAndEnd')
        : t.html('portalAgents.approvals.withdrawAndEnd'),
      region + '<input type="hidden" name="endSession" value="yes">',
      'deny-end') +
      '<p class="sub">' + t.html('portalAgents.approvals.endLead') +
      '</p></div>';
  }

  /**
   * A list that could not be read. It never says that nothing waits.
   *
   * @param t - the translator
   * @returns the HTML
   */
  static unread(t: Json): string {
    return '<div class="card agent-unread" role="alert"><p>' +
      t.html('portalAgents.approvals.unread') + '</p></div>';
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
      (view.region ? '<p class="agent-region-page">' +
        t.html('portalAgents.approvals.regionPage') + ' <a href="' +
        kit.esc(AgentApprovalPages.TASKS) + '">' +
        t.html('portalAgents.approvals.regionBack') + '</a></p>' : '') +
      (rows.length || (view.elsewhere || []).length ? ''
        : '<p class="sub">' + t.html('portalAgents.approvals.empty') +
          '</p>') + '</div>' + AgentApprovalPages.elsewhere(view, t) +
      rows.map(function (row: Json): string {
        return AgentApprovalPages.task(row, t);
      }).join('') + AgentApprovalPages.standing(view, t) +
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
    if (!view || !Array.isArray(view.rows)) {
      return AgentApprovalPages.unread(ctx.t);
    }
    if (view.kind !== 'notices') {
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
            kit.esc(row.id) + '"><td>' + kit.esc(kit.instantText(row.at, t)) +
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
