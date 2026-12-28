// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_standing.ts
//
// ---------------------------------------------------------------------------
// DIRECTORY → STANDING APPROVALS (#3028, section 13), drawn in the browser
// from `GET /admin-api/agent-standing` (`mgmt-api/agent_standing_api.ts`):
// what people let agents repeat, 50 a page, newest first. Nothing here gives
// one. A writer may revoke one, shorten one, and put back one that an error
// or a risk ended. The acts post to `/admin/agent-standing` and so reach
// `POST /admin-api/agent-standing/<action>`. The access-control and the
// agent-approval policy decide each there, so a button drawn here may still
// be refused.
//
// A static utility class, on `web_kit.ts`'s terms: it holds no state, logs
// nothing, and is bundled for a browser because `web_pages.ts` imports it.
// ---------------------------------------------------------------------------
import WebKit = require('./web_kit');

type Json = any;

const PAGE = '/admin/agent-standing';

// What an administrator can put back after a review.
const REVIEWED = ['error', 'risk'];

/**
 * Draws Directory → Agents → Standing approvals from its view.
 */
class AgentStandingPage {
  /**
   * One act's form.
   *
   * @param id - the standing approval
   * @param action - the act
   * @param fields - the HTML of its fields
   * @param button - the button's HTML label
   * @param danger - whether it is destructive
   * @returns the HTML
   */
  static form(id: string, action: string, fields: string, button: string,
              danger?: boolean): string {
    const esc = WebKit.esc;
    return '<form method="post" action="' + PAGE + '" class="inline">' +
      '<input type="hidden" name="action" value="' + esc(action) + '">' +
      '<input type="hidden" name="id" value="' + esc(id) + '">' + fields +
      '<button type="submit"' + (danger ? ' class="danger"' : '') + '>' +
      button + '</button></form>';
  }

  /**
   * A whole number an administrator may lower.
   *
   * @param id - the input's id
   * @param name - the field
   * @param label - the label as HTML
   * @param most - the largest it may be
   * @returns the HTML
   */
  static number(id: string, name: string, label: string,
                most: number): string {
    const esc = WebKit.esc;
    return '<label for="' + esc(id) + '">' + label + '</label> ' +
      '<input type="number" id="' + esc(id) + '" name="' + esc(name) +
      '" min="1" max="' + esc(String(most)) + '" value="' +
      esc(String(most)) + '" required> ';
  }

  /**
   * The details that are bound, one a line.
   *
   * @param t - the translator
   * @param row - the standing approval
   * @returns the HTML
   */
  static limits(t: Json, row: Json): string {
    return (row.limits || []).map(function (one: Json): string {
      return WebKit.esc(one.name) + ': ' +
        t.html('consoleAgentStanding.limit', { limit: String(one.limit),
          value: String(one.value) });
    }).join('<br>') || '—';
  }

  /**
   * What may be done with one now.
   *
   * @param t - the translator
   * @param row - the standing approval
   * @returns the HTML of the forms
   */
  static acts(t: Json, row: Json): string {
    const id = String(row.id || '');
    let out = '';
    if (row.state === 'active') {
      const days = Math.max(1, Math.round((Date.parse(row.endsAt) -
        Date.parse(row.at)) / 86400000) || 1);
      out = AgentStandingPage.form(id, 'schedule',
        AgentStandingPage.number('standing-days-' + id, 'days',
          t.html('consoleAgentStanding.days'), days) +
        AgentStandingPage.number('standing-runs-' + id, 'runs',
          t.html('consoleAgentStanding.runs'), Number(row.maxRuns)),
        t.html('consoleAgentStanding.shorten')) +
        AgentStandingPage.form(id, 'revoke', '',
          t.html('consoleAgentStanding.revoke'), true);
    } else if (row.state === 'ended' && REVIEWED.indexOf(row.reason) >= 0) {
      out = AgentStandingPage.form(id, 'restore', '',
        t.html('consoleAgentStanding.restore'));
    }
    return out;
  }

  /**
   * One standing approval.
   *
   * @param t - the translator
   * @param row - the standing approval
   * @param write - whether the reader may act
   * @returns the table row
   */
  static row(t: Json, row: Json, write: boolean): string {
    const esc = WebKit.esc;
    const agent = String(row.agentId || '').replace(/^urn:uuid:/i, '');
    return '<tr><td><a href="/admin/agents?agent=' +
      esc(encodeURIComponent(agent)) + '"><code>' + esc(agent) +
      '</code></a></td><td>' + esc(row.operation) + '<br><code>' +
      esc(row.resource) + '</code></td><td>' +
      AgentStandingPage.limits(t, row) + '</td><td>' + esc(row.chosenBy) +
      '<br>' + esc(WebKit.instantText(row.at)) + '</td><td>' +
      esc(String(row.runs)) + ' / ' +
      esc(String(row.maxRuns)) + '</td><td>' + 
      esc(WebKit.instantText(row.endsAt)) + '</td><td>' +
      t.html('consoleAgentStanding.state', {
        state: String(row.state === 'ended' ? row.reason : row.state) }) +
      '</td>' + (write ? '<td>' + AgentStandingPage.acts(t, row) + '</td>'
        : '') + '</tr>';
  }

  /**
   * Draws the page's body from its view.
   *
   * @param view - `GET /admin-api/agent-standing`'s answer
   * @param ctx - the render context
   * @returns the body as HTML
   */
  static render(view: Json, ctx: Json): string {
    const c = ctx || WebKit.context();
    const t = c.t;
    const v = view || {};
    const rows: Json[] = v.standing || [];
    const paging = v.paging || {};
    const first = (Number(paging.page) - 1) * Number(paging.per) + 1;
    const nav = WebKit.pageNavPair(PAGE, {}, Object.assign({ pages: 1 },
      paging, { param: 'page', noun: '', firstRow: rows.length ? first : 0,
                lastRow: first + rows.length - 1 }), t);
    const heads = ['agent', 'activity', 'limits', 'by', 'taken', 'until',
      'status'].concat(c.write ? ['acts'] : []).map(
      function (name: string): string {
        return '<th>' + t.html('consoleAgentStanding.head', { name: name }) +
          '</th>';
      }).join('');
    const table = '<div class="wide"><table class="grid"><caption>' +
      t.html('consoleAgentStanding.page') + '</caption><thead><tr>' + heads +
      '</tr></thead><tbody>' + (rows.map(function (row: Json): string {
        return AgentStandingPage.row(t, row, c.write === true);
      }).join('') || '<tr><td colspan="' + (c.write ? 8 : 7) + '">' +
        t.html('consoleAgentStanding.empty') + '</td></tr>') +
      '</tbody></table></div>';
    return WebKit.note(t.html('consoleAgentStanding.lead')) +
      WebKit.frame(nav.head + table + nav.foot);
  }
}

export = AgentStandingPage;
