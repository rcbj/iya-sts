// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_risk.ts
//
// ---------------------------------------------------------------------------
// DIRECTORY → AGENT RISK (#3028, section 15), drawn in the browser from
// `GET /admin-api/agent-risk` (`mgmt-api/agent_risk_api.ts`): the agents
// marked as compromised, and with `?agent=` how one agent stands. A writer
// may score an agent and mark it as compromised. Only a Security
// Administrator is shown the act that takes a mark off. The acts post to
// `/admin/agent-risk` and so reach `POST /admin-api/agent-risk/<action>`,
// where the access-control policy decides each.
//
// A static utility class, on `web_kit.ts`'s terms: it holds no state, logs
// nothing, and is bundled for a browser because `web_pages.ts` imports it.
// ---------------------------------------------------------------------------
import WebKit = require('./web_kit');
import ReasonField = require('../common/web_reason_field');

type Json = any;

const PAGE = '/admin/agent-risk';

const NS = 'consoleAgentRisk.';

/**
 * Draws Directory → Agents → Risk from its view.
 */
class AgentRiskPage {
  /**
   * One act's form, with why.
   *
   * @param t - the translator
   * @param id - the agent
   * @param action - the act
   * @param fields - the HTML of its other fields
   * @param danger - whether it is destructive
   * @returns the HTML
   */
  static form(t: Json, id: string, action: string, fields: string,
              danger?: boolean): string {
    const esc = WebKit.esc;
    const reason = 'agent-risk-' + action + '-reason';
    return '<form method="post" action="' + PAGE + '">' +
      '<input type="hidden" name="action" value="' + esc(action) + '">' +
      '<input type="hidden" name="agent" value="' + esc(id) + '">' + fields +
      '<div class="formrow"><label for="' + reason + '">' +
      t.html(NS + 'reason') + '</label>' + ReasonField.control(
        ReasonField.ACTS[action] ? action : 'assess', t,
        { id: reason, max: 256 }) + '</div>' +
      '<button type="submit"' + (danger ? ' class="danger"' : '') + '>' +
      t.html(NS + action) + '</button></form>';
  }

  /**
   * A table.
   *
   * @param t - the translator
   * @param caption - the key of its caption
   * @param heads - the keys of its columns
   * @param rows - the cells of each row, as HTML
   * @returns the HTML
   */
  static table(t: Json, caption: string, heads: string[],
               rows: string[][]): string {
    return '<div class="wide">' +
      '<table class="grid"><caption>' + t.html(NS + caption) +
      '</caption><thead><tr>' + heads.map(function (one: string): string {
        return '<th>' + t.html(NS + one) + '</th>';
      }).join('') + '</tr></thead><tbody>' + (rows.map(function (cells:
        string[]): string {
        return '<tr><td>' + cells.join('</td><td>') + '</td></tr>';
      }).join('') || '<tr><td colspan="' + String(heads.length) + '">' +
        t.html(NS + 'none') + '</td></tr>') + '</tbody></table></div>';
  }

  /**
   * One agent: its level, what it stands on, and the acts.
   *
   * @param t - the translator
   * @param risk - how it stands
   * @param c - the render context
   * @returns the HTML
   */
  static detail(t: Json, risk: Json, c: Json): string {
    const esc = WebKit.esc;
    const id = String(risk.agentId || '');
    const row = function (name: string, value: string): string {
      return '<tr><th>' + t.html(NS + name) + '</th><td>' + value +
        '</td></tr>';
    };
    const yes = (value: unknown): string =>
      t.html(NS + (value === true ? 'yes' : 'no'));
    const table = '<div class="wide"><table class="grid"><tbody>' +
      row('agent', '<a href="/admin/agents?agent=' +
        esc(encodeURIComponent(id)) + '"><code>' + esc(id) + '</code></a>') +
      row('level', '<code>' + esc(risk.level) + '</code>') +
      row('unassessed', yes(risk.unassessed)) +
      row('compromised', yes(risk.compromised)) + '</tbody></table></div>';
    const scores = AgentRiskPage.table(t, 'assessments', ['at', 'level',
      'score', 'source', 'signals', 'reason', 'counts'],
    (risk.assessments || []).map(function (one: Json): string[] {
      return [esc(WebKit.instantText(one.at)),
        '<code>' + esc(one.level) + '</code>',
        esc(String(one.score)), esc(one.source) + (one.by ? '<br>' +
          esc(one.by) : ''), esc((one.signals || []).join(', ') || '—'),
        esc(ReasonField.said(one.reason, t) || '—'), yes(one.counts)];
    }));
    const assess = '<div class="formrow"><label for="agent-risk-score">' +
      t.html(NS + 'score') + '</label><input type="number" ' +
      'id="agent-risk-score" name="score" min="0" step="any" required></div>';
    const acts = (c.write ? WebKit.frame(AgentRiskPage.form(t, id, 'assess',
      assess)) : '') + (c.write && !risk.compromised ? WebKit.frame(
      AgentRiskPage.form(t, id, 'compromise', '', true)) : '') +
      (c.security && risk.compromised ? WebKit.frame(
        AgentRiskPage.form(t, id, 'clearCompromise', '')) : '');
    return WebKit.frame('<p><a href="' + PAGE + '">' +
      t.html('console.nav.agent-risk') + '</a></p>' + table + scores) + acts;
  }

  /**
   * The agents marked as compromised, a page at a time.
   *
   * @param t - the translator
   * @param marks - the marks
   * @param paging - optional; the answer's paging
   * @returns the HTML
   */
  static list(t: Json, marks: Json[], paging?: Json): string {
    const esc = WebKit.esc;
    const pg = Object.assign({ pages: 1, param: 'page', noun: '' },
                             paging || {});
    const nav = WebKit.pageNavPair(PAGE, pg.perPage
      ? { per: String(pg.perPage) } : {}, pg, t);
    return WebKit.frame(nav.head + AgentRiskPage.table(t, 'marked',
      ['agent', 'at', 'source', 'reason'], marks.map(function (one: Json):
        string[] {
        return ['<a href="' + PAGE + '?agent=' +
          esc(encodeURIComponent(String(one.agentId || ''))) + '"><code>' +
          esc(one.agentId) + '</code></a>', esc(WebKit.instantText(one.at)),
        esc(one.source) +
          (one.by && one.by !== one.source ? '<br>' + esc(one.by) : ''),
        esc(ReasonField.said(one.reason, t) || '—')];
      })) + nav.foot);
  }

  /**
   * Draws the page's body from its view.
   *
   * @param view - `GET /admin-api/agent-risk`'s answer
   * @param ctx - the render context
   * @returns the body as HTML
   */
  static render(view: Json, ctx: Json): string {
    const c = ctx || WebKit.context();
    const t = c.t;
    const v = view || {};
    return WebKit.note(t.html(NS + 'lead')) + (v.risk
      ? AgentRiskPage.detail(t, v.risk, c)
      : AgentRiskPage.list(t, v.compromised || [], v.paging));
  }
}

export = AgentRiskPage;
