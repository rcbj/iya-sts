// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_continuations.ts
//
// ---------------------------------------------------------------------------
// DIRECTORY → AGENTS → CONTINUED WORK (#3513), drawn in the browser from
// `GET /admin-api/agent-sessions/continuations`
// (`mgmt-api/agent_continuations_api.ts`): work one application's agent
// began for a person and others carry on, each step under it. A writer may
// end the work, or one step with those after it. The acts post to
// `/admin/agent-continuations`, and the access-control policy decides each
// there, so a button drawn here may still be refused.
//
// A static utility class, on `web_kit.ts`'s terms: it holds no state, logs
// nothing, and is bundled for a browser because `web_pages.ts` imports it.
// ---------------------------------------------------------------------------
import WebKit = require('./web_kit');

type Json = any;

const PAGE = '/admin/agent-continuations';

const HEADS = ['person', 'began', 'steps', 'started', 'until', 'status'];

/**
 * Draws Directory → Agents → Continued work from its view.
 */
class AgentContinuationsPage {
  /**
   * One act's form.
   *
   * @param id - the chain or the step
   * @param action - `end` or `revoke`
   * @param t - the translator
   * @returns the HTML
   */
  static form(id: string, action: string, t: Json): string {
    const esc = WebKit.esc;
    return '<form method="post" action="' + PAGE + '" class="inline">' +
      '<input type="hidden" name="action" value="' + esc(action) + '">' +
      '<input type="hidden" name="id" value="' + esc(id) + '">' +
      '<button type="submit" class="danger">' +
      t.html('consoleAgentContinuations.act', { name: action }) +
      '</button></form>';
  }

  /**
   * One step: which agent, for which authorization server, and when.
   *
   * @param t - the translator
   * @param one - the step
   * @param open - whether it may be revoked here
   * @returns the list item
   */
  static step(t: Json, one: Json, open: boolean): string {
    const esc = WebKit.esc;
    const revoked = one.revoked === true;
    return '<li><code>' + esc(one.actor.sub) + '</code> → ' +
      esc(one.audience) + '<br>' + esc(WebKit.instantText(one.createdAt)) +
      ' ' + (revoked ? t.html('consoleAgentContinuations.revoked')
        : (open ? AgentContinuationsPage.form(String(one.id), 'revoke', t)
          : '')) + '</li>';
  }

  /**
   * One piece of work.
   *
   * @param t - the translator
   * @param row - the chain
   * @param write - whether the reader may act
   * @returns the table row
   */
  static row(t: Json, row: Json, write: boolean): string {
    const esc = WebKit.esc;
    const open = write && row.state === 'live';
    return '<tr><td>' + esc(row.username) + '</td><td><code>' +
      esc(row.startedBy.sub) + '</code><br>' + esc(row.client) +
      '</td><td><ol>' + row.steps.map(function (one: Json): string {
        return AgentContinuationsPage.step(t, one, open);
      }).join('') + '</ol></td><td>' +
      esc(WebKit.instantText(row.createdAt)) + '</td><td>' +
      esc(WebKit.instantText(row.expiresAt)) + '</td><td>' +
      t.html('consoleAgentContinuations.state', { state: row.state }) +
      '</td>' + (write ? '<td>' + (open
        ? AgentContinuationsPage.form(String(row.id), 'end', t) : '') +
        '</td>' : '') + '</tr>';
  }

  /**
   * Draws the page's body from its view.
   *
   * @param view - `GET /admin-api/agent-sessions/continuations`'s answer
   * @param ctx - the render context
   * @returns the body as HTML
   */
  static render(view: Json, ctx: Json): string {
    const c = ctx || WebKit.context();
    const t = c.t;
    const v = view || {};
    const write = c.write === true;
    const heads = HEADS.concat(write ? ['change'] : []);
    const body = (v.continuations || []).map(function (row: Json): string {
      return AgentContinuationsPage.row(t, row, write);
    }).join('');
    const more = v.next ? '<p><a href="' + PAGE + '?after=' +
      WebKit.esc(encodeURIComponent(String(v.next))) + '">' +
      t.html('consoleAgentContinuations.more') + '</a></p>' : '';
    return WebKit.note(t.html('consoleAgentContinuations.lead')) +
      WebKit.frame('<div class="wide"><table class="grid"><caption>' +
        t.html('consoleAgentContinuations.page') +
        '</caption><thead><tr>' + heads.map(function (name): string {
          return '<th>' + t.html('consoleAgentContinuations.head',
            { name: name }) + '</th>';
        }).join('') + '</tr></thead><tbody>' + (body ||
          '<tr><td colspan="' + heads.length + '">' +
          t.html('consoleAgentContinuations.empty') + '</td></tr>') +
        '</tbody></table></div>' + more);
  }
}

export = AgentContinuationsPage;
