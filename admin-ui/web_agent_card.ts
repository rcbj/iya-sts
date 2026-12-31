// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_card.ts
//
// ---------------------------------------------------------------------------
// AN AGENT'S A2A AGENT CARD IN THE CONSOLE (#3721): the Agent Card tab of
// Directory → Agents → one agent, and the check of a card from elsewhere on
// the page of the platform that signed it.
//
// Browser code (`web_runtime.ts`), so no function here logs. A card holds
// what its writer typed, so every value goes through `esc()`.
// ---------------------------------------------------------------------------

import WebKit = require('./web_kit');

type Json = any;

const PAGE = '/admin/agents';
const NS = 'consoleAgents.card.';

/**
 * The Agent Card of one agent, and the check of somebody else's.
 */
class AgentCardPage {
  // One form that posts an operation on an agent.
  private static form(id: string, action: string, fields: string,
                      button: string): string {
    return '<form method="post" action="' + PAGE + '">' +
      '<input type="hidden" name="action" value="' + action + '">' +
      (id ? '<input type="hidden" name="id" value="' + WebKit.esc(id) + '">'
        : '') + fields + '<button type="submit">' + button +
      '</button></form>';
  }

  // The box a card is typed or pasted into.
  private static box(t: Json, id: string, text: string,
                     required: boolean): string {
    return '<div class="formrow"><label for="' + id + '">' +
      t.html(NS + 'json') + '</label><textarea id="' + id + '" name="card" ' +
      'rows="16" maxlength="131072" spellcheck="false"' +
      (required ? ' required' : '') + '>' + WebKit.esc(text) +
      '</textarea></div>';
  }

  // The stored card, one member to a line. It is canonical JSON.
  private static pretty(text: unknown): string {
    let out = String(text || '');
    try {
      out = out ? JSON.stringify(JSON.parse(out), null, 2) : '';
    } catch (e) {
      // Shown as it is held.
      out = String(text || (e && ''));
    }
    return out;
  }

  /**
   * The Agent Card tab of one agent.
   *
   * @param t - the translator
   * @param agent - the agent
   * @param card - its `card`: `document`, `visibility` and `url`
   * @param write - whether the reader may change it
   * @returns the HTML
   */
  static tab(t: Json, agent: Json, card: Json, write: boolean): string {
    const esc = WebKit.esc;
    const held = card || {};
    const id = String(agent.id || '');
    const shown = String(held.visibility || 'nobody');
    const row = (name: string, html: string): string => '<tr><th>' +
      t.html(NS + name) + '</th><td>' + html + '</td></tr>';
    const about = WebKit.note(t.html(NS + 'lead')) + (held.document
      ? '<div class="wide"><table class="grid"><tbody>' +
        row('visibility', t.html(NS + 'shown', { to: shown })) +
        row('address', '<code>' + esc(held.url || '') + '</code>') +
        '</tbody></table></div>'
      : '<p>' + t.html(NS + 'none') + '</p>');
    if (!write) {
      return WebKit.frame(about + (held.document
        ? '<pre>' + esc(AgentCardPage.pretty(held.document)) + '</pre>' : ''));
    }
    const choice = '<div class="formrow"><label for="agent-card-shown">' +
      t.html(NS + 'visibility') + '</label><select id="agent-card-shown" ' +
      'name="visibility">' + ['nobody', 'registry', 'everybody'].map((one) =>
        '<option value="' + one + '"' + (one === shown ? ' selected' : '') +
        '>' + t.html(NS + 'shown', { to: one }) + '</option>').join('') +
      '</select></div>';
    return WebKit.frame(about) + WebKit.frame(AgentCardPage.form(id,
      'setCard', AgentCardPage.box(t, 'agent-card-json',
        AgentCardPage.pretty(held.document), false) + choice + '<p>' +
        t.html(NS + 'help') + '</p>', t.html(NS + 'save'))) +
      (held.document ? WebKit.frame('<p>' + t.html(NS + 'skillsHelp') +
        '</p>' + AgentCardPage.form(id, 'importCardSkills', '',
        t.html(NS + 'skills'))) : '');
  }

  /**
   * The check of a card against one platform's keys.
   *
   * @param t - the translator
   * @param platform - the registration's id
   * @returns the HTML
   */
  static check(t: Json, platform: string): string {
    return WebKit.frame('<h3>' + t.html(NS + 'checkHeading') + '</h3><p>' +
      t.html(NS + 'checkHelp') + '</p>' + AgentCardPage.form('',
      'verifyCard', '<input type="hidden" name="platform" value="' +
        WebKit.esc(platform) + '">' + AgentCardPage.box(t,
        'agent-card-check', '', true), t.html(NS + 'check')));
  }
}

export = AgentCardPage;
