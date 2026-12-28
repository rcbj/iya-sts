// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_evidence.ts
//
// ---------------------------------------------------------------------------
// THE PAGE A WORKLOAD-EVIDENCE LINK OPENS (#3028), DRAWN IN THE BROWSER from
// `GET /account-api/agent-evidence` (`portal_agent_evidence.ts`): the agent,
// its SPIFFE credentials, and the box the person writes in.
//
// Outside the column: it is reached from the message and from nowhere else.
// THE TOKEN RIDES IN THE FORM, as an address verification's does.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_portal_kit');

type Json = any;
type PortalPage = import('../types/account-api').PortalPage;

/**
 * `/portal/agent-evidence`. A static utility class.
 */
class AgentEvidencePage {
  /**
   * The page. The link's token is in the address's fragment.
   */
  static readonly PATH = kit.BASE + '/agent-evidence';

  /**
   * The form: which credential, what runs behind it, and for how long.
   *
   * @param view - the operation's answer
   * @param t - the translator
   * @returns the HTML
   */
  static form(view: Json, t: Json): string {
    const label = function (name: string): string {
      return t.html('portalAgents.evidence.' + name);
    };
    const credentials: Json[] = view.credentials || [];
    return '<p class="sub">' + label('lead') + '</p><table>' +
      '<tr><th scope="row">' + t.html('portalAgents.delegation.agent') +
      '</th><td>' + (view.agentName ? kit.esc(view.agentName) + '<br>' :
        '') + '<code>' + kit.esc(view.agent || '') + '</code></td></tr>' +
      '<tr><th scope="row">' + label('linkExpires') + '</th><td>' +
      kit.esc(kit.instantText(view.expiresAt, t)) + '</td></tr></table>' +
      '<form method="post" action="' + AgentEvidencePage.PATH +
      '" data-integer="expiresInDays">' +
      '<input type="hidden" name="token" value="' +
      kit.esc(view.token || '') + '">' +
      '<p><label>' + label('credential') +
      '<br><select name="credential" required>' +
      credentials.map(function (one: Json): string {
        return '<option value="' + kit.esc(one.id) + '">' +
          kit.esc(one.ref) + '</option>';
      }).join('') + '</select></label></p>' +
      '<p><label>' + label('text') +
      '<br><textarea name="text" rows="8" cols="60" maxlength="4096" ' +
      'required></textarea></label><br><span class="sub">' +
      label('textHint') + '</span></p>' +
      '<p><label>' + label('days') +
      '<br><input type="number" name="expiresInDays" min="1" max="365" ' +
      'value="30" required></label></p><p><button type="submit">' +
      label('submit') + '</button></p></form>';
  }

  /**
   * The page: a refusal, the form, or that it is recorded.
   *
   * @param view - the operation's answer
   * @param ctx - the render context
   * @returns the HTML
   */
  static render(view: Json, ctx: Json): string {
    const t = ctx.t;
    const said = view || {};
    return '<div class="card"><h2>' +
      t.html('portalAgents.evidence.heading') + '</h2>' +
      (said.refused ? '<div class="err" role="alert">' +
        kit.esc(said.refused) + '</div><p class="sub">' +
        t.html('portalAgents.evidence.again') + '</p>'
        : said.submitted ? '<p>' + t.html('portalAgents.evidence.done') +
          '</p>' : AgentEvidencePage.form(said, t)) + '</div>';
  }

  /**
   * The page, for `web_portal_pages.ts`.
   */
  static readonly PAGES: PortalPage[] = [
    { path: AgentEvidencePage.PATH,
      operation: '/account-api/agent-evidence',
      linkToken: true,
      render: AgentEvidencePage.render }
  ];
}

export = AgentEvidencePage;
