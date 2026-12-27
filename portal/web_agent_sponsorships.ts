// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_sponsorships.ts
//
// ---------------------------------------------------------------------------
// AGENT SPONSORSHIPS (#3028, section 23), DRAWN IN THE BROWSER, from
// `GET /account-api/agent-sponsorships` (`portal_agent_sponsorships.ts`):
// the requests to take over from a sponsor who left, each with a button to
// accept and one to decline, and the agents whose owner this person stands in
// for. The person who answers for the realm's agents also gets the link to the
// record they sign (`web_agent_accountability.ts`).
//
// The page says what the directory says of an owner. It does not say what the
// deputy may do: the service decides that when they act.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_portal_kit');
import AgentDelegationPages = require('./web_agent_delegations');

type Json = any;
type PortalPage = import('../types/account-api').PortalPage;

/**
 * `/portal/agent-sponsorships`. A static utility class.
 */
class AgentSponsorshipPages {
  /**
   * The page.
   */
  static readonly LIST = kit.BASE + '/agent-sponsorships';

  /**
   * One answer, as a form of one button.
   *
   * @param id - the request
   * @param action - accept or decline
   * @param label - the button's label, already HTML
   * @returns the HTML
   */
  static button(id: unknown, action: string, label: string): string {
    return '<form method="post" action="' + AgentSponsorshipPages.LIST +
      '"><input type="hidden" name="id" value="' +
      kit.esc(String(id || '')) + '"><input type="hidden" name="action" ' +
      'value="' + action + '"><button type="submit">' + label +
      '</button></form>';
  }

  /**
   * A table, or the sentence for an empty one.
   *
   * @param heads - the column headings, already HTML
   * @param rows - the rows' cells, already HTML
   * @param empty - the sentence, already HTML
   * @returns the HTML
   */
  static table(heads: string[], rows: string[][], empty: string): string {
    return rows.length ? '<table><tr>' + heads.map(function (one): string {
      return '<th>' + one + '</th>';
    }).join('') + '</tr>' + rows.map(function (cells): string {
      return '<tr class="agent-row">' + cells.map(function (one): string {
        return '<td>' + one + '</td>';
      }).join('') + '</tr>';
    }).join('') + '</table>' : '<p class="sub">' + empty + '</p>';
  }

  /**
   * The page's two lists.
   *
   * @param view - the operation's answer
   * @param ctx - the render context
   * @returns the HTML
   */
  static render(view: Json, ctx: Json): string {
    const t = ctx.t;
    const word = function (name: string): string {
      return t.html('portalAgents.sponsorship.' + name);
    };
    const agent = function (row: Json): string {
      return AgentDelegationPages.agent(row.agentName, row.agent);
    };
    const asked: Json[] = (view && view.rows) || [];
    const deputies: Json[] = (view && view.deputies) || [];
    const heading = t.html('portalAgents.delegation.agent');
    return '<div class="card"><h2>' + word('heading') +
      '</h2><p class="sub">' + word('lead') + '</p>' +
      AgentSponsorshipPages.table(
        [heading, word('purpose'), word('from'), word('asked'), ''],
        asked.map(function (row: Json): string[] {
          return [agent(row), kit.esc(String(row.purpose || '')),
            kit.esc(String(row.from || '')),
            kit.esc(kit.instantText(row.at, t)),
            AgentSponsorshipPages.button(row.id, 'accept',
              word('accept')) +
            AgentSponsorshipPages.button(row.id, 'decline',
              word('decline'))];
        }), word('empty')) +
      kit.pageNav(AgentSponsorshipPages.LIST, ctx.query || {},
        view && view.paging, 'page', t, true) + '</div>' +
      '<div class="card"><h2>' + word('deputyHeading') +
      '</h2><p class="sub">' + word('deputyLead') + '</p>' +
      AgentSponsorshipPages.table(
        [heading, t.html('portalAgents.delegation.status'), word('owner'),
          word('ownerState')],
        deputies.map(function (row: Json): string[] {
          return [agent(row), t.html('portalAgents.sponsorship.lifecycle',
            { value: String(row.lifecycle || '') }),
            kit.esc(String(row.owner || '')),
            t.html('portalAgents.sponsorship.ownerStateValue',
              { value: String(row.ownerState || '') })];
        }), word('deputyEmpty')) +
      kit.pageNav(AgentSponsorshipPages.LIST, ctx.query || {},
        view && view.deputyPaging, 'deputyPage', t, true) + '</div>' +
      (view && view.accountable === true ? '<div class="card"><h2>' +
        t.html('portalAgents.accountability.heading') + '</h2><p><a href="' +
        AgentSponsorshipPages.LIST + '/record">' +
        t.html('portalAgents.accountability.open') + '</a></p></div>' : '');
  }

  /**
   * The page, for `web_portal_pages.ts`.
   */
  static readonly PAGES: PortalPage[] = [
    { path: AgentSponsorshipPages.LIST,
      operation: '/account-api/agent-sponsorships',
      render: AgentSponsorshipPages.render }
  ];
}

export = AgentSponsorshipPages;
