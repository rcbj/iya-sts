// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_tabs.ts
//
// ---------------------------------------------------------------------------
// RESOURCES I OWN → AGENTS IS ONE PAGE WITH TABS (#3272, rcbj, 2026-12-24),
// in place of five entries under How I sign in.
//
// EACH TAB KEEPS ITS ADDRESS AND ITS OPERATION, and is drawn inside the one
// bar, so a mail's link opens its tab with the request it names. A page under
// a tab (one host, one delegation) is drawn inside the bar as well, and its
// tab leads back to the list.
//
// A TAB IS NOT DRAWN where its page is off (`offers.pages`), or where the
// person has nothing in it (`offers.tabs`, said by the server and only when it
// could read it). Its address still opens it: a link to a request that was
// answered since says that nothing waits, and not that the page is off.
//
// A TAB WITH SOMETHING WAITING SHOWS THE NUMBER (`offers.waiting`), read when
// the portal was opened. A list that is drawn has the number of now.
//
// Another tab is a row of TABS here, a name in `portalAgents.tabs`, and the
// `offers` member its address has (`PortalShell.offerKeyOf()`), which
// `portal_offers.ts` answers.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_portal_kit');

type Json = any;
type PortalPage = import('../types/account-api').PortalPage;

interface AgentTab {
  // The address of its list.
  path: string;
  // What the console calls it, where each has a switch (Portal pages).
  label: string;
  heading: string;
  // Its member of `offers`, and its name in `portalAgents.tabs`.
  key: string;
  // How many wait for the person, from the list's own answer.
  waiting?: (view: Json) => unknown;
}

const TABS: AgentTab[] = [
  { path: kit.BASE + '/agent-approvals', key: 'agentApprovals',
    label: 'Agent approvals', heading: 'Approval tasks waiting for you',
    waiting: (view: Json): unknown => view.waiting },
  { path: kit.BASE + '/agent-notifications', key: 'agentNotifications',
    label: 'Agent notifications', heading: 'Notifications for you' },
  { path: kit.BASE + '/agent-delegations', key: 'agentDelegations',
    label: 'Agent delegations', heading: 'What agents may do for you' },
  { path: kit.BASE + '/agent-hosts', key: 'agentHosts',
    label: 'Agent hosts', heading: 'Agent hosts you own or operate' },
  { path: kit.BASE + '/agent-sponsorships', key: 'agentSponsorships',
    label: 'Agent sponsorships', heading: 'Agents you are asked to sponsor',
    waiting: (view: Json): unknown => view.paging && view.paging.total },
  // For an Agent Supervisor alone (#3271): its page is off for anybody else.
  // A suspended agent is listed there and waits for nobody.
  { path: kit.BASE + '/agent-supervision', key: 'agentSupervision',
    label: 'Agent supervision', heading: 'Agents you supervise',
    waiting: (view: Json): unknown => (view.waiting || []).reduce(
      (sum: number, one: Json): number => sum +
        (one.show === 'suspended' ? 0 : Number(one.count) || 0), 0) }
];

/**
 * The tab bar of Resources I own → Agents. A static utility class.
 */
class AgentTabs {
  /** The page the column lists. */
  static readonly HOME = kit.BASE + '/agents';
  static readonly TABS = TABS;

  /**
   * The tab a page belongs to: its own, or the one it is under.
   *
   * @param path - the page's path
   * @returns the tab, or null for a page of another part of the portal
   */
  static of(path: string): AgentTab | null {
    return TABS.filter(function (one: AgentTab): boolean {
      return one.path === path || String(path).indexOf(one.path + '/') === 0;
    })[0] || null;
  }

  /**
   * The tabs this person has, in their order.
   *
   * @param offers - `me.offers`, or absent, which hides none
   * @param current - optional; the open tab, which is drawn in any case
   * @returns the tabs
   */
  static shown(offers: Json, current?: AgentTab | null): AgentTab[] {
    const said = offers || {};
    return TABS.filter(function (one: AgentTab): boolean {
      return one === current || ((said.pages || {})[one.key] !== false &&
        (said.tabs || {})[one.key] !== false);
    });
  }

  /**
   * Where the column's page leads: the first tab the person has.
   *
   * @param offers - `me.offers`, or absent
   * @returns its address, or '' where there is none
   */
  static first(offers: Json): string {
    const shown = AgentTabs.shown(offers);
    return shown.length ? shown[0].path : '';
  }

  /**
   * One page's cards, under the bar.
   *
   * @param path - the page's path
   * @param view - its operation's answer
   * @param ctx - the render context
   * @param html - its cards
   * @returns the bar and the cards
   */
  static within(path: string, view: Json, ctx: Json, html: string): string {
    const t = ctx.t;
    const current = AgentTabs.of(path);
    const offers = (ctx.me && ctx.me.offers) || {};
    if (current && current.path === path && current.waiting && view) {
      const n = Number(current.waiting(view));
      if (Number.isFinite(n)) {
        // For the bar of the next tab as well.
        offers.waiting = Object.assign({}, offers.waiting,
          { [current.key]: n });
      }
    }
    return '<nav class="ptabbar agenttabs" aria-label="' +
      kit.esc(t.text('portalAgents.tabs', { name: 'all' })) + '">' +
      AgentTabs.shown(offers, current).map(function (one: AgentTab): string {
        const n = Number((offers.waiting || {})[one.key]) || 0;
        const label = t.text('portalAgents.tabs', { name: one.key });
        return '<a href="' + kit.esc(one.path) + '"' +
          (one === current ? ' aria-current="' +
            (one.path === path ? 'page' : 'true') + '"' : '') +
          (n > 0 ? ' aria-label="' + kit.esc(t.text('portalAgents.tabWaiting',
            { tab: label, n: String(n) })) + '"' : '') + '>' +
          kit.esc(label) + (n > 0 ? ' <span class="tabcount">' +
            kit.esc(String(n)) + '</span>' : '') + '</a>';
      }).join('') + '</nav>' + html;
  }

  /**
   * A page's row, drawn under the bar where it is one of these tabs' and
   * unchanged where it is not.
   *
   * @param row - the row
   * @returns the row to list
   */
  static page(row: PortalPage): PortalPage {
    return !AgentTabs.of(row.path) ? row : Object.assign({}, row, {
      render: function (view: Json, ctx: Json): string {
        return AgentTabs.within(row.path, view, ctx, row.render(view, ctx));
      } });
  }
}

export = AgentTabs;
