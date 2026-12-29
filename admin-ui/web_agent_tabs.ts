// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_tabs.ts
//
// ---------------------------------------------------------------------------
// DIRECTORY → AGENTS IS ONE PAGE WITH TABS (#3272, rcbj, 2026-12-24), in
// place of six entries in the menu and a page behind a link.
//
// EACH TAB KEEPS ITS ADDRESS AND ITS OPERATION, and is drawn inside the one
// bar. So an old address opens its tab with its query, a list is read when
// its tab is opened and not before, and a list that cannot be read does not
// take the others with it. Every tab is a link, the current one as well: on
// one agent or one delegation it leads back to the list
// (`WebKit.tabbedPanels()`'s `href`).
//
// A page that joins them is a row of TABS, `within` on its row in
// `web_pages.ts`, and a word in `consoleAgents.tabs`.
// ---------------------------------------------------------------------------
import WebKit = require('./web_kit');
import DocLinks = require('../common/web_doc_links');

type Json = any;

// The address, and its name in `consoleAgents.tabs`.
const TABS: [string, string][] = [
  ['/admin/agents', 'agents'],
  ['/admin/agent-hosts', 'hosts'],
  ['/admin/agent-delegations', 'delegations'],
  ['/admin/agent-holds', 'holds'],
  ['/admin/agent-platforms', 'platforms'],
  ['/admin/agent-standing', 'standing'],
  ['/admin/agent-continuations', 'continuations'],
  ['/admin/agent-risk', 'risk'],
  ['/admin/agent-accountability', 'accountability']
];

/**
 * The tab bar of Directory → Agents.
 */
class AgentTabs {
  /** The page all of them are tabs of, which the menu names. */
  static readonly HOME = '/admin/agents';

  /**
   * The addresses, in the order of the tabs.
   *
   * @returns the paths
   */
  static paths(): string[] {
    return TABS.map((one) => one[0]);
  }

  /**
   * One tab's body inside the bar.
   *
   * @param path - the tab's address
   * @param html - its body
   * @param t - the translator
   * @returns the bar, with the body under it
   */
  static within(path: string, html: string, t: Json): string {
    return WebKit.tabbedPanels('agent-tabs', TABS.map(
      ([address, name]): Json => Object.assign(
        { id: 'agents-tab-' + name, href: address,
          label: t.text('consoleAgents.tabs', { name: name }) },
        address === path
          ? { html: html, docs: DocLinks.forConsolePage(address) } : {})));
  }

  /**
   * A renderer whose body is drawn inside the bar.
   *
   * @param path - the tab's address
   * @param render - the renderer of its body
   * @returns the renderer of the page
   */
  static page(path: string, render: (view: Json, ctx: Json) => string):
    (view: Json, ctx?: Json) => string {
    return (view: Json, ctx?: Json): string => {
      const context = ctx || WebKit.context();
      return AgentTabs.within(path, render(view, context), context.t);
    };
  }
}

export = AgentTabs;
