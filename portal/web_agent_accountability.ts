// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_accountability.ts
//
// ---------------------------------------------------------------------------
// THE ACCOUNTABILITY RECORD (#3028, section 23), DRAWN IN THE BROWSER, from
// `GET /account-api/agent-sponsorships/record`
// (`portal_agent_accountability.ts`): each agent with who answers for it and
// what it reaches, whether the row is still what was signed, and the button
// that signs all of them.
//
// THE FORM CARRIES THE DIGEST THE PAGE WAS DRAWN FROM, so that the signature
// is of what the person was shown.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_portal_kit');
import AgentDelegationPages = require('./web_agent_delegations');

type Json = any;
type PortalPage = import('../types/account-api').PortalPage;

/**
 * `/portal/agent-sponsorships/record`. A static utility class.
 */
class AgentAccountabilityPages {
  /**
   * The page.
   */
  static readonly PAGE = kit.BASE + '/agent-sponsorships/record';

  /**
   * One line of an agent, or nothing for an empty one.
   *
   * @param label - the label, already HTML
   * @param value - a text or a list
   * @returns the HTML
   */
  static line(label: string, value: unknown): string {
    const text = ([] as unknown[]).concat(value as Json || [])
      .map(String).filter(Boolean).join(', ');
    return text ? '<tr><th>' + label + '</th><td>' + kit.esc(text) +
      '</td></tr>' : '';
  }

  /**
   * One agent.
   *
   * @param row - the agent's row
   * @param t - the translator
   * @returns the HTML
   */
  static agent(row: Json, t: Json): string {
    const word = (name: string): string =>
      t.html('portalAgents.accountability.' + name);
    const line = AgentAccountabilityPages.line;
    const reach: Json[] = row.reach || [];
    const drill = row.lastDrill;
    const review = row.lastReview;
    return '<h3>' + AgentDelegationPages.agent(row.name, row.id) +
      '</h3><p class="sub">' + word(row.signed ? 'rowSigned' : 'rowChanged') +
      '</p><table>' + line(t.html('portalAgents.sponsorship.purpose'),
                           row.purpose) +
      '<tr><th>' + t.html('portalAgents.delegation.status') + '</th><td>' +
      t.html('portalAgents.sponsorship.lifecycle',
             { value: String(row.state || '') }) + '</td></tr>' +
      line(t.html('portalAgents.sponsorship.owner'), row.owner) +
      line(word('deputy'), row.deputy) +
      line(word('sponsor'), row.sponsor) +
      line(word('operators'), row.operators) +
      line(word('runsAs'), row.runsAs) +
      reach.map((one: Json): string => line(word('mayDo'), [
        one.operations.join(', '), one.audiences.join(', '),
        one.resources.join(', '), one.from].filter(Boolean).join('; ')) +
        line(word('approvers'), one.approvers)).join('') +
      line(word('never'), row.never) +
      line(word('pause'), (row.pauseConditions || [])
        .concat(row.pauseRules || [])) +
      line(word('lastDrill'), drill && kit.instantText(drill.at, t)) +
      line(word('lastReview'), review && kit.instantText(review.at, t)) +
      '</table>';
  }

  /**
   * The page.
   *
   * @param view - the operation's answer
   * @param ctx - the render context
   * @returns the HTML
   */
  static render(view: Json, ctx: Json): string {
    const t = ctx.t;
    const word = (name: string, args?: Json): string =>
      t.html('portalAgents.accountability.' + name, args);
    const rows: Json[] = (view && view.rows) || [];
    const check = (view && view.check) || {};
    const record = view && view.record;
    const rules = (view && view.rules) || {};
    const never = rules.never || { operations: [], resources: [] };
    return '<div class="card"><h2>' + word('heading') +
      '</h2><p class="sub">' + word('lead') + '</p><p>' +
      word('state', { value: String(check.state || 'none') }) + '</p>' +
      (record && record.valid ? '<p>' + word('signedBy', {
        signer: String(record.signer || ''),
        at: kit.instantText(record.signedAt, t) }) + '</p>' : '') +
      (check.digest ? '<form method="post" action="' +
        AgentAccountabilityPages.PAGE + '"><input type="hidden" ' +
        'name="digest" value="' + kit.esc(String(check.digest)) +
        '"><button type="submit">' + word('sign') + '</button></form>' : '') +
      '</div><div class="card"><h2>' + word('agents', {
        count: Number(check.agents || 0) }) + '</h2><table>' +
      AgentAccountabilityPages.line(word('realmNever'),
        never.operations.concat(never.resources)) +
      AgentAccountabilityPages.line(word('realmClasses'), rules.classes) +
      '</table>' + (rows.length ? rows.map((row: Json) =>
        AgentAccountabilityPages.agent(row, t)).join('')
        : '<p class="sub">' + word('empty') + '</p>') +
      kit.pageNav(AgentAccountabilityPages.PAGE, ctx.query || {},
        view && view.paging, 'page', t, true) + '</div>';
  }

  /**
   * The page, for `web_portal_pages.ts`.
   */
  static readonly PAGES: PortalPage[] = [
    { path: AgentAccountabilityPages.PAGE,
      operation: '/account-api/agent-sponsorships/record',
      render: AgentAccountabilityPages.render }
  ];
}

export = AgentAccountabilityPages;
