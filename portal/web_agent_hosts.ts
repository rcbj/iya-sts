// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_hosts.ts
//
// ---------------------------------------------------------------------------
// AGENT HOSTS (#3028), DRAWN IN THE BROWSER, from
// `GET /account-api/agent-hosts` and `GET /account-api/agent-hosts/host`
// (`portal_agent_hosts.ts`). The list is twenty rows, the same page
// size as Resources I own. One host is `/portal/agent-hosts/host?id=`,
// the query the portal router already forwards. There is no second
// router.
//
// An owner changes operators, other roles, and owners except the last
// one. An operator changes roles and does not assign operators. A
// security-administrator policy is not on this page. Creating,
// deleting and renaming are not either.
//
// The sentences are English literals. The catalogs are not given a
// new key for this slice. The pager still uses `portal.paging.*`.
//
// A `web_` MODULE: it requires other `web_` modules only and logs
// nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_portal_kit');

type Json = any;
type PortalPage = import('../types/account-api').PortalPage;

/**
 * `/portal/agent-hosts` and `/portal/agent-hosts/host`.
 * A static utility class.
 */
class AgentHostPages {
  /**
   * The list.
   */
  static readonly LIST = kit.BASE + '/agent-hosts';
  /**
   * One host. The id is `?id=`.
   */
  static readonly ONE = kit.BASE + '/agent-hosts/host';

  /**
   * A POST to the one-host page. The account operation mirrors that
   * path.
   *
   * @param inner - the fields and the button
   * @param extraClass - a class on the form, or `''`
   * @returns the HTML
   */
  static form(inner: string, extraClass: string): string {
    const cls = extraClass ? ' class="' + extraClass + '"' : '';
    return '<form method="post" action="' + AgentHostPages.ONE + '"' +
      cls + '>' + inner + '</form>';
  }

  /**
   * The host id, which the body carries and the query already named.
   *
   * @param id - the host id
   * @returns the HTML
   */
  static hiddenId(id: string): string {
    return '<input type="hidden" name="id" value="' + kit.esc(id) +
      '">';
  }

  /**
   * One labelled box of lines. A string array is one value a line.
   *
   * @param label - the label's text
   * @param name - the field's name
   * @param value - the lines
   * @returns the HTML
   */
  static lines(label: string, name: string, value: unknown): string {
    const text = Array.isArray(value) ? value.join('\n') : '';
    return '<p><label>' + kit.esc(label) + '<br><textarea name="' +
      kit.esc(name) + '" rows="3" cols="60">' + kit.esc(text) +
      '</textarea></label></p>';
  }

  /**
   * One labelled text box, empty.
   *
   * @param label - the label's text
   * @param name - the field's name
   * @returns the HTML
   */
  static text(label: string, name: string): string {
    return '<p><label>' + kit.esc(label) +
      '<br><input type="text" name="' + kit.esc(name) +
      '" size="60" value=""></label></p>';
  }

  /**
   * Distinguished names, as text. Not a field.
   *
   * @param values - the DNs
   * @returns the HTML
   */
  static listed(values: unknown): string {
    const list = Array.isArray(values) ? values : [];
    if (!list.length) {
      return '<p class="sub">None.</p>';
    }
    return '<ul>' + list.map(function (one: unknown): string {
      return '<li><code>' + kit.esc(String(one || '')) + '</code></li>';
    }).join('') + '</ul>';
  }

  /**
   * The list of hosts this person owns or operates.
   *
   * @param view - `{ kind, rows, paging }`
   * @param ctx - the render context
   * @returns the HTML
   */
  static list(view: Json, ctx: Json): string {
    const rows: Json[] = (view && view.rows) || [];
    const body = rows.length
      ? '<table><tr><th>Name</th><th>How</th></tr>' +
        rows.map(function (row: Json): string {
          const href = AgentHostPages.ONE + kit.queryOf({ id: row.id });
          return '<tr class="agent-row" data-id="' + kit.esc(row.id) +
            '"><td><a href="' + kit.esc(href) + '">' +
            kit.esc(row.displayName || row.id) + '</a></td><td>' +
            kit.esc(row.role || '') + '</td></tr>';
        }).join('') + '</table>'
      : '<p class="sub">No host is yours.</p>';
    return '<div class="card"><h2>Agent hosts</h2>' +
      '<p class="sub">Twenty at a time. A host you own or operate.' +
      '</p>' + body +
      kit.pageNav(AgentHostPages.LIST, (ctx && ctx.query) || {},
        view && view.paging, 'page', ctx.t, true) + '</div>';
  }

  /**
   * One host. No id draws the card and no form. An owner is offered
   * operators, roles, owners and an add. The last owner has no Remove.
   * An operator is offered roles only.
   *
   * @param view - `{ kind, host, role }`
   * @param ctx - the render context
   * @returns the HTML
   */
  static one(view: Json, _ctx: Json): string {
    const host = view && view.host;
    if (!host) {
      return '<div class="card"><h2>Agent host</h2>' +
        '<p class="sub">Open a host from the list.</p></div>';
    }
    const role = String((view && view.role) || '');
    const owns = role === 'owner' || role === 'both';
    const operates = role === 'operator' || owns;
    const owners: string[] = host.owners || [];
    const id = String(host.id || '');
    let forms = '';
    if (owns) {
      forms += '<h3>Operators</h3>' + AgentHostPages.form(
        AgentHostPages.hiddenId(id) +
        AgentHostPages.lines('Operators', 'operators', host.operators) +
        '<button type="submit">Save operators</button>', '');
      forms += '<h3>Roles</h3>' + AgentHostPages.form(
        AgentHostPages.hiddenId(id) +
        AgentHostPages.lines('Roles', 'roles', host.roles) +
        '<button type="submit">Save roles</button>', '');
      forms += '<h3>Owners</h3><p class="sub">The last owner stays. ' +
        'An owner list that is only you is refused.</p>' +
        AgentHostPages.listed(owners) +
        AgentHostPages.form(
          AgentHostPages.hiddenId(id) +
          AgentHostPages.lines('Owners', 'owners', owners) +
          '<button type="submit">Save owners</button>', '');
      if (owners.length > 1) {
        owners.forEach(function (dn: string): void {
          const rest = owners.filter(function (one: string): boolean {
            return one !== dn;
          });
          forms += AgentHostPages.form(
            AgentHostPages.hiddenId(id) +
            AgentHostPages.lines('Owners', 'owners', rest) +
            '<button type="submit">Remove</button>', 'owner-remove');
        });
      }
      forms += '<h3>Add an owner</h3>' + AgentHostPages.form(
        AgentHostPages.hiddenId(id) +
        AgentHostPages.text('Owner', 'addOwner') +
        '<button type="submit">Add owner</button>', '');
    } else if (operates) {
      forms += '<h3>Roles</h3>' + AgentHostPages.form(
        AgentHostPages.hiddenId(id) +
        AgentHostPages.lines('Roles', 'roles', host.roles) +
        '<button type="submit">Save roles</button>', '');
    }
    return '<div class="card"><h2>Agent host</h2>' +
      '<p><strong>' + kit.esc(host.displayName || id) + '</strong></p>' +
      '<p class="sub">' + kit.esc(role) + '</p>' +
      '<h3>Operators</h3>' + AgentHostPages.listed(host.operators) +
      '<h3>Roles</h3>' + AgentHostPages.listed(host.roles) +
      '<p class="sub">A security-administrator policy is not changed ' +
      'here.</p>' + forms + '</div>';
  }

  /**
   * The list, or one host when the answer says so.
   *
   * @param view - the operation's answer
   * @param ctx - the render context
   * @returns the HTML
   */
  static render(view: Json, ctx: Json): string {
    if (view && view.kind === 'host') {
      return AgentHostPages.one(view, ctx);
    }
    return AgentHostPages.list(view, ctx);
  }

  /**
   * The pages, for `web_portal_pages.ts`.
   */
  static readonly PAGES: PortalPage[] = [
    { path: AgentHostPages.LIST,
      operation: '/account-api/agent-hosts',
      render: AgentHostPages.render },
    { path: AgentHostPages.ONE,
      operation: '/account-api/agent-hosts/host',
      render: AgentHostPages.render }
  ];
}

export = AgentHostPages;
