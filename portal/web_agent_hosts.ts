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
// Every sentence is a message of the `portalAgents` catalogs, which
// `web_agent_approvals.ts` shares. A host's name, its DNs and its role
// names are DATA, drawn as they came.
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
   * @param label - the label, already HTML
   * @param name - the field's name
   * @param value - the lines
   * @returns the HTML
   */
  static lines(label: string, name: string, value: unknown): string {
    const text = Array.isArray(value) ? value.join('\n') : '';
    return '<p><label>' + label + '<br><textarea name="' +
      kit.esc(name) + '" rows="3" cols="60">' + kit.esc(text) +
      '</textarea></label></p>';
  }

  /**
   * One labelled text box, empty.
   *
   * @param label - the label, already HTML
   * @param name - the field's name
   * @returns the HTML
   */
  static text(label: string, name: string): string {
    return '<p><label>' + label +
      '<br><input type="text" name="' + kit.esc(name) +
      '" size="60" value=""></label></p>';
  }

  /**
   * Distinguished names, as text. Not a field.
   *
   * @param values - the DNs
   * @param t - the translator
   * @returns the HTML
   */
  static listed(values: unknown, t: Json): string {
    const list = Array.isArray(values) ? values : [];
    if (!list.length) {
      return '<p class="sub">' + t.html('portalAgents.host.none') +
        '</p>';
    }
    return '<ul>' + list.map(function (one: unknown): string {
      return '<li><code>' + kit.esc(String(one || '')) + '</code></li>';
    }).join('') + '</ul>';
  }

  /**
   * How the host is this person's, in the page's language.
   *
   * @param role - `owner`, `operator` or `both`
   * @param t - the translator
   * @returns the HTML
   */
  static placed(role: unknown, t: Json): string {
    return role ? t.html('portalAgents.host.place',
      { place: String(role) }) : '';
  }

  /**
   * One editable list: its heading, the lines and the save button.
   *
   * @param id - the host id
   * @param name - the field's name
   * @param value - the lines
   * @param label - the label, already HTML
   * @param save - the button's label, already HTML
   * @returns the HTML
   */
  static editor(id: string, name: string, value: unknown, label: string,
                save: string): string {
    return AgentHostPages.form(AgentHostPages.hiddenId(id) +
      AgentHostPages.lines(label, name, value) +
      '<button type="submit">' + save + '</button>', '');
  }

  /**
   * The list of hosts this person owns or operates.
   *
   * @param view - `{ kind, rows, paging }`
   * @param ctx - the render context
   * @returns the HTML
   */
  static list(view: Json, ctx: Json): string {
    const t = ctx.t;
    const rows: Json[] = (view && view.rows) || [];
    const body = rows.length
      ? '<table><tr><th>' + t.html('portalAgents.hosts.name') +
        '</th><th>' + t.html('portalAgents.hosts.how') + '</th></tr>' +
        rows.map(function (row: Json): string {
          const href = AgentHostPages.ONE + kit.queryOf({ id: row.id });
          return '<tr class="agent-row" data-id="' + kit.esc(row.id) +
            '"><td><a href="' + kit.esc(href) + '">' +
            kit.esc(row.displayName || row.id) + '</a></td><td>' +
            AgentHostPages.placed(row.role, t) + '</td></tr>';
        }).join('') + '</table>'
      : '<p class="sub">' + t.html('portalAgents.hosts.empty') + '</p>';
    return '<div class="card"><h2>' + t.html('portalAgents.hosts.heading') +
      '</h2><p class="sub">' + t.html('portalAgents.hosts.lead') +
      '</p>' + body +
      kit.pageNav(AgentHostPages.LIST, ctx.query || {},
        view && view.paging, 'page', t, true) + '</div>';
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
  static one(view: Json, ctx: Json): string {
    const t = ctx.t;
    const heading = '<div class="card"><h2>' +
      t.html('portalAgents.host.heading') + '</h2>';
    const host = view && view.host;
    if (!host) {
      return heading + '<p class="sub">' +
        t.html('portalAgents.host.unnamed') + '</p></div>';
    }
    const role = String((view && view.role) || '');
    const owns = role === 'owner' || role === 'both';
    const operates = role === 'operator' || owns;
    const owners: string[] = host.owners || [];
    const id = String(host.id || '');
    const operatorsLabel = t.html('portalAgents.host.operators');
    const rolesLabel = t.html('portalAgents.host.roles');
    const ownersLabel = t.html('portalAgents.host.owners');
    const rolesForm = '<h3>' + rolesLabel + '</h3>' +
      AgentHostPages.editor(id, 'roles', host.roles, rolesLabel,
        t.html('portalAgents.host.saveRoles'));
    let forms = '';
    if (owns) {
      forms += '<h3>' + operatorsLabel + '</h3>' +
        AgentHostPages.editor(id, 'operators', host.operators,
          operatorsLabel, t.html('portalAgents.host.saveOperators'));
      forms += rolesForm;
      forms += '<h3>' + ownersLabel + '</h3><p class="sub">' +
        t.html('portalAgents.host.ownersNote') + '</p>' +
        AgentHostPages.listed(owners, t) +
        AgentHostPages.editor(id, 'owners', owners, ownersLabel,
          t.html('portalAgents.host.saveOwners'));
      if (owners.length > 1) {
        owners.forEach(function (dn: string): void {
          const rest = owners.filter(function (one: string): boolean {
            return one !== dn;
          });
          forms += AgentHostPages.form(
            AgentHostPages.hiddenId(id) +
            AgentHostPages.lines(ownersLabel, 'owners', rest) +
            '<button type="submit">' +
            t.html('portalAgents.host.remove') + '</button>',
            'owner-remove');
        });
      }
      forms += '<h3>' + t.html('portalAgents.host.addOwnerHeading') +
        '</h3>' + AgentHostPages.form(
        AgentHostPages.hiddenId(id) +
        AgentHostPages.text(t.html('portalAgents.host.owner'),
          'addOwner') +
        '<button type="submit">' + t.html('portalAgents.host.addOwner') +
        '</button>', '');
    } else if (operates) {
      forms += rolesForm;
    }
    return heading +
      '<p><strong>' + kit.esc(host.displayName || id) + '</strong></p>' +
      '<p class="sub">' + AgentHostPages.placed(role, t) + '</p>' +
      '<h3>' + operatorsLabel + '</h3>' +
      AgentHostPages.listed(host.operators, t) +
      '<h3>' + rolesLabel + '</h3>' +
      AgentHostPages.listed(host.roles, t) +
      '<p class="sub">' + t.html('portalAgents.host.policyNote') +
      '</p>' + forms + '</div>';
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
