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
import PeopleField = require('./web_people_field');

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
   * The people of one list, by name. Whoever may change the list has a Remove
   * beside each, except beside an only owner, and a field that finds the next
   * one.
   *
   * @param host - the host
   * @param name - `owners` or `operators`
   * @param mine - whether the list is this person's to change
   * @param t - the translator
   * @returns the HTML
   */
  static people(host: Json, name: string, mine: boolean, t: Json): string {
    const id = AgentHostPages.hiddenId(String(host.id || ''));
    const list: string[] = host[name] || [];
    const owners = name === 'owners';
    // The list as it is, for a form that sends one more or one fewer.
    const kept = function (values: string[]): string {
      return '<input type="hidden" name="' + name + '" value="' +
        kit.esc(values.join('\n')) + '">';
    };
    const rows = list.map(function (dn: string): string {
      const rest = list.filter((one: string): boolean => one !== dn);
      return '<tr><td title="' + kit.esc(dn) + '">' +
        kit.esc(AgentHostPages.nameIn(dn)) + '</td><td>' +
        (mine && (rest.length || !owners) ? AgentHostPages.form(id +
          kept(rest) + '<button type="submit">' +
          t.html('portalAgents.host.remove') + '</button>',
        owners ? 'owner-remove' : 'operator-remove') : '') + '</td></tr>';
    }).join('');
    return '<h3>' + t.html('portalAgents.host.' + name) + '</h3>' +
      (rows ? '<table>' + rows + '</table>' : AgentHostPages.listed([], t)) +
      (mine ? AgentHostPages.form(id + (owners
        ? PeopleField.field(t.html('portalAgents.host.owner'), 'addOwner', t)
        : kept(list) + PeopleField.field(
          t.html('portalAgents.host.operator'), 'operators', t)) +
        '<button type="submit">' + t.html(owners
        ? 'portalAgents.host.addOwner' : 'portalAgents.host.addOperator') +
        '</button>', '') : '');
  }

  /**
   * The name in a DN, for a person who is shown another's.
   *
   * @param dn - the DN
   * @returns its first value, or the text
   */
  static nameIn(dn: string): string {
    const found = /^[A-Za-z]+=((?:\\.|[^,\\+])+)/.exec(String(dn || ''));
    return found ? found[1].replace(/\\(.)/g, '$1') : String(dn || '');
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
   * operators, owners and, folded, the lists as they are stored. The last
   * owner has no Remove.
   * An operator is offered no form: none of the three is an operator's.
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
    const id = String(host.id || '');
    const rolesLabel = t.html('portalAgents.host.roles');
    const typed = function (name: string, save: string): string {
      return AgentHostPages.editor(id, name, host[name],
        t.html('portalAgents.host.' + name),
        t.html('portalAgents.host.' + save));
    };
    return heading +
      '<p><strong>' + kit.esc(host.displayName || id) + '</strong></p>' +
      '<p class="sub">' + AgentHostPages.placed(role, t) + '</p>' +
      AgentHostPages.people(host, 'operators', owns, t) +
      (owns ? AgentHostPages.people(host, 'owners', true, t) +
        '<p class="sub">' + t.html('portalAgents.host.ownersNote') + '</p>'
        : '') +
      '<h3>' + rolesLabel + '</h3>' +
      AgentHostPages.listed(host.roles, t) +
      '<p class="sub">' + t.html('portalAgents.host.policyNote') + '</p>' +
      (owns ? '<details><summary>' + t.html('portalAgents.offer.details') +
        '</summary>' + typed('roles', 'saveRoles') +
        typed('operators', 'saveOperators') +
        typed('owners', 'saveOwners') + '</details>' : '') + '</div>';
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
