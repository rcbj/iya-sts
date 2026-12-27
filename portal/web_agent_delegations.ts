// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_delegations.ts
//
// ---------------------------------------------------------------------------
// AGENT DELEGATIONS (#3028), DRAWN IN THE BROWSER, from
// `GET /account-api/agent-delegations` and
// `GET /account-api/agent-delegations/delegation`
// (`portal_agent_delegations.ts`): what the person has let agents do for
// them, a form to grant another, and one delegation with its history and
// what its agent passed on.
//
// No form names the person: the delegator is whoever is signed in. Resume is
// drawn only where the answer says the person may (`mayResume`); the
// operation decides it again.
//
// Every sentence is a message of the `portalAgents` catalogs. An agent's
// name and id, a scope, an audience and an operation are DATA, drawn as
// they came.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_portal_kit');

type Json = any;
type PortalPage = import('../types/account-api').PortalPage;

/**
 * `/portal/agent-delegations` and `/portal/agent-delegations/delegation`.
 * A static utility class.
 */
class AgentDelegationPages {
  /**
   * The list and the grant form.
   */
  static readonly LIST = kit.BASE + '/agent-delegations';
  /**
   * One delegation. The id is `?id=`.
   */
  static readonly ONE = kit.BASE + '/agent-delegations/delegation';

  /**
   * An agent: its name when it has one, and always its id.
   *
   * @param name - the registered name, or ''
   * @param id - the agent's urn
   * @returns the HTML
   */
  static agent(name: unknown, id: unknown): string {
    return (name ? kit.esc(String(name)) + '<br>' : '') + '<code>' +
      kit.esc(String(id || '')) + '</code>';
  }

  /**
   * Values, one code element each, or the word for none.
   *
   * @param values - the list
   * @param t - the translator
   * @returns the HTML
   */
  static values(values: unknown, t: Json): string {
    const list = Array.isArray(values) ? values : [];
    return list.length ? list.map(function (one: unknown): string {
      return '<code>' + kit.esc(String(one)) + '</code>';
    }).join(' ') : t.html('portalAgents.host.none');
  }

  /**
   * One labelled row of the detail table.
   *
   * @param label - the label, already HTML
   * @param value - the value, already HTML
   * @returns the HTML
   */
  static row(label: string, value: string): string {
    return '<tr><th scope="row">' + label + '</th><td>' + value +
      '</td></tr>';
  }

  /**
   * One text field with its hint.
   *
   * @param label - the label, already HTML
   * @param name - the field's name
   * @param hint - the hint, already HTML, or ''
   * @param extra - further attributes
   * @returns the HTML
   */
  static field(label: string, name: string, hint: string,
               extra: string): string {
    return '<p><label>' + label + '<br><input type="text" name="' + name +
      '" size="60" maxlength="4096" autocomplete="off" ' +
      'spellcheck="false"' + extra + '></label>' +
      (hint ? '<br><span class="sub">' + hint + '</span>' : '') + '</p>';
  }

  /**
   * The grant form.
   *
   * @param t - the translator
   * @param limit - the most agents in a row this realm lets a person allow
   * @returns the HTML
   */
  static grantForm(t: Json, limit: number): string {
    const several = t.html('portalAgents.delegation.several');
    return '<div class="card"><h2>' +
      t.html('portalAgents.delegation.grantHeading') + '</h2><p class="sub">' +
      t.html('portalAgents.delegation.grantLead') + '</p>' +
      '<form method="post" action="' + AgentDelegationPages.LIST +
      '" data-array="scopes audiences resources operations delegates" ' +
      'data-integer="expiresInDays depth" data-boolean="unattended">' +
      AgentDelegationPages.field(t.html('portalAgents.delegation.agentId'),
        'agent', t.html('portalAgents.delegation.agentHint'), ' required') +
      AgentDelegationPages.field(t.html('portalAgents.delegation.scopes'),
        'scopes', t.html('portalAgents.delegation.scopesHint'),
        ' required') +
      AgentDelegationPages.field(
        t.html('portalAgents.delegation.audiences'), 'audiences',
        t.html('portalAgents.delegation.audiencesHint'), ' required') +
      AgentDelegationPages.field(
        t.html('portalAgents.delegation.resources'), 'resources',
        t.html('portalAgents.delegation.resourcesHint'), '') +
      AgentDelegationPages.field(
        t.html('portalAgents.delegation.operations'), 'operations',
        several, ' required') +
      AgentDelegationPages.field(
        t.html('portalAgents.delegation.delegates'), 'delegates',
        t.html('portalAgents.delegation.delegatesHint'), '') +
      '<p><label>' + t.html('portalAgents.delegation.depth') +
      '<br><input type="number" name="depth" min="1" max="' + limit +
      '"></label><br><span class="sub">' +
      t.html('portalAgents.delegation.depthHint', { limit: limit }) +
      '</span></p>' +
      '<p><label>' + t.html('portalAgents.delegation.days') +
      '<br><input type="number" name="expiresInDays" min="1" max="365" ' +
      'value="30" required></label></p>' +
      '<p><label>' + t.html('portalAgents.delegation.approval') +
      '<br><select name="approval">' +
      ['none', 'ciba', 'webauthn'].map(function (one: string): string {
        return '<option value="' + one + '">' +
          AgentDelegationPages.approval(one, t) + '</option>';
      }).join('') + '</select></label></p>' +
      AgentDelegationPages.field(
        t.html('portalAgents.delegation.backupGroup'), 'backupApproverGroup',
        t.html('portalAgents.delegation.backupGroupHint'), '') +
      '<p><label><input type="checkbox" name="unattended"> ' +
      t.html('portalAgents.delegation.unattended') + '</label><br>' +
      '<span class="sub">' +
      t.html('portalAgents.delegation.unattendedHint') + '</span></p>' +
      '<p><button type="submit">' +
      t.html('portalAgents.delegation.grant') + '</button></p></form></div>';
  }

  /**
   * What else has the person approve a use, for a delegation that does not:
   * the operations the realm's rules ask about, as the policy answered, or
   * that something may.
   *
   * @param row - the delegation
   * @param view - its page; `approvedEachTime`
   * @param t - the translator
   * @returns the HTML, or '' where the delegation asks itself
   */
  static alsoAsks(row: Json, view: Json, t: Json): string {
    if (row.approval !== 'none') {
      return '';
    }
    const each: string[] = (view && view.approvedEachTime) || [];
    return '<p class="sub" id="also-asks">' + (each.length
      ? t.html('portalAgents.delegation.realmAsks',
        { operations: each.join(', ') })
      : t.html('portalAgents.delegation.mayAsk')) + '</p>';
  }

  /**
   * What an approval requirement means, in the page's language.
   *
   * @param value - none, ciba or webauthn
   * @param t - the translator
   * @returns the HTML
   */
  static approval(value: unknown, t: Json): string {
    return t.html('portalAgents.delegation.approvalValue',
      { value: String(value || 'none') });
  }

  /**
   * A status, in the page's language.
   *
   * @param value - active, suspended, expired or revoked
   * @param t - the translator
   * @returns the HTML
   */
  static status(value: unknown, t: Json): string {
    return t.html('portalAgents.delegation.statusValue',
      { value: String(value || '') });
  }

  /**
   * The person's delegations, and the form for another.
   *
   * @param view - `{ kind, rows, paging }`
   * @param ctx - the render context
   * @returns the HTML
   */
  static list(view: Json, ctx: Json): string {
    const t = ctx.t;
    const rows: Json[] = (view && view.rows) || [];
    const body = rows.length
      ? '<table><tr><th>' + t.html('portalAgents.delegation.agent') +
        '</th><th>' + t.html('portalAgents.delegation.scopes') +
        '</th><th>' + t.html('portalAgents.delegation.status') +
        '</th><th>' + t.html('portalAgents.delegation.expires') +
        '</th><th></th></tr>' +
        rows.map(function (row: Json): string {
          const href = AgentDelegationPages.ONE +
            kit.queryOf({ id: row.id });
          return '<tr class="agent-row" data-id="' + kit.esc(row.id) +
            '"><td>' + AgentDelegationPages.agent(row.agentName, row.agent) +
            '</td><td>' + AgentDelegationPages.values(row.scopes, t) +
            '</td><td>' + AgentDelegationPages.status(row.status, t) +
            '</td><td>' + kit.esc(row.expiresAt || '') +
            '</td><td><a href="' + kit.esc(href) + '">' +
            t.html('portalAgents.delegation.open') + '</a></td></tr>';
        }).join('') + '</table>'
      : '<p class="sub">' + t.html('portalAgents.delegation.empty') +
        '</p>';
    return '<div class="card"><h2>' +
      t.html('portalAgents.delegation.heading') + '</h2><p class="sub">' +
      t.html('portalAgents.delegation.lead') + '</p>' + body +
      kit.pageNav(AgentDelegationPages.LIST, ctx.query || {},
        view && view.paging, 'page', t, true) + '</div>' +
      AgentDelegationPages.grantForm(t, Number(view && view.depthLimit));
  }

  /**
   * One act on one delegation, as a form of one button.
   *
   * @param id - the relationship id
   * @param action - suspend, resume or revoke
   * @param label - the button's label, already HTML
   * @returns the HTML
   */
  static button(id: string, action: string, label: string): string {
    return '<form method="post" action="' + AgentDelegationPages.ONE +
      '"><input type="hidden" name="id" value="' + kit.esc(id) +
      '"><input type="hidden" name="action" value="' + action +
      '"><p><button type="submit"' +
      (action === 'revoke' ? ' class="danger"' : '') + '>' + label +
      '</button></p></form>';
  }

  /**
   * What happened to a delegation, newest first.
   *
   * @param history - the changes
   * @param t - the translator
   * @returns the HTML
   */
  static history(history: unknown, t: Json): string {
    const list: Json[] = Array.isArray(history) ? history : [];
    return '<table><tr><th>' + t.html('portalAgents.approvals.when') +
      '</th><th>' + t.html('portalAgents.delegation.change') +
      '</th><th>' + t.html('portalAgents.delegation.by') + '</th></tr>' +
      list.slice().reverse().map(function (one: Json): string {
        return '<tr><td>' + kit.esc(one.at) + '</td><td>' +
          t.html('portalAgents.delegation.actValue',
            { value: String(one.act || '') }) + '</td><td>' +
          (one.yours ? t.html('portalAgents.delegation.byYou') :
            t.html('portalAgents.delegation.byOther')) + '</td></tr>';
      }).join('') + '</table>';
  }

  /**
   * One delegation: its limits, its acts, its history, and what its agent
   * passed on.
   *
   * @param view - `{ kind, delegation, onward, onwardMore }`
   * @param ctx - the render context
   * @returns the HTML
   */
  static one(view: Json, ctx: Json): string {
    const t = ctx.t;
    const row = view && view.delegation;
    if (!row) {
      return '<div class="card"><h2>' +
        t.html('portalAgents.delegation.oneHeading') +
        '</h2><p class="sub">' + t.html('portalAgents.delegation.unnamed') +
        '</p></div>';
    }
    const id = String(row.id || '');
    const label = function (name: string): string {
      return t.html('portalAgents.delegation.' + name);
    };
    const values = function (list: unknown): string {
      return AgentDelegationPages.values(list, t);
    };
    let acts = '';
    if (row.status === 'active') {
      acts += AgentDelegationPages.button(id, 'suspend', label('suspend'));
    } else if (row.status === 'suspended') {
      acts += row.mayResume ?
        AgentDelegationPages.button(id, 'resume', label('resume')) :
        '<p class="sub">' + label('notYours') + '</p>';
    }
    if (row.status === 'active' || row.status === 'suspended') {
      acts += '<p class="sub">' + label('revokeNote') + '</p>' +
        AgentDelegationPages.button(id, 'revoke', label('revoke'));
    }
    const onward: Json[] = (view && view.onward) || [];
    return '<div class="card"><h2>' + label('oneHeading') + '</h2><table>' +
      AgentDelegationPages.row(label('agent'),
        AgentDelegationPages.agent(row.agentName, row.agent)) +
      AgentDelegationPages.row(label('status'),
        AgentDelegationPages.status(row.status, t)) +
      AgentDelegationPages.row(label('scopes'), values(row.scopes)) +
      AgentDelegationPages.row(label('audiences'), values(row.audiences)) +
      AgentDelegationPages.row(label('resources'), values(row.resources)) +
      AgentDelegationPages.row(label('operations'),
        values(row.operations)) +
      AgentDelegationPages.row(label('delegates'), values(row.delegates)) +
      AgentDelegationPages.row(label('depth'), kit.esc(String(row.depth))) +
      AgentDelegationPages.row(label('approval'),
        AgentDelegationPages.approval(row.approval, t) +
        AgentDelegationPages.alsoAsks(row, view, t)) +
      AgentDelegationPages.row(label('backupGroup'),
        kit.esc(String(row.backupApproverGroup || '')) ||
          t.html('portalAgents.host.none')) +
      AgentDelegationPages.row(label('unattended'),
        label(row.unattended ? 'unattendedYes' : 'unattendedNo')) +
      AgentDelegationPages.row(label('expires'),
        kit.esc(row.expiresAt || '')) +
      '</table>' + acts + '<h3>' + label('history') + '</h3>' +
      AgentDelegationPages.history(row.history, t) + '<h3>' +
      label('onward') + '</h3>' +
      (onward.length ? '<table><tr><th>' + label('from') + '</th><th>' +
        label('agent') + '</th><th>' + label('scopes') + '</th><th>' +
        label('status') + '</th></tr>' +
        onward.map(function (one: Json): string {
          return '<tr><td>' +
            AgentDelegationPages.agent(one.byName, one.by) + '</td><td>' +
            AgentDelegationPages.agent(one.agentName, one.agent) +
            '</td><td>' + values(one.scopes) + '</td><td>' +
            AgentDelegationPages.status(one.status, t) + '</td></tr>';
        }).join('') + '</table>' + (view.onwardMore ?
          '<p class="sub">' + label('onwardMore') + '</p>' : '')
        : '<p class="sub">' + label('onwardNone') + '</p>') +
      '<p><a href="' + AgentDelegationPages.LIST + '">' + label('back') +
      '</a></p></div>';
  }

  /**
   * The list, or one delegation when the answer says so.
   *
   * @param view - the operation's answer
   * @param ctx - the render context
   * @returns the HTML
   */
  static render(view: Json, ctx: Json): string {
    return view && view.kind === 'delegation' ?
      AgentDelegationPages.one(view, ctx) :
      AgentDelegationPages.list(view, ctx);
  }

  /**
   * The pages, for `web_portal_pages.ts`.
   */
  static readonly PAGES: PortalPage[] = [
    { path: AgentDelegationPages.LIST,
      operation: '/account-api/agent-delegations',
      render: AgentDelegationPages.render },
    { path: AgentDelegationPages.ONE,
      operation: '/account-api/agent-delegations/delegation',
      render: AgentDelegationPages.render }
  ];
}

export = AgentDelegationPages;
