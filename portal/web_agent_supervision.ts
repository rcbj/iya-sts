// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_supervision.ts
//
// ---------------------------------------------------------------------------
// AGENT SUPERVISION (#3271), DRAWN IN THE BROWSER, from
// `GET /account-api/agent-supervision` (`portal_agent_supervision.ts`): what
// waits for an Agent Supervisor, one kind at a time, and one agent with its
// delegations and agent hosts.
//
// A button is drawn where the answer's `may` says so. That is the access-
// control policy asked beforehand, and it is asked again when the button is
// pressed. Each form carries `seen`, the state its row was drawn in, so that
// the second of two supervisors is told and does nothing.
//
// A `web_` MODULE: it requires other `web_` modules only and logs nothing.
// ---------------------------------------------------------------------------

import kit = require('./web_portal_kit');
import ReasonField = require('../common/web_reason_field');
import AgentDelegationPages = require('./web_agent_delegations');
import PeopleField = require('./web_people_field');

type Json = any;
type PortalPage = import('../types/account-api').PortalPage;

/**
 * `/portal/agent-supervision`. A static utility class.
 */
class AgentSupervisionPages {
  /**
   * What waits.
   */
  static readonly LIST = kit.BASE + '/agent-supervision';
  /**
   * One agent.
   */
  static readonly ONE = AgentSupervisionPages.LIST + '/agent';

  /**
   * A message of this page.
   *
   * @param t - the translator
   * @param name - its key
   * @param values - its values
   * @returns the HTML
   */
  static word(t: Json, name: string, values?: Json): string {
    return t.html('portalAgents.supervision.' + name, values);
  }

  /**
   * One act, as a form with a reason and one button. It is sent to the
   * list's address on both pages, which is the one the operation mirrors;
   * the page the person is on is drawn again.
   *
   * @param t - the translator
   * @param hidden - `on`, `act` and what they are about
   * @param danger - whether it stops something
   * @param extra - further fields, already HTML
   * @returns the HTML
   */
  static act(t: Json, hidden: Record<string, string>, danger: boolean,
             extra?: string): string {
    const word = AgentSupervisionPages.word;
    return '<form method="post" action="' +
      kit.esc(AgentSupervisionPages.LIST) + '" data-act="' +
      kit.esc(hidden.act) + '">' +
      Object.keys(hidden).map(function (name): string {
        return '<input type="hidden" name="' + name + '" value="' +
          kit.esc(hidden[name]) + '">';
      }).join('') + (extra || '') +
      '<p><label>' + word(t, 'reason') + ' ' + ReasonField.control(
        hidden.act, t, { max: 1024 }) +
      '</label> <button type="submit"' + (danger ? ' class="danger"' : '') +
      '>' + word(t, 'act', { value: hidden.act }) + '</button></p></form>';
  }

  /**
   * Who brought something into its state, when, and why.
   *
   * @param row - the row
   * @param t - the translator
   * @returns three cells
   */
  static cells(row: Json, t: Json): string[] {
    return [kit.esc(String(row.by || '')) ||
      AgentSupervisionPages.word(t, 'service'),
    row.at ? kit.esc(t.date(row.at)) : '',
    kit.esc(ReasonField.said(row.reason, t))];
  }

  /**
   * A table of rows, or the sentence for none.
   *
   * @param heads - the headings, already HTML
   * @param rows - the cells, already HTML
   * @param t - the translator
   * @param acts - the form of each row, already HTML: it has a line of its
   *   own under the row, because a list of reasons is wider than a column
   * @returns the HTML
   */
  static table(heads: string[], rows: string[][], t: Json,
               acts?: string[]): string {
    return rows.length ? '<div class="scrollx"><table><tr>' +
      heads.map(function (one): string {
        return '<th>' + one + '</th>';
      }).join('') + '</tr>' + rows.map(function (cells, at): string {
      return '<tr class="agent-row">' + cells.map(function (one): string {
        return '<td>' + one + '</td>';
      }).join('') + '</tr>' + (acts ? '<tr class="agent-act"><td colspan="' +
        heads.length + '">' + acts[at] + '</td></tr>' : '');
    }).join('') + '</table></div>' : '<p class="sub">' +
      AgentSupervisionPages.word(t, 'empty') + '</p>';
  }

  /**
   * An agent's state, and that part of it is still suspended where it is:
   * the state alone would read as if all of it worked.
   *
   * @param agent - the agent's row
   * @param t - the translator
   * @returns the HTML
   */
  static state(agent: Json, t: Json): string {
    const still = agent.stillSuspended || {};
    const credentials = (still.credentials || []).length;
    const delegations = (Number(still.delegations) || 0) +
      (still.passedOn || []).length;
    return t.html('portalAgents.sponsorship.lifecycle',
      { value: agent.state }) + (credentials || delegations
      ? '. <strong class="still-suspended">' + AgentSupervisionPages.word(t,
        'stillCount', { credentials: credentials,
          delegations: delegations }) + '</strong>' : '');
  }

  /**
   * What is still suspended of an agent that is not, and who can bring it
   * back.
   *
   * @param agent - the agent's row
   * @param t - the translator
   * @returns the HTML, or '' where nothing is
   */
  static still(agent: Json, t: Json): string {
    const word = AgentSupervisionPages.word;
    const still = agent.stillSuspended || {};
    const credentials: Json[] = still.credentials || [];
    const delegations = Number(still.delegations) || 0;
    const passed: Json[] = still.passedOn || [];
    return !credentials.length && !delegations && !passed.length ? ''
      : '<div class="warn" id="still-suspended"><p>' +
        word(t, 'stillLead') + '</p>' + (credentials.length
        ? '<ul>' + credentials.map(function (one): string {
          return '<li><code>' + kit.esc(one.ref) + '</code></li>';
        }).join('') + '</ul><p>' + word(t, 'stillCredentials') + '</p>'
        : '') + (delegations ? '<p>' + word(t, 'stillDelegations',
        { count: delegations }) + '</p>' : '') + (passed.length
        ? '<p>' + word(t, 'stillPassedOn') + '</p><ul>' +
        passed.map(function (one): string {
          return '<li><a href="' + kit.esc(AgentSupervisionPages.ONE +
            kit.queryOf({ id: one.id })) + '">' + kit.esc(one.name) +
            '</a></li>';
        }).join('') + '</ul>' : '') + '</div>';
  }

  /**
   * The kinds that wait, each a link with its count.
   *
   * @param view - the operation's answer
   * @param t - the translator
   * @returns the HTML
   */
  static waiting(view: Json, t: Json): string {
    const rows: Json[] = view.waiting || [];
    return '<p class="agent-waiting">' + rows.map(function (one): string {
      const label = AgentSupervisionPages.word(t, 'kind',
        { value: one.show }) + ' (' + Number(one.count) + ')';
      return one.show === view.show
        ? '<strong aria-current="true">' + label + '</strong>'
        : '<a href="' + kit.esc(AgentSupervisionPages.LIST +
          kit.queryOf({ show: one.show })) + '">' + label + '</a>';
    }).join(' &middot; ') + '</p>';
  }

  /**
   * What waits for somebody.
   *
   * @param view - the operation's answer
   * @param ctx - the render context
   * @returns the HTML
   */
  static list(view: Json, ctx: Json): string {
    const t = ctx.t;
    const word = function (name: string, values?: Json): string {
      return AgentSupervisionPages.word(t, name, values);
    };
    const rows: Json[] = view.rows || [];
    const said = [word('by'), word('since'), word('reason')];
    const held = view.show === 'held';
    const body = held ? AgentSupervisionPages.table(
      [word('person'), word('host')].concat(said),
      rows.map(function (row): string[] {
        return [kit.esc(row.name), kit.esc(row.hostName || row.host)]
          .concat(AgentSupervisionPages.cells(row, t));
      }), t, rows.map(function (row): string {
        return row.mayRestore ? AgentSupervisionPages.act(t,
          { on: 'hold', act: 'restore', id: row.id }, false)
          : word('notYours');
      })) : AgentSupervisionPages.table(
      [t.html('portalAgents.delegation.agent'),
        t.html('portalAgents.delegation.status')].concat(said,
        [word('owner'), word('reviewDue')]),
      rows.map(function (row): string[] {
        return ['<a href="' + kit.esc(AgentSupervisionPages.ONE +
          kit.queryOf({ id: row.id })) + '">' + kit.esc(row.name) + '</a>',
        AgentSupervisionPages.state(row, t)]
          .concat(AgentSupervisionPages.cells(row, t),
            [kit.esc(String(row.owner || '')),
              kit.esc(String(row.reviewDue || ''))]);
      }), t);
    return '<div class="card"><h2>' + word('heading') +
      '</h2><p class="sub">' + word('lead') + '</p>' +
      AgentSupervisionPages.waiting(view, t) +
      '<form method="get" action="' + AgentSupervisionPages.LIST + '"><p>' +
      '<label>' + word('find') + ' <input type="text" name="find" ' +
      'size="40" maxlength="256" autocomplete="off" value="' +
      kit.esc(String(view.find || '')) + '"></label> <button type="submit">' +
      word('findButton') + '</button></p></form>' + body +
      kit.pageNav(AgentSupervisionPages.LIST, ctx.query || {}, view.paging,
        'page', t, true) + '</div>';
  }

  /**
   * The review form: an answer for the agent and for each delegation.
   *
   * @param view - the operation's answer
   * @param t - the translator
   * @returns the HTML, or '' where this person may not review it. An agent
   *   with more delegations than the answer holds says so to everybody, with
   *   the number: what is not drawn must not look like what is fine.
   */
  static review(view: Json, t: Json): string {
    const word = AgentSupervisionPages.word;
    const rows: Json[] = view.delegations || [];
    if (rows.length < view.delegationsTotal) {
      return '<h3>' + word(t, 'reviewHeading') + '</h3>' +
        '<p id="not-reviewed"><strong>' + word(t, 'tooMany',
          { count: view.delegationsTotal, shown: rows.length }) +
        '</strong></p>';
    }
    if (!view.may.review) {
      return '';
    }
    const pick = function (name: string, answers: string[], after: string,
                           label: string): string {
      return '<p><label>' + label + ' <select name="' + name + '">' +
        answers.map(function (one): string {
          return '<option value="' + kit.esc(one + after) + '">' +
            word(t, 'answer', { value: one }) + '</option>';
        }).join('') + '</select></label></p>';
    };
    return '<h3>' + word(t, 'reviewHeading') + '</h3><p class="sub">' +
      word(t, 'reviewLead') + '</p>' + AgentSupervisionPages.act(t,
      { on: 'agent', act: 'review', id: view.agent.id,
        seen: view.agent.seen }, false,
      pick('answer', view.agent.state === 'suspended' ? ['confirm', 'end']
        : ['confirm', 'narrow', 'end'], '',
        kit.esc(view.agent.name)) + rows.map(function (row): string {
        return pick('delegations', ['confirm', 'end'], ':' + row.id,
          kit.esc(row.delegator) + ' ' +
          AgentDelegationPages.values(row.operations, t));
      }).join(''));
  }

  /**
   * One agent, and what may be done to it.
   *
   * @param view - the operation's answer
   * @param ctx - the render context
   * @returns the HTML
   */
  static one(view: Json, ctx: Json): string {
    const t = ctx.t;
    const word = function (name: string, values?: Json): string {
      return AgentSupervisionPages.word(t, name, values);
    };
    const agent = view.agent;
    const said = AgentSupervisionPages.cells(agent, t);
    const row = AgentDelegationPages.row;
    const act = function (name: string, danger: boolean): string {
      return view.may[name] ? AgentSupervisionPages.act(t,
        { on: 'agent', act: name, id: agent.id, seen: agent.seen },
        danger) : '';
    };
    const hosts = (view.hosts || []).map(function (one: Json): string {
      return '<h4>' + kit.esc(one.name) + '</h4>' + (one.mayPlace
        ? AgentSupervisionPages.act(t,
          { on: 'hold', act: 'place', host: one.id }, true,
          PeopleField.field(word('holdPerson'), 'person', t)) : '');
    }).join('');
    return '<div class="card"><h2>' + kit.esc(agent.name) + '</h2><table>' +
      row(t.html('portalAgents.delegation.status'),
        AgentSupervisionPages.state(agent, t)) +
      row(word('by'), said[0]) + row(word('since'), said[1]) +
      row(word('reason'), said[2]) +
      row(t.html('portalAgents.sponsorship.purpose'),
        kit.esc(String(agent.purpose || ''))) +
      row(word('owner'), kit.esc(String(agent.owner || ''))) +
      row(t.html('portalAgents.accountability.sponsor'),
        kit.esc(String(agent.sponsor || ''))) +
      row(word('reviewDue'), kit.esc(String(agent.reviewDue || ''))) +
      '</table>' + AgentSupervisionPages.still(agent, t) +
      (view.own ? '<p class="sub" id="own">' + word('own') + '</p>' : '') +
      act('resume', false) + act('releaseQuarantine', false) +
      act('suspend', true) + act('quarantine', true) +
      (view.may.suspend || view.may.quarantine
        ? '<p class="sub" id="owner-note">' + word('ownerNote') + '</p>'
        : '') +
      AgentSupervisionPages.review(view, t) +
      '<h3>' + word('delegations') + '</h3>' + AgentSupervisionPages.table(
      [word('delegator'), t.html('portalAgents.delegation.operations'),
        t.html('portalAgents.delegation.status'), ''],
      (view.delegations || []).map(function (one: Json): string[] {
        const name = one.maySuspend ? 'suspend'
          : (one.mayResume ? 'resume' : '');
        return [kit.esc(one.delegator),
          AgentDelegationPages.values(one.operations, t),
          AgentDelegationPages.status(one.status, t),
          name ? AgentSupervisionPages.act(t,
            { on: 'delegation', act: name, id: one.id, seen: one.seen },
            name === 'suspend') : (one.status === 'suspended'
            ? word('resumedBy', { value: one.resumedBy }) : '')];
      }), t) +
      (hosts ? '<h3>' + word('hosts') + '</h3><p class="sub">' +
        word('holdLead') + '</p>' + hosts : '') +
      '<p><a href="' + AgentSupervisionPages.LIST + '">' + word('back') +
      '</a></p></div>';
  }

  /**
   * The list, or one agent when the answer says so.
   *
   * @param view - the operation's answer
   * @param ctx - the render context
   * @returns the HTML
   */
  static render(view: Json, ctx: Json): string {
    return view && view.kind === 'agent'
      ? AgentSupervisionPages.one(view, ctx)
      : AgentSupervisionPages.list(view || {}, ctx);
  }

  /**
   * The pages, for `web_portal_pages.ts`.
   */
  static readonly PAGES: PortalPage[] = [
    { path: AgentSupervisionPages.LIST,
      operation: '/account-api/agent-supervision',
      render: AgentSupervisionPages.render },
    { path: AgentSupervisionPages.ONE,
      operation: '/account-api/agent-supervision/agent',
      render: AgentSupervisionPages.render }
  ];
}

export = AgentSupervisionPages;
