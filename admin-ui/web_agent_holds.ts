// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_holds.ts
//
// ---------------------------------------------------------------------------
// DIRECTORY → AGENT HOLDS (#3028, section 14), drawn in the browser from `GET
// /admin-api/agent-holds` (`mgmt-api/agent_holds_api.ts`): the holds of the
// realm, found by the agent, the delegation, the platform, the host, the
// person and the state.
//
// A HOLD IS ON ONE PERSON AT ONE HOST and on nothing else, and the page says
// so beside links to the acts that stop more. The agent, the delegation and
// the platform are ways to find the hosts a hold would be at.
//
// AN ACT IS DRAWN ONLY WHERE THE ANSWER SAYS THIS CALLER MAY: `mayRestore` of
// a hold, `mayPlace` of a host. Both are the access-control policy's, which
// decides again when the act is sent; what it refuses then is shown by the
// runtime. The acts post to `/admin/agent-holds` and so reach `POST
// /admin-api/agent-holds/<action>`.
//
// EVERYTHING A HOLD IS FOUND BY IS SEARCHED FOR by its name, and so is the
// person one is placed on (`web_agent_people.ts`). A search keeps what the
// form held. The host one is placed at is chosen from those the page was
// asked for, and searched for where they are more than an answer carries.
//
// A reason is somebody's own words, drawn as a quotation beside who gave it.
//
// A static utility class, on `web_kit.ts`'s terms: it holds no state, logs
// nothing, and is bundled for a browser because `web_pages.ts` imports it.
// ---------------------------------------------------------------------------
import DocLinks = require('../common/web_doc_links');
import AgentPeople = require('./web_agent_people');
import WebKit = require('./web_kit');
import ReasonField = require('../common/web_reason_field');

type Json = any;

const PAGE = '/admin/agent-holds';

const NAMES = ['agent', 'delegation', 'platform', 'host', 'person'];

// The most events of one hold that are drawn; the answer has them all.
const EVENTS_MAX = 5;

/**
 * Draws Directory → Agents → Holds from its view.
 */
class AgentHoldsPage {
  /**
   * A message of the page's catalog.
   *
   * @param t - the translator
   * @param key - the key in it
   * @param values - its values
   * @returns the HTML
   */
  static word(t: Json, key: string, values?: Json): string {
    return t.html('consoleAgentHolds.' + key, values);
  }

  /**
   * What a hold does not stop, with a link to each act that stops more: to
   * the one the page is about, or else to the list of them.
   *
   * @param t - the translator
   * @param filter - what the page was asked for
   * @returns the HTML
   */
  static more(t: Json, filter: Json): string {
    const link = function (key: string, page: string, param: string,
                           id: unknown): string {
      return '<a href="/admin/' + page + (id ? '?' + param + '=' +
        WebKit.esc(encodeURIComponent(String(id))) : '') + '">' +
        AgentHoldsPage.word(t, key) + '</a>';
    };
    // The sentence is the catalog's and the links go where it says.
    const marks = ['{1}', '{2}', '{3}'];
    return AgentHoldsPage.word(t, 'more', { delegation: marks[0],
      agent: marks[1], platform: marks[2] })
      .replace(marks[0], link('stopDelegation', 'agent-delegations',
        filter.delegation || !filter.agent ? 'relationship' : 'agent',
        filter.delegation || filter.agent))
      .replace(marks[1], link('stopAgent', 'agents', 'agent', filter.agent))
      .replace(marks[2], link('stopPlatform', 'agent-platforms', 'platform',
        filter.platform));
  }

  /**
   * What happened to a hold, the newest first: who, when and why.
   *
   * @param t - the translator
   * @param events - its events, the oldest first
   * @returns the HTML
   */
  static events(t: Json, events: Json[]): string {
    return events.slice(-EVENTS_MAX).reverse().map(
      function (one: Json): string {
        return AgentHoldsPage.word(t, 'event', { action: String(one.action),
          actor: String(one.actor || '—'),
          at: new Date(Number(one.at)).toISOString() }) + (one.reason
          ? '<br><q>' + WebKit.esc(ReasonField.said(one.reason, t)) + '</q>'
          : '');
      }).join('<br>');
  }

  /**
   * The restore form of one hold, or why there is none.
   *
   * @param t - the translator
   * @param one - the hold
   * @returns the HTML
   */
  static restore(t: Json, one: Json): string {
    const word = AgentHoldsPage.word;
    if (one.status !== 'held') {
      return '—';
    }
    if (one.mayRestore !== true) {
      return word(t, 'notYours');
    }
    const input = 'hold-reason-' + WebKit.esc(one.id);
    return '<form method="post" action="' + PAGE + '" class="inline">' +
      '<input type="hidden" name="action" value="restore">' +
      '<input type="hidden" name="holdId" value="' + WebKit.esc(one.id) +
      '"><label for="' + input + '">' + word(t, 'reason') + '</label> ' +
      ReasonField.control('restore', t, { id: 'hold-reason-' + one.id,
                                          max: 1024 }) +
      ' <button type="submit">' + word(t, 'restore') +
      '</button></form>';
  }

  /**
   * The filter and one page of the holds.
   *
   * @param t - the translator
   * @param v - the answer
   * @returns the HTML
   */
  static list(t: Json, v: Json): string {
    const esc = WebKit.esc;
    const word = AgentHoldsPage.word;
    const filter = v.filter || {};
    const state = v.state || {};
    const paging = Object.assign({ pages: 1, param: 'page', noun: '' },
                                 v.paging || {});
    const params: Json = paging.perPage ? { per: String(paging.perPage) }
      : {};
    NAMES.concat(['state']).forEach(function (name: string): void {
      if (filter[name]) {
        params[name] = filter[name];
      }
    });
    const nav = WebKit.pageNavPair(PAGE, params, paging, t);
    // What the filter held when a search was pressed, or else what was asked.
    const now = AgentPeople.draftOf(state, '', 'agent') || filter;
    const form = '<form method="get" action="' + PAGE + '">' +
      AgentPeople.defaultButton(word(t, 'apply')) +
      '<div class="fg">' + NAMES.map(function (name: string): string {
        return AgentPeople.cell(t, name, word(t, 'filter', { name: name }),
          now[name], PAGE, state.finds, '');
      }).join('') + '</div><div class="formrow"><label for="holds-state">' +
      word(t, 'filter', { name: 'state' }) + '</label><select ' +
      'id="holds-state" name="state">' + ['', 'held', 'cleared'].map(
        function (one: string): string {
          return '<option value="' + one + '"' +
            (one === String(now.state || '') ? ' selected' : '') + '>' +
            word(t, one ? 'state' : 'anyState', { state: one }) +
            '</option>';
        }).join('') + '</select><button type="submit">' + word(t, 'apply') +
      '</button></div></form>';
    const heads = ['person', 'host', 'state', 'events', 'approvals', 'act'];
    const rows = (v.holds || []).map(function (one: Json): string {
      const under = one.standingApprovalIds;
      return '<tr class="agent-hold" data-id="' + esc(one.id) + '"><td>' +
        [esc(one.userId), esc(one.hostName || '') + '<br><code>' +
          esc(one.hostId) + '</code>',
        word(t, 'state', { state: String(one.status) }),
        AgentHoldsPage.events(t, one.events || []),
        under ? esc(String(under.length)) : word(t, 'unread'),
        AgentHoldsPage.restore(t, one)].join('</td><td>') + '</td></tr>';
    }).join('');
    return WebKit.frame(form + nav.head +
      '<div class="wide">' +
      '<table class="grid" id="hold-list"><caption>' + word(t, 'list') +
      '</caption><thead><tr>' + heads.map(function (name: string): string {
        return '<th>' + word(t, 'head', { name: name }) + '</th>';
      }).join('') + '</tr></thead><tbody>' + (rows || '<tr><td colspan="' +
        heads.length + '">' + word(t, 'empty') + '</td></tr>') +
      '</tbody></table></div>' + nav.foot);
  }

  /**
   * The form that places a hold at one of the hosts the page was asked for
   * and this caller may place one at. A search draws it again as it was.
   *
   * @param t - the translator
   * @param v - the answer
   * @returns the HTML, or '' where there is none
   */
  static place(t: Json, v: Json): string {
    const esc = WebKit.esc;
    const word = AgentHoldsPage.word;
    const hosts = (v.hosts || []).filter(function (one: Json): boolean {
      return one.mayPlace === true;
    });
    if (!hosts.length) {
      return '';
    }
    const state = v.state || {};
    const draft = AgentPeople.draftOf(state, 'place', 'userId') || {
      userId: v.person || (v.filter || {}).person };
    const at = word(t, 'placeAt');
    return WebKit.frame('<form method="post" action="' + PAGE + '">' +
      AgentPeople.defaultButton(word(t, 'place')) +
      '<input type="hidden" name="action" value="place">' +
      (v.hostsMore ? '<div class="fg">' + AgentPeople.cell(t, 'hostId', at,
        draft.hostId, PAGE, state.finds, '', ' required') + '</div>'
        : '<div class="formrow"><label for="hold-host">' + at +
      '</label><select id="hold-host" name="hostId">' + hosts.map(
        function (one: Json): string {
          return '<option value="' + esc(one.id) + '"' +
            (one.id === draft.hostId ? ' selected' : '') + '>' +
            esc(one.displayName) + ' (' + esc(one.id) + ')</option>';
        }).join('') + '</select></div>') +
      '<div class="fg">' + AgentPeople.cell(t, 'userId', word(t, 'placeOn'),
        draft.userId, PAGE, state.finds, '', ' required') + '</div>' +
      '<div class="formrow"><label for="hold-reason">' + word(t, 'reason') +
      '</label>' + ReasonField.control('place', t, { id: 'hold-reason',
        max: 1024, held: String(draft.reason || '') }) + '</div>' +
      '<button type="submit" class="danger">' +
      word(t, 'place') + '</button></form>' +
      WebKit.note(word(t, 'placeNote')));
  }

  /**
   * Draws the page's body from its view.
   *
   * @param view - `GET /admin-api/agent-holds`'s answer
   * @param ctx - the render context
   * @returns the body as HTML
   */
  static render(view: Json, ctx: Json): string {
    const c = ctx || WebKit.context();
    const t = c.t;
    const v = view || {};
    const filter = v.filter || {};
    const word = AgentHoldsPage.word;
    const nowhere = (filter.agent || filter.delegation || filter.platform) &&
      !(v.hosts || []).length;
    const panels = [['holds', AgentHoldsPage.list(t, v)],
                    ['place', AgentHoldsPage.place(t, v)]];
    return WebKit.note(word(t, 'lead')) +
      '<p id="hold-more">' + AgentHoldsPage.more(t, filter) + '</p>' +
      (nowhere ? WebKit.note(word(t, 'noHosts')) : '') +
      WebKit.tabbedPanels('hold-tabs', panels.map(function (one): Json {
        // The label is text: tabbedPanels() escapes it.
        return { id: 'hold-tab-' + one[0], html: one[1],
                 docs: DocLinks.forConsolePage(PAGE),
                 label: t.text('consoleAgentHolds.tab', { name: one[0] }) };
      }));
  }
}

export = AgentHoldsPage;
