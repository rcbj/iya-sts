// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_delegations.ts
//
// ---------------------------------------------------------------------------
// DIRECTORY → AGENT DELEGATIONS (#3028), drawn in the browser from `GET
// /admin-api/agent-delegations` (`mgmt-api/agent_delegations_api.ts`): the
// realm's delegations to agents, found by the agent, the person and the
// state, newest first. With no agent and no person the newest are listed and
// the rest are found by naming one. `?relationship=<id>` is one delegation,
// with the chain above it, what was passed on from it, its limits, its open
// sessions, its approvals and its history.
//
// A writer may suspend, resume or revoke one, with a reason. The acts post to
// `/admin/agent-delegations` and so reach `POST
// /admin-api/agent-delegations/<action>`, where the access-control policy
// decides. Nothing here makes a delegation.
//
// A REASON IS SOMEBODY'S OWN WORDS. It is drawn as a quotation beside who
// wrote it, so that it is not read as this service's.
//
// A static utility class, on `web_kit.ts`'s terms: it holds no state, logs
// nothing, and is bundled for a browser because `web_pages.ts` imports it.
// ---------------------------------------------------------------------------
import DocLinks = require('../common/web_doc_links');
import AgentPeople = require('./web_agent_people');
import WebKit = require('./web_kit');
import ReasonField = require('../common/web_reason_field');

type Json = any;

const PAGE = '/admin/agent-delegations';

const STATES = ['active', 'suspended', 'expired', 'revoked'];

// HOW MUCH OF A VALUE A ROW OF DELEGATIONS SHOWS (rcbj, 2026-12-30). A
// delegation's id and an agent's are UUIDs, a person a distinguished name and
// an operation a URN, and drawn whole they made the id column too narrow to
// hold its value and the row five lines deep. So each is cut to its first
// characters with the whole value in the title, the way the tokens page draws
// a jti (`WebKit.shortened()`), and the id is still the link to its page. A
// UUID keeps its first two groups, which is enough to tell one from the next
// on a page; a name keeps its first RDN or so. One delegation's facts draw
// every value whole.
const ID_KEEP = 13;
const NAME_KEEP = 24;

/**
 * Draws Directory → Agents → Delegations from its view.
 */
class AgentDelegationsPage {
  /**
   * A message of the page's catalog.
   *
   * @param t - the translator
   * @param key - the key in it
   * @param values - its values
   * @returns the HTML
   */
  static word(t: Json, key: string, values?: Json): string {
    return t.html('consoleAgentDelegations.' + key, values);
  }

  /**
   * The address of one delegation's page.
   *
   * @param id - the delegation
   * @param text - the link's text, already HTML
   * @returns the link
   */
  static link(id: unknown, text?: string): string {
    const esc = WebKit.esc;
    const one = String(id || '');
    return '<a href="' + PAGE + '?relationship=' +
      esc(encodeURIComponent(one)) + '">' +
      (text || '<code>' + esc(one) + '</code>') + '</a>';
  }

  /**
   * A value whole, or shortened with the whole of it in the title.
   *
   * @param value - the value
   * @param keep - how many characters to show; 0 is all of them
   * @returns a <code> element as HTML
   */
  static code(value: unknown, keep?: number): string {
    return keep ? WebKit.shortened(String(value || ''), keep)
      : '<code>' + WebKit.esc(value) + '</code>';
  }

  /**
   * One side of a delegation. An agent is a link to its page.
   *
   * @param name - the urn or the distinguished name
   * @param shown - an agent's display name, or ''
   * @param short - optional; whether a row of a list draws it, shortened
   * @returns the HTML
   */
  static party(name: unknown, shown?: unknown, short?: boolean): string {
    const esc = WebKit.esc;
    const text = String(name || '');
    if (!/^urn:uuid:/i.test(text)) {
      return !text ? '—' : short ? WebKit.shortened(text, NAME_KEEP)
        : esc(text);
    }
    const id = text.slice(9);
    // A display name is a person's words and short: it is drawn whole.
    return (shown ? esc(shown) + '<br>' : '') +
      '<a href="/admin/agents?agent=' + esc(encodeURIComponent(id)) +
      '">' + AgentDelegationsPage.code(id, short ? ID_KEEP : 0) + '</a>';
  }

  /**
   * A table with a caption, or its caption and a sentence when it is empty.
   *
   * @param t - the translator
   * @param caption - the caption's key
   * @param heads - the keys of the headings
   * @param rows - the rows' HTML
   * @param empty - the key of what an empty one says
   * @param classes - optional; each heading's class, or ''
   * @returns the HTML
   */
  static table(t: Json, caption: string, heads: string[], rows: string[],
               empty: string, classes: string[] = []): string {
    const word = AgentDelegationsPage.word;
    return '<div class="wide">' +
      '<table class="grid" id="delegation-' + caption + '"><caption>' +
      word(t, caption) + '</caption><thead><tr>' +
      heads.map(function (name: string, i: number): string {
        return '<th' + (classes[i] ? ' class="' + classes[i] + '"' : '') +
          '>' + word(t, 'head', { name: name }) + '</th>';
      }).join('') + '</tr></thead><tbody>' + (rows.join('') ||
        '<tr><td colspan="' + heads.length + '">' + word(t, empty) +
        '</td></tr>') + '</tbody></table></div>';
  }

  /**
   * A row of cells, each already HTML.
   *
   * @param cells - the cells
   * @param id - the delegation the row is, or ''
   * @param classes - optional; each cell's class, or ''
   * @returns the HTML
   */
  static row(cells: string[], id?: unknown, classes: string[] = []):
      string {
    return '<tr' + (id ? ' class="agent-delegation" data-id="' +
      WebKit.esc(String(id)) + '"' : '') + '>' +
      cells.map(function (cell: string, i: number): string {
        return '<td' + (classes[i] ? ' class="' + classes[i] + '"' : '') +
          '>' + cell + '</td>';
      }).join('') + '</tr>';
  }

  /**
   * Delegations as the list, the chain and what was passed on draw them.
   *
   * @param t - the translator
   * @param caption - the caption's key
   * @param rows - the delegations
   * @param empty - the key of what an empty one says
   * @returns the HTML
   */
  static delegations(t: Json, caption: string, rows: Json[],
                     empty: string): string {
    const esc = WebKit.esc;
    const page = AgentDelegationsPage;
    // The id column is a little wider than its shortened value and does not
    // wrap (`td.ident`); the four after it do not wrap either (`td.short`),
    // since each value in them is already short.
    const classes = ['ident', 'short', 'short', 'short', 'short'];
    return page.table(t, caption, ['id', 'delegator',
      'delegate', 'sponsor', 'operations', 'state', 'expires'],
    rows.map(function (one: Json): string {
      return page.row([page.link(one.id, page.code(one.id, ID_KEEP)),
        page.party(one.delegator, one.delegatorName, true),
        page.party(one.delegate, one.delegateName, true),
        one.sponsor ? WebKit.shortened(one.sponsor, NAME_KEEP) : '—',
        page.texts(one.operations, NAME_KEEP),
        page.word(t, 'state', { state: String(one.state) }),
        esc(WebKit.instantText(one.expiresAt))], one.id, classes);
    }), empty, classes);
  }

  /**
   * Values one a line, or a dash.
   *
   * @param values - the values
   * @param keep - optional; how many characters of each to show, the whole
   *   of it in the title; 0 or none is all of them
   * @returns the HTML
   */
  static texts(values: unknown, keep?: number): string {
    return ([] as unknown[]).concat(values as Json || []).map(
      function (one: unknown): string {
        return AgentDelegationsPage.code(one, keep);
      }).join('<br>') || '—';
  }

  /**
   * The list: the filter and one page.
   *
   * @param t - the translator
   * @param v - the list answer
   * @returns the HTML
   */
  static list(t: Json, v: Json): string {
    const word = AgentDelegationsPage.word;
    const filter = v.filter || {};
    const paging = Object.assign({ pages: 1, param: 'page', noun: '' },
                                 v.paging || {});
    const params: Json = paging.perPage ? { per: String(paging.perPage) }
      : {};
    ['agent', 'person', 'state'].forEach(function (name: string): void {
      if (filter[name]) {
        params[name] = filter[name];
      }
    });
    const nav = WebKit.pageNavPair(PAGE, params, paging, t);
    // What the filter held when a search was pressed, or else what was asked.
    const state = v.state || {};
    const now = AgentPeople.draftOf(state, '', 'agent') || filter;
    const field = function (name: string): string {
      return AgentPeople.cell(t, name, word(t, 'filter.' + name), now[name],
        PAGE, state.finds, '');
    };
    const options = [''].concat(STATES).map(function (one: string): string {
      return '<option value="' + one + '"' +
        (one === String(now.state || '') ? ' selected' : '') + '>' +
        word(t, one ? 'state' : 'anyState', { state: one }) + '</option>';
    }).join('');
    const form = '<form method="get" action="' + PAGE + '">' +
      AgentPeople.defaultButton(word(t, 'apply')) + '<div class="fg">' +
      field('agent') + field('person') + '</div><div class="formrow">' +
      '<label for="delegations-state">' + word(t, 'filter.state') +
      '</label><select id="delegations-state" name="state">' + options +
      '</select><button type="submit">' + word(t, 'apply') +
      '</button></div></form>';
    // What was left out is said, so that a short list is not read as all.
    const named = filter.agent || filter.person;
    const left = v.more ? WebKit.note(word(t, named ? 'moreOfParty'
      : 'moreOfRealm')) : '';
    return WebKit.frame(form + left + nav.head +
      AgentDelegationsPage.delegations(t, 'list', v.relationships || [],
        'empty') + nav.foot);
  }

  /**
   * One act's form, with the reason its writer gives.
   *
   * @param t - the translator
   * @param id - the delegation
   * @param action - the act
   * @returns the HTML
   */
  static form(t: Json, id: string, action: string): string {
    const esc = WebKit.esc;
    const word = AgentDelegationsPage.word;
    const input = 'delegation-reason-' + action;
    return '<form method="post" action="' + PAGE + '" class="inline">' +
      '<input type="hidden" name="action" value="' + action + '">' +
      '<input type="hidden" name="id" value="' + esc(id) + '">' +
      '<label for="' + input + '">' + word(t, 'reason') + '</label> ' +
      ReasonField.control(action === 'revoke' ? 'withdraw' : action, t,
                          { id: input, max: 1024 }) +
      ' <button type="submit"' +
      (action === 'revoke' ? ' class="danger"' : '') + '>' +
      word(t, 'act', { act: action }) + '</button></form>';
  }

  /**
   * What a writer may do with a delegation as it is now.
   *
   * @param t - the translator
   * @param v - the answer about one
   * @returns the HTML of the forms, or ''
   */
  static acts(t: Json, v: Json): string {
    const id = String(v.relationship.id || '');
    const acts: Record<string, string[]> = {
      active: ['suspend', 'revoke'], suspended: ['resume', 'revoke'],
      expired: ['revoke'] };
    const forms = (acts[String(v.state)] || []).map(
      function (action: string): string {
        return AgentDelegationsPage.form(t, id, action);
      }).join('');
    return forms ? WebKit.frame(forms +
      WebKit.note(AgentDelegationsPage.word(t, 'revokeNote'))) : '';
  }

  /**
   * The limits: what was granted, and what a use would be given now.
   *
   * @param t - the translator
   * @param v - the answer about one
   * @returns the HTML
   */
  static limits(t: Json, v: Json): string {
    const row = v.relationship;
    const now = v.passesOn;
    const word = AgentDelegationsPage.word;
    const rows = ['scopes', 'operations', 'audiences', 'resources'].map(
      function (name: string): string {
        return AgentDelegationsPage.row([word(t, 'limit', { name: name }),
          AgentDelegationsPage.texts(row[name]),
          now ? AgentDelegationsPage.texts(now[name]) : '—']);
      });
    return AgentDelegationsPage.table(t, 'limits',
      ['limit', 'granted', 'now'], rows, 'empty') +
      (now ? '' : WebKit.note(word(t, 'nothingNow')));
  }

  /**
   * The facts of one delegation.
   *
   * @param t - the translator
   * @param v - the answer about one
   * @returns the HTML
   */
  static facts(t: Json, v: Json): string {
    const esc = WebKit.esc;
    const row = v.relationship;
    const word = AgentDelegationsPage.word;
    const chain: Json[] = v.chain || [];
    const self = chain[chain.length - 1] || {};
    const cells: [string, string][] = [
      ['id', '<code>' + esc(row.id) + '</code>'],
      ['state', word(t, 'state', { state: String(v.state) })],
      ['delegator', AgentDelegationsPage.party(row.delegator,
                                               self.delegatorName)],
      ['delegate', AgentDelegationsPage.party(row.delegate,
                                              self.delegateName)],
      ['sponsor', esc(row.sponsor || '—')],
      ['from', esc(WebKit.instantText(row.notBefore))],
      ['expires', esc(WebKit.instantText(row.expiresAt))],
      ['depth', esc(String(row.depth))],
      ['delegates', ([] as string[]).concat(row.delegates || []).map(
        function (one: string): string {
          return AgentDelegationsPage.party(one);
        }).join('<br>') || '—'],
      ['approval', word(t, 'approval', { value: String(row.approval) })],
      ['backup', esc(row.backupApproverGroup || '—')],
      ['classes', AgentDelegationsPage.texts(row.operationClasses)]];
    return '<div class="wide">' +
      '<table class="grid" id="delegation-facts"><tbody>' +
      cells.map(function (one): string {
        return '<tr><th>' + word(t, 'head', { name: one[0] }) + '</th><td>' +
          one[1] + '</td></tr>';
      }).join('') + '<tr><th>' + word(t, 'holds') + '</th><td>' +
      '<a href="/admin/agent-holds?delegation=' +
      esc(encodeURIComponent(String(row.id))) + '">' +
      word(t, 'showHolds') + '</a></td></tr></tbody></table></div>';
  }

  /**
   * The open sessions, the requests waiting for approval and the standing
   * approvals of one delegation.
   *
   * @param t - the translator
   * @param v - the answer about one
   * @param params - optional; what the paging links carry along
   * @returns the HTML
   */
  static open(t: Json, v: Json, params: Json = {}): string {
    const esc = WebKit.esc;
    const word = AgentDelegationsPage.word;
    const agent = String(v.relationship.delegate || '').slice(9);
    const doing = function (one: Json): string {
      return esc(one.operation) + '<br><code>' + esc(one.resource) +
        '</code>';
    };
    // Each list that pages has a control of its own, on its own parameter.
    const paged = function (paging: Json, html: string): string {
      const nav = WebKit.pageNavPair(PAGE, params,
        Object.assign({ pages: 1 }, paging || {}), t);
      return nav.head + html + nav.foot;
    };
    const sessions = paged(v.sessionsPaging, AgentDelegationsPage.table(t,
      'sessions',
      ['session', 'audience', 'opened', 'expires', 'live'],
      (v.sessions || []).map(function (one: Json): string {
        return AgentDelegationsPage.row(['<code>' + esc(one.id) + '</code>',
          esc(one.audience), esc(WebKit.instantText(one.openedAt)),
          esc(WebKit.instantText(one.expiresAt)),
          word(t, 'live', { live: one.live ? 'yes' : 'no' })]);
      }), 'noSessions'));
    const waiting = paged(v.waitingPaging, AgentDelegationsPage.table(t,
      'waiting',
      ['activity', 'asked', 'expires'],
      (v.waiting || []).map(function (one: Json): string {
        return AgentDelegationsPage.row([doing(one),
          esc(WebKit.instantText(one.at)),
          esc(WebKit.instantText(one.expiresAt))]);
      }), 'noWaiting'));
    const standing = AgentDelegationsPage.table(t, 'standing',
      ['activity', 'by', 'runs', 'expires', 'state'],
      (v.standing || []).map(function (one: Json): string {
        return AgentDelegationsPage.row([doing(one), esc(one.chosenBy),
          esc(String(one.runs)) + ' / ' + esc(String(one.maxRuns)),
          esc(WebKit.instantText(one.endsAt)),
          word(t, 'state', { state: String(one.state) })]);
      }), 'noStanding');
    return sessions + WebKit.note(word(t, 'endedSessions') +
      ' <a href="/admin/agents?agent=' + esc(encodeURIComponent(agent)) +
      '">' + word(t, 'agentPage') + '</a>') + waiting + standing;
  }

  /**
   * What happened to one delegation, the newest first.
   *
   * @param t - the translator
   * @param history - its history
   * @returns the HTML
   */
  static history(t: Json, history: Json[]): string {
    const esc = WebKit.esc;
    const word = AgentDelegationsPage.word;
    return AgentDelegationsPage.table(t, 'history',
      ['when', 'change', 'who', 'reason'],
      history.slice().reverse().map(function (one: Json): string {
        return AgentDelegationsPage.row([esc(WebKit.instantText(one.at)),
          word(t, 'change', { act: String(one.act) }),
          esc(one.actor || '—') + (one.through ? '<br>' +
            word(t, 'through', { door: String(one.through) }) : ''),
          one.reason ? '<q>' + esc(ReasonField.said(one.reason, t)) + '</q>'
            : '—']);
      }), 'empty');
  }

  /**
   * One delegation, and what a writer may do with it.
   *
   * @param t - the translator
   * @param v - the answer about one
   * @param write - whether the reader may act
   * @param query - optional; the page's query, whose paging the links keep
   * @returns the HTML
   */
  static detail(t: Json, v: Json, write: boolean, query: Json = {}):
      string {
    const word = AgentDelegationsPage.word;
    const onward: Json[] = v.onward || [];
    // Every paging link keeps the relationship and where the other lists
    // are, as one host's page does.
    const params: Json = { relationship: String(v.relationship.id || '') };
    ['per', 'onwardPage', 'sessionsPage', 'waitingPage'].forEach(
      function (name: string): void {
        if (query[name]) {
          params[name] = String(query[name]);
        }
      });
    const nav = WebKit.pageNavPair(PAGE, params,
      Object.assign({ pages: 1 }, v.onwardPaging || {}), t);
    const chain = (v.chain
      ? AgentDelegationsPage.delegations(t, 'chain', v.chain, 'empty')
      : WebKit.note(word(t, 'noChain'))) + nav.head +
      AgentDelegationsPage.delegations(t, 'onward', onward, 'noOnward') +
      nav.foot +
      // An answer without the paging is a server older than the pager.
      (!v.onwardPaging && Number(v.onwardTotal) > onward.length ? WebKit.note(
        word(t, 'moreOnward', { shown: onward.length,
                                total: Number(v.onwardTotal) })) : '');
    // The acts are on the first tab, which is the one a form's answer opens.
    const panels: [string, string][] = [
      ['facts', WebKit.frame(AgentDelegationsPage.facts(t, v)) +
        (write ? AgentDelegationsPage.acts(t, v) : '')],
      ['chain', WebKit.frame(chain)],
      ['limits', WebKit.frame(AgentDelegationsPage.limits(t, v))],
      ['use', WebKit.frame(AgentDelegationsPage.open(t, v, params))],
      ['history', WebKit.frame(AgentDelegationsPage.history(t,
        v.relationship.history || []))]];
    return '<p><a href="' + PAGE + '">' +
      t.html('console.nav.agent-delegations') + '</a></p>' +
      WebKit.subTabbedPanels(t.text('console.nav.agent-delegations'),
        panels.map(function (one): Json {
        // The label is text: subTabbedPanels() escapes it.
        return { id: 'delegation-tab-' + one[0], html: one[1],
                 docs: DocLinks.forConsolePage(PAGE),
                 label: t.text('consoleAgentDelegations.tab',
                               { name: one[0] }) };
      }));
  }

  /**
   * Draws the page's body from its view.
   *
   * @param view - `GET /admin-api/agent-delegations`'s answer
   * @param ctx - the render context
   * @returns the body as HTML
   */
  static render(view: Json, ctx: Json): string {
    const c = ctx || WebKit.context();
    const t = c.t;
    const v = view || {};
    const lead = WebKit.note(AgentDelegationsPage.word(t, 'lead'));
    if (v.relationship) {
      return lead + AgentDelegationsPage.detail(t, v, c.write === true,
                                                c.query || {});
    }
    return lead + AgentDelegationsPage.list(t, v);
  }
}

export = AgentDelegationsPage;
