// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: web_agent_hosts.ts
//
// ---------------------------------------------------------------------------
// DIRECTORY → AGENTS → HOSTS (#3271), drawn in the browser from `GET
// /admin-api/agent-hosts` (`mgmt-api/agent_hosts_api.ts`): the register, one
// host, and `/admin/agent-hosts/new`. It is also the row of an agent's page
// that says where the agent runs, since an agent whose host nobody
// registered is issued nothing.
//
// NOTHING IS DECIDED HERE. The access-control policy says who may change a
// host and whom a change may leave as its owners; a refusal is shown as it
// came. "Not registered" and "could not be read" are two answers, and the
// page never draws the second as the first.
//
// A SESSION'S ID IS NO CREDENTIAL: it is what the End button sends.
//
// A static utility class, on `web_kit.ts`'s terms: it holds no state, logs
// nothing, and is bundled for a browser because `web_pages.ts` imports it.
// ---------------------------------------------------------------------------
import DocLinks = require('../common/web_doc_links');
import WebKit = require('./web_kit');
import AgentPeople = require('./web_agent_people');

type Json = any;

const PAGE = '/admin/agent-hosts';
const NEW = '/admin/agent-hosts/new';

/**
 * Draws Directory → Agents → Hosts from its view.
 */
class AgentHostsPage {
  /**
   * A message of the page's catalog.
   *
   * @param t - the translator
   * @param key - the key in it
   * @param values - its values
   * @returns the HTML
   */
  static word(t: Json, key: string, values?: Json): string {
    return t.html('consoleAgentHosts.' + key, values);
  }

  /**
   * The label of one of a host's fields.
   *
   * @param t - the translator
   * @param name - the field
   * @returns the HTML
   */
  static field(t: Json, name: string): string {
    return AgentHostsPage.word(t, 'field', { name: name });
  }

  /**
   * One host's address.
   *
   * @param id - the host
   * @returns the path and query, escaped
   */
  static href(id: unknown): string {
    return WebKit.esc(PAGE + '?host=' + encodeURIComponent(String(id)));
  }

  /**
   * Whether a host reports, in words: its client has authenticated and has
   * a session open, it did once, or it never has.
   *
   * @param t - the translator
   * @param host - the host's counters
   * @returns the HTML
   */
  static reports(t: Json, host: Json): string {
    return AgentHostsPage.word(t, 'reports', { state: host.live > 0 ? 'now'
      : (host.unique > 0 ? 'before' : 'never') });
  }

  /**
   * One act's form.
   *
   * @param id - the host
   * @param action - the act
   * @param fields - its fields as HTML
   * @param label - the button's words as HTML
   * @param danger - whether it is an act that takes something away
   * @returns the HTML
   */
  static form(id: string, action: string, fields: string, label: string,
              danger?: boolean): string {
    return '<form method="post" action="' + PAGE + '">' +
      '<input type="hidden" name="action" value="' + action + '">' +
      '<input type="hidden" name="host" value="' + WebKit.esc(id) + '">' +
      fields + '<button type="submit"' + (danger ? ' class="danger"' : '') +
      '>' + label + '</button></form>';
  }

  /**
   * The boxes of a list of texts: one for each value and two empty ones. The
   * runtime sends nothing for one empty box, so with two a list can be
   * emptied.
   *
   * @param name - the field
   * @param values - what it holds
   * @param label - what each box is called, as text
   * @param id - the first box's element id
   * @param max - the maximum length
   * @returns the HTML
   */
  static boxes(name: string, values: unknown, label: string, id: string,
               max: number): string {
    const esc = WebKit.esc;
    const held = ([] as unknown[]).concat(values === undefined ||
      values === null ? [] : values as Json).map(String).filter(Boolean);
    return held.concat(['', '']).map((one, i) =>
      '<input type="text" name="' + name + '" size="32" maxlength="' +
      String(max) + '" value="' + esc(one) + '" aria-label="' + esc(label) +
      '"' + (i ? '' : ' id="' + esc(id) + '"') + '>').join(' ');
  }

  /**
   * The register: the way to the create page for a writer, the search and
   * the page.
   *
   * @param t - the translator
   * @param v - the list answer
   * @param c - the render context
   * @returns the HTML
   */
  static list(t: Json, v: Json, c: Json): string {
    const esc = WebKit.esc;
    const word = AgentHostsPage.word;
    const q = String((v.filter || {}).q || '');
    const paging = v.paging || { pages: 1 };
    const params: Json = paging.perPage ? { per: String(paging.perPage) }
      : {};
    if (q) {
      params.q = q;
    }
    const nav = WebKit.pageNavPair(PAGE, params, paging, t);
    const form = '<form method="get" action="' + PAGE + '">' +
      (paging.perPage ? '<input type="hidden" name="per" value="' +
        esc(String(paging.perPage)) + '">' : '') +
      '<div class="formrow"><label for="hosts-q">' + word(t, 'search') +
      '</label><input type="text" id="hosts-q" name="q" size="32" ' +
      'maxlength="256" value="' + esc(q) + '"><button type="submit">' +
      word(t, 'find') + '</button></div></form>';
    const heads = ['displayName', 'clientId', 'reports', 'live', 'unique'];
    const rows = (v.hosts || []).map((host: Json): string =>
      '<tr data-id="' + esc(host.id) + '"><td><a href="' +
      AgentHostsPage.href(host.id) + '">' + esc(host.displayName) +
      '</a></td><td>' + (host.clientId ? '<code>' + esc(host.clientId) +
        '</code>' : '—') + '</td><td>' + AgentHostsPage.reports(t, host) +
      '</td><td>' + esc(String(host.live)) + '</td><td>' +
      esc(String(host.unique)) + '</td></tr>').join('');
    return (c.write ? WebKit.createLink(NEW, word(t, 'newHost')) : '') +
      WebKit.frame(form + nav.head + '<div class="wide">' +
        '<table class="grid" id="agent-hosts"><caption>' + word(t, 'list') +
        '</caption><thead><tr>' + heads.map((name) => '<th>' +
          AgentHostsPage.field(t, name) + '</th>').join('') +
        '</tr></thead><tbody>' + (rows || '<tr><td colspan="' +
          heads.length + '">' + word(t, 'empty') + '</td></tr>') +
        '</tbody></table></div>' + nav.foot);
  }

  /**
   * Directory → Agents → Hosts → New agent host, from the answer of `GET
   * /admin-api/agent-hosts/new`. The page of an agent whose host is not
   * registered leads here with the client and a name filled in.
   *
   * @param view - the answer, with `state` after a search or a refusal
   * @param ctx - the render context
   * @returns the body as HTML
   */
  static newBody(view: Json, ctx: Json): string {
    const c = ctx || WebKit.context();
    const t = c.t;
    const word = AgentHostsPage.word;
    const asked = c.query || {};
    const v = Object.assign({}, view || {});
    v.state = v.state || { draft: { displayName: String(asked.name || ''),
                                    clientId: String(asked.client || '') } };
    const button = word(t, 'create');
    const label = (name: string): string => AgentHostsPage.field(t, name);
    const text = (name: string): Json => ({ label: label(name),
                                            attrs: { maxlength: 256 } });
    const who = (name: string): Json => AgentPeople.words(t, name,
      label(name), NEW, v.state.finds, word(t, 'gone'));
    const many = (name: string): Json => ({ label: label(name),
      type: 'drawn', many: true, draw: (id: string, value: unknown): string =>
        AgentHostsPage.boxes(name, value, t.text('consoleAgentHosts.field',
          { name: name }), id, 256) });
    return WebKit.note(word(t, 'lead')) + WebKit.createForm(v, {
      post: NEW, action: 'create', heading: word(t, 'newHost'),
      button: button,
      before: AgentPeople.defaultButton(button) +
        WebKit.note(word(t, 'newNote')),
      words: { displayName: text('displayName'), clientId: text('clientId'),
               owners: who('owners'), operators: who('operators'),
               spiffeIds: many('spiffeIds'), roles: many('roles') }
    }, t);
  }

  /**
   * The form of the name, the client, the SPIFFE IDs and the roles.
   *
   * @param t - the translator
   * @param host - the host
   * @returns the HTML
   */
  static settingsForm(t: Json, host: Json): string {
    const esc = WebKit.esc;
    const row = (name: string, control: string): string =>
      '<div class="formrow"><label for="host-' + name + '">' +
      AgentHostsPage.field(t, name) + '</label>' + control + '</div>';
    const text = (name: string, more: string): string => row(name,
      '<input type="text" id="host-' + name + '" name="' + name +
      '" size="32" maxlength="256" value="' + esc(host[name] || '') + '"' +
      more + '>');
    const many = (name: string): string => row(name, AgentHostsPage.boxes(
      name, host[name], t.text('consoleAgentHosts.field', { name: name }),
      'host-' + name, 256));
    return WebKit.frame(AgentHostsPage.form(host.id, 'update',
      text('displayName', ' required') + text('clientId', '') +
      many('spiffeIds') + many('roles'), AgentHostsPage.word(t, 'save')));
  }

  /**
   * The form of the owners and the operators, each searched for.
   *
   * @param t - the translator
   * @param host - the host
   * @param state - the page's state after a search
   * @returns the HTML
   */
  static peopleForm(t: Json, host: Json, state: Json): string {
    const s = state || {};
    const draft = (s.drafts || {}).update;
    const button = AgentHostsPage.word(t, 'savePeople');
    return WebKit.frame(WebKit.note(AgentHostsPage.word(t, 'peopleNote')) +
      AgentHostsPage.form(host.id, 'update',
        AgentPeople.defaultButton(button) + '<div class="fg">' +
        ['owners', 'operators'].map((name) => AgentPeople.cell(t, name,
          AgentHostsPage.field(t, name), draft ? AgentPeople.held(draft, name)
            : host[name], PAGE, s.finds, AgentHostsPage.word(t, 'gone')))
          .join('') + '</div>', button));
  }

  /**
   * The agents that run on a host, or that they could not be read.
   *
   * @param t - the translator
   * @param v - the one-host answer
   * @param params - what the paging links carry along
   * @returns the HTML
   */
  static agents(t: Json, v: Json, params: Json): string {
    const esc = WebKit.esc;
    const word = AgentHostsPage.word;
    if (!Array.isArray(v.agents)) {
      return WebKit.frame(WebKit.note(word(t, 'agentsUnread')));
    }
    const nav = WebKit.pageNavPair(PAGE, params, v.agentsPaging ||
      { pages: 1 }, t);
    const rows = v.agents.map((one: Json): string =>
      '<tr><td><a href="/admin/agents?agent=' +
      esc(encodeURIComponent(String(one.id))) + '">' +
      esc(one.displayName || one.id) + '</a></td><td><code>' + esc(one.id) +
      '</code></td><td>' + t.html('consoleAgents.state',
        { state: String(one.lifecycle) }) + '</td></tr>').join('');
    return WebKit.frame(WebKit.note(word(t, 'agentsNote')) + nav.head +
      '<div class="wide"><table class="grid" id="host-agents"><caption>' +
      word(t, 'agents') + '</caption><thead><tr><th>' +
      AgentHostsPage.field(t, 'displayName') + '</th><th>' +
      AgentHostsPage.field(t, 'id') + '</th><th>' +
      t.html('consoleAgents.effective') + '</th></tr></thead><tbody>' +
      (rows || '<tr><td colspan="3">' + word(t, 'noAgents') + '</td></tr>') +
      '</tbody></table></div>' + nav.foot);
  }

  /**
   * A host's live sessions, each with the button that ends it.
   *
   * @param t - the translator
   * @param v - the one-host answer
   * @param params - what the paging links carry along
   * @param c - the render context
   * @returns the HTML
   */
  static sessions(t: Json, v: Json, params: Json, c: Json): string {
    const esc = WebKit.esc;
    const word = AgentHostsPage.word;
    const nav = WebKit.pageNavPair(PAGE, params, v.sessionsPaging ||
      { pages: 1 }, t);
    const heads = ['session', 'how', 'opened', 'used'].concat(
      c.write ? ['end'] : []);
    const rows = (v.sessions || []).map((one: Json): string =>
      '<tr data-id="' + esc(one.id) + '"><td>' + ['<code>' + esc(one.id) +
        '</code>', esc(one.how || '—'), esc(one.openedAt), esc(one.usedAt)]
        .concat(c.write ? [AgentHostsPage.form(v.host.id, 'end-session',
          '<input type="hidden" name="sessionId" value="' + esc(one.id) +
          '">', word(t, 'end'), true)] : []).join('</td><td>') +
      '</td></tr>').join('');
    return WebKit.frame(WebKit.note(word(t, 'sessionsNote')) + nav.head +
      '<div class="wide"><table class="grid" id="host-sessions"><caption>' +
      word(t, 'sessions') + '</caption><thead><tr>' + heads.map((name) =>
        '<th>' + AgentHostsPage.field(t, name) + '</th>').join('') +
      '</tr></thead><tbody>' + (rows || '<tr><td colspan="' + heads.length +
        '">' + word(t, 'noSessions') + '</td></tr>') +
      '</tbody></table></div>' + nav.foot);
  }

  /**
   * What deleting a host takes with it, and the form, held by a box the
   * reader ticks as a person's is. The box has no name: it is not sent.
   *
   * @param t - the translator
   * @param host - the host
   * @returns the HTML
   */
  static deleteForm(t: Json, host: Json): string {
    const word = AgentHostsPage.word;
    const name = String(host.displayName);
    return WebKit.frame('<div class="warn" id="host-delete-warning">' +
      word(t, 'deleteNote', { name: name }) + '</div>' +
      AgentHostsPage.form(host.id, 'delete', '<div class="formrow"><label>' +
        '<input type="checkbox" id="host-delete-confirm" required> ' +
        word(t, 'deleteConfirm', { name: name }) + '</label></div>',
      word(t, 'delete'), true));
  }

  /**
   * One host, and the acts a writer may post.
   *
   * @param t - the translator
   * @param v - the one-host answer
   * @param c - the render context
   * @returns the HTML
   */
  static detail(t: Json, v: Json, c: Json): string {
    const esc = WebKit.esc;
    const host = v.host;
    const params: Json = { host: String(host.id) };
    ['per', 'agentsPage', 'sessionsPage'].forEach((name) => {
      if ((c.query || {})[name]) {
        params[name] = String(c.query[name]);
      }
    });
    const listed = (values: Json): string => (values || []).map(
      (one: unknown) => esc(String(one))).join('<br>') || '—';
    const row = (name: string, value: string): string => '<tr><th>' +
      AgentHostsPage.field(t, name) + '</th><td>' + value + '</td></tr>';
    const table = '<div class="wide"><table class="grid"><tbody>' +
      row('id', '<code>' + esc(host.id) + '</code>') +
      row('displayName', esc(host.displayName)) +
      row('clientId', host.clientId ? '<a href="/admin/applications?' +
        'application=' + esc(encodeURIComponent(host.clientId)) +
        '"><code>' + esc(host.clientId) + '</code></a>' : '—') +
      row('owners', listed(host.owners)) +
      row('operators', listed(host.operators)) +
      row('spiffeIds', listed(host.spiffeIds)) +
      row('roles', listed(host.roles)) +
      row('reports', AgentHostsPage.reports(t, host)) +
      row('live', esc(String(host.live))) +
      row('unique', esc(String(host.unique))) +
      row('holds', '<a href="/admin/agent-holds?host=' +
        esc(encodeURIComponent(String(host.id))) + '">' +
        AgentHostsPage.word(t, 'showHolds') + '</a>') +
      '</tbody></table></div>';
    const panels: [string, string][] = [
      ['overview', WebKit.frame(table) +
        (c.write ? AgentHostsPage.settingsForm(t, host) : '')],
      ['agents', AgentHostsPage.agents(t, v, params)],
      ['sessions', AgentHostsPage.sessions(t, v, params, c)],
      ['people', c.write ? AgentHostsPage.peopleForm(t, host, v.state) : ''],
      ['delete', c.write ? AgentHostsPage.deleteForm(t, host) : '']];
    return '<p><a href="' + PAGE + '">' + AgentHostsPage.word(t, 'back') +
      '</a></p>' + WebKit.subTabbedPanels(String(host.displayName),
        panels.map(([name, html]): Json => ({ id: 'host-tab-' + name,
          html: html, docs: DocLinks.forConsolePage(PAGE),
          label: t.text('consoleAgentHosts.tab', { name: name }) })));
  }

  /**
   * Where an agent runs, for its own page: the host of each client and
   * platform it has a credential of. One nobody registered is said to be
   * so, with the way to register it for a writer.
   *
   * @param t - the translator
   * @param agent - the agent
   * @param places - `hosts` of `GET /admin-api/agents?agent=`, or null where
   *   it could not be read
   * @param c - the render context
   * @returns the HTML
   */
  static placesOf(t: Json, agent: Json, places: Json[] | null,
                  c: Json): string {
    const esc = WebKit.esc;
    const word = AgentHostsPage.word;
    if (!Array.isArray(places)) {
      return '<span class="warn">' + word(t, 'placesUnread') + '</span>';
    }
    return places.map((one: Json): string => {
      const hosts: Json[] = one.hosts || [];
      if (hosts.length) {
        return hosts.map((host) => '<a href="' +
          AgentHostsPage.href(host.id) + '">' + esc(host.displayName) +
          '</a>').join(', ') + ' (<code>' + esc(one.ref) + '</code>)';
      }
      const client = one.kind === 'oauth-client';
      const link = client ? NEW + '?' + new URLSearchParams({
        client: String(one.ref), name: String(agent.displayName || '') })
        .toString() : '/admin/agent-platforms';
      return word(t, client ? 'unregistered' : 'platformWithout',
        { ref: String(one.ref) }) + (client && !c.write ? '' : ' <a href="' +
        esc(link) + '">' + word(t, client ? 'register' : 'platforms') +
        '</a>');
    }).join('<br>') || word(t, 'nowhere');
  }

  /**
   * Draws the page's body from its view.
   *
   * @param view - `GET /admin-api/agent-hosts`'s answer
   * @param ctx - the render context
   * @returns the body as HTML
   */
  static render(view: Json, ctx: Json): string {
    const c = ctx || WebKit.context();
    const v = view || {};
    const lead = WebKit.note(AgentHostsPage.word(c.t, 'lead'));
    if (v.host) {
      return lead + AgentHostsPage.detail(c.t, v, c);
    }
    if (v.ok === false) {
      return lead + WebKit.note(AgentHostsPage.word(c.t, 'notFound'));
    }
    return lead + AgentHostsPage.list(c.t, v, c);
  }
}

export = AgentHostsPage;
